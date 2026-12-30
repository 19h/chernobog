#include "state.hpp"
#include "accesses.hpp"
#include "query.hpp"
#include <algorithm>
#include <array>

namespace chernobog::trace
{
namespace
{
constexpr unsigned page_bits = 12, part_bits = 6;
constexpr uint64_t parts_per_page = 64;
static_assert(uint64_t(1) << (page_bits - part_bits) == parts_per_page);
// Most used parts that are kept. They take 16 bytes each.
constexpr size_t most_kept_parts = size_t(1) << 22;
// A longer access is an error of the recorder, or the recording is damaged.
constexpr uint64_t longest_access = uint64_t(1) << 32;
// Most chunks that are restored at the same time.
constexpr size_t largest_batch = 32;
// Instructions that are worth more than one thread.
constexpr uint64_t least_shared_work = 200'000;

// Everything that a chunk tells about memory has a time: twice the position of
// the instruction before which it happens, and one more for what this
// instruction does itself.
uint32_t time_before(uint32_t position) { return 2 * position; }
uint32_t time_of(uint32_t position) { return 2 * position + 1; }
constexpr uint32_t end_of_chunk = ~uint32_t(0);

// One thing that a chunk tells about memory.
struct Touch
{
    enum class Kind : uint8_t
    {
        read,
        write,
        // By something other than the instructions.
        change,
        // Execution was left out, so that all memory may be different.
        gap
    };
    Kind kind = Kind::read;
    uint32_t time = 0;
    uint64_t address = 0, size = 0;
    // Null when they were not observed.
    const uint8_t *bytes = nullptr;
};

// The parts of pages that instructions use.
class PartCollector
{
  public:
    void add(uint64_t address, uint64_t size)
    {
        if (size > longest_access)
        {
            is_complete_ = false;
            return;
        }
        for (uint64_t part = address >> part_bits, last = (address + size - 1) >> part_bits;;
             part = (part + 1) & (~uint64_t(0) >> part_bits))
        {
            find(part / parts_per_page) |= uint64_t(1) << (part % parts_per_page);
            if (part == last)
                break;
        }
    }
    // Nothing when they are not known.
    std::optional<std::vector<std::pair<uint64_t, uint64_t>>> finish() const
    {
        if (!is_complete_)
            return std::nullopt;
        std::vector<std::pair<uint64_t, uint64_t>> parts(pages_.begin(), pages_.end());
        std::sort(parts.begin(), parts.end());
        return parts;
    }

  private:
    struct Recent
    {
        uint64_t page = ~uint64_t(0);
        uint64_t *parts = nullptr;
    };

    uint64_t &find(uint64_t page)
    {
        Recent &recent = recent_[page % recent_.size()];
        if (recent.page != page)
            recent = {page, &pages_[page]};
        return *recent.parts;
    }

    std::unordered_map<uint64_t, uint64_t> pages_;
    std::array<Recent, 16> recent_;
    bool is_complete_ = true;
};
} // namespace

// Looks for the contents of memory at one time of a lane.
class StateReader::Search
{
  public:
    Search(const StateReader &reader, uint64_t event, Moment moment, uint64_t address,
           uint64_t size, Progress *progress)
        : reader_(reader), store_(reader.store_), history_(store_.history(progress)),
          progress_(progress), event_(event), address_(address), bytes_(size_t(size))
    {
        const size_t segment = store_.segment_of(event);
        const Store::Segment &place = store_.segments()[segment];
        lane_ = place.lane;
        chunk_ = place.chunk;
        const uint32_t position = uint32_t(event - place.first);
        time_ = moment == Moment::before ? time_of(position) : time_before(position + 1);
        const std::shared_ptr<const Section> section = store_.section(segment);
        for (const Stay &stay : history_.stays(segment, section->chunk))
            if (stay.begin <= position && position < stay.end)
                space_ = stay.setting.space;
        instruction_ = section->chunk.base() + position;
        const rxt::Config &config = store_.recording().config();
        has_changes_ = config.has(rxt::Capability::reads) && config.has(rxt::Capability::writes) &&
                       config.has(rxt::Capability::external_writes);
    }

    MemoryState run()
    {
        search_event();
        search_back();
        search_ahead();
        return describe();
    }

  private:
    enum class Status : uint8_t
    {
        // Nothing was found yet.
        open,
        known,
        // Something says that the contents are not known.
        lost,
        // Not wanted.
        done
    };
    struct Found
    {
        Status status = Status::open;
        uint8_t value = 0;
        Evidence evidence = Evidence::read;
        Absence absence = Absence::unseen;
        // Or `Query::no_event`.
        uint64_t event = Query::no_event;
    };
    // What one chunk tells about the wanted bytes between two times. That is the
    // last thing, or the first one when it is searched ahead.
    struct Scan
    {
        size_t segment = 0;
        uint32_t begin = 0, end = end_of_chunk;
        bool is_ahead = false;
        // Whether instructions can have used the memory.
        bool has_accesses = true;
        std::vector<Found> bytes;
    };

    // Takes what the event itself reads, if the memory can have changed without
    // the recording telling so.
    void search_event();
    void search_back();
    void search_ahead();
    // Restores chunks and passes each of them on, in their order. This stops
    // when nothing is open any more.
    void run_scans(std::vector<Scan> &scans);
    void merge(const Scan &scan);
    void run_scan(Scan &scan) const;
    void apply(Scan &scan, const Touch &touch, size_t &open) const;
    // How the chunk has to be searched, or nothing when it is not about the
    // wanted memory.
    std::optional<Scan> plan(uint32_t chunk) const;
    bool uses_range(size_t segment) const;
    bool has_open() const
    {
        return std::any_of(bytes_.begin(), bytes_.end(),
                           [](const Found &byte) { return byte.status == Status::open; });
    }
    // Whether others can change the memory at an address without an event.
    bool is_shared(uint64_t address) const;
    MemoryState describe() const;

    const StateReader &reader_;
    const Store &store_;
    const History &history_;
    Progress *const progress_;
    const uint64_t event_;
    const uint64_t address_;
    uint32_t lane_ = 0, chunk_ = 0;
    // The time in the chunk, and the position of the instruction in the lane.
    uint32_t time_ = 0;
    uint64_t instruction_ = 0;
    std::optional<uint32_t> space_;
    // Whether the recording has everything that changes memory.
    bool has_changes_ = false;
    std::vector<Found> bytes_;
};

void StateReader::Search::apply(Scan &scan, const Touch &touch, size_t &open) const
{
    if (touch.time < scan.begin || touch.time >= scan.end)
        return;
    uint64_t first = 0, end = bytes_.size();
    const bool is_everything =
        touch.kind == Touch::Kind::gap || (!touch.address && touch.size == ~uint64_t(0));
    if (!is_everything)
    {
        const uint64_t offset = touch.address - address_;
        if (offset < end)
        {
            first = offset;
            end = std::min(end, touch.size > end - offset ? end : offset + touch.size);
        }
        else if (0 - offset < touch.size)
            end = std::min(end, touch.size - (0 - offset));
        else
            return;
    }
    if (touch.kind == Touch::Kind::read && !touch.bytes)
        return;
    const Store::Segment &segment = store_.segments()[scan.segment];
    Found found;
    found.status = touch.bytes ? Status::known : Status::lost;
    found.absence = touch.kind == Touch::Kind::gap ? Absence::left_out : Absence::changed;
    found.evidence = touch.kind == Touch::Kind::read    ? Evidence::read
                     : touch.kind == Touch::Kind::write ? Evidence::write
                                                        : Evidence::change;
    const uint32_t position = touch.time / 2;
    if (position < segment.instructions)
        found.event = segment.first + position;
    else if (const auto event = store_.event_of(
                 segment.lane,
                 store_.recording().lanes()[segment.lane].chunks[segment.chunk].base + position))
        found.event = *event;
    if (scan.is_ahead)
    {
        // Only what a read finds tells what was there before.
        if (touch.kind != Touch::Kind::read)
            found.status = Status::lost;
        else if (found.event != event_)
            found.evidence = Evidence::later_read;
    }
    for (uint64_t at = first; at < end; ++at)
    {
        Found &byte = scan.bytes[size_t(at)];
        if (byte.status == Status::done || (scan.is_ahead && byte.status != Status::open))
            continue;
        open -= byte.status == Status::open;
        byte = found;
        if (found.status == Status::known)
            byte.value = touch.bytes[address_ + at - touch.address];
    }
}

void StateReader::Search::run_scan(Scan &scan) const
{
    Progress::check(progress_);
    scan.bytes.resize(bytes_.size());
    size_t open = 0;
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status != Status::open)
            scan.bytes[at].status = Status::done;
        else
            ++open;
    const rxt::Chunk chunk = store_.chunk(scan.segment);
    const std::vector<rxt::Event> &events = chunk.events();
    Setting setting = history_.start(scan.segment);
    size_t next = 0;
    // Applies the events before an instruction.
    const auto pass = [&](uint32_t position)
    {
        for (; next < events.size() && events[next].position == position; ++next)
        {
            const rxt::Event &event = events[next];
            if (event.is_transfer())
                break;
            history_.apply(lane_, event, setting);
            Touch touch;
            touch.time = time_before(position);
            touch.kind = Touch::Kind::change;
            touch.address = event.value;
            switch (event.code)
            {
            case rxt::EventCode::memory:
                touch.size = event.bytes.size;
                touch.bytes = event.bytes.data;
                break;
            case rxt::EventCode::memory_unknown:
                touch.size = event.length;
                break;
            case rxt::EventCode::window:
            case rxt::EventCode::gap:
                touch.kind = Touch::Kind::gap;
                break;
            default:
                continue;
            }
            if (touch.kind == Touch::Kind::gap || setting.space == space_)
                apply(scan, touch, open);
        }
    };
    if (!scan.has_accesses)
    {
        while (next < events.size() && time_before(events[next].position) < scan.end)
        {
            pass(events[next].position);
            while (next < events.size() && events[next].is_transfer())
                ++next;
        }
        return;
    }
    const std::vector<rxt::Form> &forms = store_.lane(lane_).forms;
    rxt::Replay replay(chunk, forms, store_.recording().config().architecture);
    PartCollector parts;
    uint32_t position = 0;
    const auto visit = [&](bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        if (!size)
            return;
        parts.add(address, size);
        const bool is_near = address - address_ < bytes_.size() || address_ - address < size;
        if (is_near && setting.space == space_)
            apply(scan,
                  {write ? Touch::Kind::write : Touch::Kind::read, time_of(position), address, size,
                   bytes},
                  open);
    };
    for (;; ++position)
    {
        if (time_before(position) < scan.end)
            pass(position);
        if (position == chunk.instructions())
            break;
        if (time_of(position) >= scan.end || (scan.is_ahead && !open))
            return;
        if (next < events.size() && events[next].position == position)
        {
            replay.prepare();
            next = visit_transfers(events, next, replay, visit);
        }
        rxt::Replay::Step step;
        replay.step(step);
        visit_accesses(forms[chunk.forms()[step.local_form]], step.values, visit);
    }
    if (auto found = parts.finish())
        reader_.keep_parts(scan.segment, std::move(*found));
}

bool StateReader::Search::uses_range(size_t segment) const
{
    const std::shared_ptr<const UsedParts> parts = reader_.find_parts(segment);
    if (!parts)
        return true;
    const uint64_t first = address_ >> part_bits;
    const uint64_t last = (address_ + bytes_.size() - 1) >> part_bits;
    auto page = std::lower_bound(parts->begin(), parts->end(),
                                 std::make_pair(first / parts_per_page, uint64_t(0)));
    for (; page != parts->end() && page->first <= last / parts_per_page; ++page)
    {
        uint64_t wanted = ~uint64_t(0);
        if (page->first == first / parts_per_page)
            wanted &= ~uint64_t(0) << (first % parts_per_page);
        if (page->first == last / parts_per_page)
            wanted &= ~uint64_t(0) >> (parts_per_page - 1 - last % parts_per_page);
        if (page->second & wanted)
            return true;
    }
    return false;
}

std::optional<StateReader::Search::Scan> StateReader::Search::plan(uint32_t chunk) const
{
    const Store::LaneData &lane = store_.lane(lane_);
    const rxt::Index &group = lane.index[chunk / rxt::index_group];
    const size_t number = chunk % rxt::index_group;
    Scan scan;
    scan.segment = lane.segments[chunk];
    bool is_used = false;
    const uint64_t last = (address_ + bytes_.size() - 1) >> page_bits;
    for (auto page = std::lower_bound(group.pages.begin(), group.pages.end(), address_ >> page_bits,
                                      [](const rxt::Index::PageEntry &entry, uint64_t wanted)
                                      { return entry.number < wanted; });
         page != group.pages.end() && page->number <= last && !is_used; ++page)
        is_used = page->reads.contains(number) || page->changes.contains(number);
    if (is_used)
    {
        const std::optional<std::optional<uint32_t>> space = history_.only_space(scan.segment);
        scan.has_accesses = (!space || *space == space_) && uses_range(scan.segment);
    }
    else if (group.chunks[number].barrier)
        scan.has_accesses = false;
    else
        return std::nullopt;
    return scan;
}

void StateReader::Search::merge(const Scan &scan)
{
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status == Status::open && scan.bytes[at].status != Status::open)
            bytes_[at] = scan.bytes[at];
}

void StateReader::Search::run_scans(std::vector<Scan> &scans)
{
    uint64_t instructions = 0;
    for (const Scan &scan : scans)
        if (scan.has_accesses)
            instructions += store_.segments()[scan.segment].instructions;
    if (instructions < least_shared_work)
        for (Scan &scan : scans)
            run_scan(scan);
    else
        for_each_parallel(scans.size(), [&](size_t number) { run_scan(scans[number]); });
    for (const Scan &scan : scans)
        merge(scan);
    scans.clear();
}

void StateReader::Search::search_event()
{
    constexpr uint64_t page_size = uint64_t(1) << page_bits;
    // After the event, its own accesses are the last ones in any case.
    const bool is_before = time_ % 2 != 0;
    bool is_reliable = has_changes_ && !is_shared(address_);
    for (uint64_t next = page_size - address_ % page_size; next < bytes_.size() && is_reliable;
         next += page_size)
        is_reliable = !is_shared(address_ + next);
    if (!is_before || is_reliable)
        return;
    std::optional<Scan> scan = plan(chunk_);
    if (!scan)
        return;
    scan->is_ahead = true;
    scan->begin = time_;
    scan->end = time_ + 1;
    run_scan(*scan);
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (scan->bytes[at].status == Status::known)
            bytes_[at] = scan->bytes[at];
}

void StateReader::Search::search_back()
{
    std::vector<Scan> scans;
    if (std::optional<Scan> scan = plan(chunk_))
    {
        scan->end = time_;
        scans.push_back(std::move(*scan));
        run_scans(scans);
    }
    size_t batch = 1;
    for (uint32_t chunk = chunk_; chunk-- > 0 && has_open();)
    {
        if (std::optional<Scan> scan = plan(chunk))
            scans.push_back(std::move(*scan));
        if (scans.size() < batch && chunk)
            continue;
        run_scans(scans);
        batch = std::min(2 * batch, largest_batch);
    }
    run_scans(scans);
}

void StateReader::Search::search_ahead()
{
    std::vector<Found> found = bytes_;
    for (Found &byte : bytes_)
        byte.status = byte.status == Status::known ? Status::done : Status::open;
    if (!has_open())
    {
        bytes_ = std::move(found);
        return;
    }
    const std::vector<uint32_t> &segments = store_.lane(lane_).segments;
    std::vector<Scan> scans;
    size_t batch = 1;
    for (uint32_t chunk = chunk_; chunk < segments.size() && has_open(); ++chunk)
    {
        if (std::optional<Scan> scan = plan(chunk))
        {
            scan->is_ahead = true;
            scan->begin = chunk == chunk_ ? time_ : 0;
            scans.push_back(std::move(*scan));
        }
        if (scans.size() < batch && chunk + 1 < segments.size())
            continue;
        run_scans(scans);
        batch = std::min(2 * batch, largest_batch);
    }
    for (size_t at = 0; at < found.size(); ++at)
        if (bytes_[at].status == Status::known)
            found[at] = bytes_[at];
    bytes_ = std::move(found);
}

bool StateReader::Search::is_shared(uint64_t address) const
{
    const std::optional<MappedMemory> memory =
        history_.find_memory(lane_, instruction_, space_, address);
    return memory && (memory->access & rxt::access::shared);
}

MemoryState StateReader::Search::describe() const
{
    MemoryState state;
    state.mapping = history_.find_memory(lane_, instruction_, space_, address_);
    bool is_page_shared = false;
    for (size_t at = 0; at < bytes_.size(); ++at)
    {
        const Found &byte = bytes_[at];
        const uint64_t address = address_ + at;
        if (!at || !(address & ((uint64_t(1) << page_bits) - 1)))
            is_page_shared = has_changes_ && is_shared(address);
        const bool is_known = byte.status == Status::known;
        const std::optional<uint64_t> event =
            byte.event == Query::no_event ? std::nullopt : std::optional<uint64_t>(byte.event);
        const bool is_own = event == event_ && byte.evidence != Evidence::change;
        const bool is_certain = is_known && (is_own || (has_changes_ && !is_page_shared));
        if (!state.parts.empty())
        {
            MemoryPart &last = state.parts.back();
            if (is_known == !last.bytes.empty() && event == last.event &&
                is_certain == last.is_certain &&
                (is_known ? byte.evidence == last.evidence : byte.absence == last.absence))
            {
                ++last.size;
                if (is_known)
                    last.bytes.push_back(byte.value);
                continue;
            }
        }
        MemoryPart part;
        part.address = address;
        part.size = 1;
        if (is_known)
            part.bytes.push_back(byte.value);
        part.evidence = byte.evidence;
        part.absence = byte.absence;
        part.event = event;
        part.is_certain = is_certain;
        state.parts.push_back(std::move(part));
    }
    return state;
}

std::shared_ptr<const StateReader::UsedParts> StateReader::find_parts(size_t segment) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto found = parts_.find(segment);
    return found == parts_.end() ? nullptr : found->second;
}

void StateReader::keep_parts(size_t segment, UsedParts parts) const
{
    const std::lock_guard<std::mutex> lock(mutex_);
    if (kept_parts_ + parts.size() > most_kept_parts || parts_.count(segment))
        return;
    kept_parts_ += parts.size();
    parts_.emplace(segment, std::make_shared<const UsedParts>(std::move(parts)));
}

RegisterState StateReader::registers(uint64_t event) const
{
    using rxt::Capability;
    const rxt::Config &config = store_.recording().config();
    if (!config.has(Capability::registers) && !config.has(Capability::flags) &&
        !config.has(Capability::vectors))
        throw UnavailableError("the recording has no registers");
    const size_t number = store_.segment_of(event);
    const Store::Segment &segment = store_.segments()[number];
    const std::shared_ptr<const Section> section = store_.section(number);
    const std::vector<rxt::Form> &forms = store_.lane(segment.lane).forms;
    rxt::Replay replay(section->chunk, forms, config.architecture);
    replay.run_to(uint32_t(event - segment.first));
    const std::vector<rxt::Register> &registers = config.architecture.registers;
    const auto read = [&]
    {
        std::vector<Cells> state;
        state.reserve(registers.size());
        for (const rxt::Register &entry : registers)
        {
            Cells &cells = state.emplace_back();
            for (size_t cell = 0; cell < entry.cells(); ++cell)
                cells.push_back(replay.cell(entry.cell + cell));
        }
        return state;
    };
    RegisterState state;
    state.context = replay.context();
    state.before = read();
    rxt::Replay::Step step;
    replay.step(step);
    state.after = read();
    const std::vector<uint16_t> &cells = forms[section->chunk.forms()[step.local_form]].cells;
    for (const rxt::Register &entry : registers)
        state.is_set.push_back(
            std::any_of(cells.begin(), cells.end(), [&](uint16_t cell)
                        { return unsigned(cell - entry.cell) < entry.cells(); }));
    state.is_certain = config.has(Capability::external_registers);
    return state;
}

MemoryState StateReader::memory(uint64_t event, Moment moment, uint64_t address, uint64_t size,
                                Progress *progress) const
{
    using rxt::Capability;
    const rxt::Config &config = store_.recording().config();
    if (!config.has(Capability::reads) && !config.has(Capability::writes))
        throw UnavailableError("the recording has no memory accesses");
    return Search(*this, event, moment, address, size, progress).run();
}
} // namespace chernobog::trace
