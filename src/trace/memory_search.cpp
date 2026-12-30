#include "memory_search.hpp"
#include "accesses.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Most chunks that are restored at the same time.
constexpr size_t largest_batch = 32;
// Instructions that are worth more than one thread.
constexpr uint64_t least_shared_work = 200'000;
// Views that are checked one by one.
constexpr size_t few_views = 8;

uint32_t time_before(uint32_t position) { return 2 * position; }
uint32_t time_of(uint32_t position) { return 2 * position + 1; }

uint64_t page_of(uint64_t address) { return address >> rxt::page_bits; }
size_t offset_of(uint64_t address) { return size_t(address % rxt::page_size); }

// Whether two ranges have a common byte. The first one can wrap around.
bool do_meet(uint64_t address, uint64_t size, uint64_t other, uint64_t other_size)
{
    return address - other < other_size || other - address < size;
}
} // namespace

// One thing that a chunk tells about memory.
struct MemorySearch::Touch
{
    enum class Kind : uint8_t
    {
        read,
        write,
        // By something other than the instructions.
        change,
        // Nothing has changed, but the recorder has looked at the memory.
        contents,
        // Execution was left out, so that all memory may be different.
        gap
    };
    Kind kind = Kind::read;
    Time time = 0;
    uint64_t address = 0, size = 0;
    // Null when they were not observed.
    const uint8_t *bytes = nullptr;

    // Whether it tells what was there before.
    bool is_look() const { return kind == Kind::read || kind == Kind::contents; }
    // The bytes of a view that it is about, counted from the start of the view.
    struct Part
    {
        uint64_t begin = 0, end = 0;
        bool empty() const { return begin == end; }
    };
    Part find_part(const View &view) const
    {
        const uint64_t offset = address - view.address, ahead = view.address - address;
        if (offset < view.size)
            return {offset, size > view.size - offset ? view.size : offset + size};
        if (ahead < size)
            return {0, std::min<uint64_t>(view.size, size - ahead)};
        return {};
    }
};

// Where the instructions of a chunk see the wanted bytes. This follows the
// events of the chunk.
class MemorySearch::Views
{
  public:
    Views(const MemorySearch &search, size_t segment)
        : search_(search), chunk_(search.store_.segments()[segment].chunk),
          setting_(search.history_.start(segment))
    {
        if (!search_.translations_)
            return;
        for (const View &place : search_.places_)
        {
            lowest_ = std::min(lowest_, offset_of(place.address));
            highest_ = std::max(highest_, offset_of(place.address) + place.size);
        }
    }

    // Takes the event with this number into account.
    void pass(const rxt::Event &event, size_t number)
    {
        const std::optional<uint32_t> space = setting_.space;
        search_.history_.apply(search_.lane_, event, setting_);
        events_ = number + 1;
        const bool is_about_pages = uint16_t(event.code) == rxt::system_code::page ||
                                    event.code == rxt::EventCode::window ||
                                    event.code == rxt::EventCode::gap ||
                                    event.code == rxt::EventCode::memory_unknown;
        is_stale_ |= space != setting_.space || (search_.translations_ && is_about_pages);
    }

    // Whether an event about all memory of the address space is about the wanted
    // one, too.
    bool is_here() const { return search_.translations_ || setting_.space == search_.space_; }

    // Calls `visit` for each view that has a byte of the range.
    template <typename Visit> void each(uint64_t address, uint64_t size, Visit visit)
    {
        if (search_.translations_)
        {
            // Mostly this is enough to know that there is none.
            const size_t offset = offset_of(address);
            if (size <= rxt::page_size - offset && (offset >= highest_ || offset + size <= lowest_))
                return;
        }
        if (is_stale_)
            update();
        const bool wraps = size && size - 1 > ~address;
        if (views_.size() <= few_views || wraps)
        {
            for (const View &view : views_)
                if (do_meet(address, size, view.address, view.size))
                    visit(view);
            return;
        }
        // No two of them have a common address.
        auto view = std::partition_point(views_.begin(), views_.end(), [&](const View &other)
                                         { return other.address + (other.size - 1) < address; });
        for (; view != views_.end() && do_meet(address, size, view->address, view->size); ++view)
            visit(*view);
    }

  private:
    void update()
    {
        is_stale_ = false;
        views_.clear();
        if (!search_.translations_)
        {
            if (setting_.space == search_.space_)
                views_ = search_.places_;
            return;
        }
        const Translations &translations = *search_.translations_;
        const std::optional<rxt::Tables> tables = search_.history_.tables(setting_);
        const Translations::Time now = Translations::time_at(chunk_, events_);
        for (const View &place : search_.places_)
        {
            const uint64_t frame = page_of(place.address);
            for (const Translations::Use &use : translations.uses(search_.lane_, frame))
            {
                if (!use.holds_at(now))
                    continue;
                // Other tables can have the page, or others that count first.
                const auto found = translations.find(search_.lane_, tables, use.number, now);
                if (found && !found->is_device && found->frame == frame)
                    views_.push_back({use.number << rxt::page_bits | offset_of(place.address),
                                      place.size, place.first});
            }
        }
        std::sort(views_.begin(), views_.end(), [](const View &first, const View &second)
                  { return first.address < second.address; });
        // Several kinds of tables can say the same.
        const auto is_same = [](const View &first, const View &second)
        { return first.address == second.address; };
        views_.erase(std::unique(views_.begin(), views_.end(), is_same), views_.end());
    }

    const MemorySearch &search_;
    const uint32_t chunk_;
    Setting setting_;
    // How many events have happened.
    size_t events_ = 0;
    bool is_stale_ = true;
    // In ascending order of their addresses.
    std::vector<View> views_;
    // The wanted bytes of all pages of a machine have their offsets in the page
    // from `lowest_` to before `highest_`.
    size_t lowest_ = rxt::page_size, highest_ = 0;
};

MemorySearch::MemorySearch(const Store &store, uint64_t event, Moment moment, const Range &range,
                           Progress *progress)
    : store_(store), history_(store_.history(progress)), progress_(progress), event_(event)
{
    const rxt::Config &config = store_.recording().config();
    if (config.has(rxt::Capability::translations))
        translations_ = &store_.translations(progress);
    has_changes_ = config.has(rxt::Capability::reads) && config.has(rxt::Capability::writes) &&
                   config.has(rxt::Capability::external_writes);
    const size_t segment = store_.segment_of(event);
    const Store::Segment &place = store_.segments()[segment];
    lane_ = place.lane;
    chunk_ = place.chunk;
    const uint32_t position = uint32_t(event - place.first);
    time_ = moment == Moment::before ? time_of(position) : time_before(position + 1);
    const std::shared_ptr<const Section> section = store_.section(segment);
    instruction_ = section->chunk.base() + position;
    Setting setting = history_.start(segment);
    const std::vector<rxt::Event> &events = section->chunk.events();
    size_t passed = 0;
    for (; passed < events.size() && events[passed].position <= position; ++passed)
        history_.apply(lane_, events[passed], setting);
    space_ = setting.space;
    find_parts(range, setting, Translations::time_at(chunk_, passed));
    find_open();
}

void MemorySearch::find_parts(const Range &range, const Setting &setting, Translations::Time moment)
{
    if (!translations_)
    {
        bytes_.resize(size_t(range.size));
        parts_.push_back({range.address, bytes_.size(), std::nullopt, size_t(0), Absence::unseen});
        places_.push_back({range.address, bytes_.size(), 0});
        open_.resize((bytes_.size() + 63) / 64);
        return;
    }
    const std::optional<rxt::Tables> tables = history_.tables(setting);
    for (uint64_t done = 0; done < range.size;)
    {
        Part part;
        part.address = range.address + done;
        part.size =
            size_t(std::min<uint64_t>(range.size - done, rxt::page_size - offset_of(part.address)));
        done += part.size;
        if (range.is_physical)
            part.physical = part.address;
        else if (const auto place =
                     translations_->find(lane_, tables, page_of(part.address), moment))
        {
            part.physical = place->frame << rxt::page_bits | offset_of(part.address);
            if (place->is_device)
                part.absence = Absence::device;
        }
        if (part.physical && part.absence != Absence::device)
            places_.push_back({*part.physical, part.size, 0});
        parts_.push_back(part);
    }
    // Two virtual pages can be the same physical one, but no byte is searched
    // twice.
    std::sort(places_.begin(), places_.end(),
              [](const View &first, const View &second) { return first.address < second.address; });
    size_t count = 0;
    for (const View &place : places_)
    {
        View *last = count ? &places_[count - 1] : nullptr;
        if (last && page_of(last->address) == page_of(place.address))
            last->size = std::max(last->size, size_t(place.address - last->address) + place.size);
        else
            places_[count++] = place;
    }
    places_.resize(count);
    size_t size = 0;
    for (View &place : places_)
    {
        place.first = size;
        size += place.size;
    }
    for (Part &part : parts_)
    {
        if (!part.physical || part.absence == Absence::device)
            continue;
        const auto place = std::upper_bound(places_.begin(), places_.end(), *part.physical,
                                            [](uint64_t wanted, const View &other)
                                            { return wanted < other.address; }) -
                           1;
        part.first = place->first + size_t(*part.physical - place->address);
    }
    bytes_.resize(size);
    open_.resize((size + 63) / 64);
}

MemoryState MemorySearch::run()
{
    search_event();
    search_back();
    search_ahead();
    return describe();
}

void MemorySearch::find_open()
{
    std::fill(open_.begin(), open_.end(), 0);
    for (size_t at = 0; at < bytes_.size(); ++at)
        open_[at / 64] |= uint64_t(bytes_[at].status == Status::open) << (at % 64);
}

bool MemorySearch::has_open(const View &view, uint64_t page, size_t begin, size_t end) const
{
    const uint64_t base = page << rxt::page_bits;
    const uint64_t first_address = std::max(base + begin, view.address);
    const uint64_t last_address = std::min(base + (end - 1), view.address + (view.size - 1));
    if (first_address > last_address)
        return false;
    const size_t first = view.first + size_t(first_address - view.address);
    const size_t last = view.first + size_t(last_address - view.address);
    for (size_t word = first / 64; word <= last / 64; ++word)
    {
        uint64_t wanted = ~uint64_t(0);
        if (word == first / 64)
            wanted &= ~uint64_t(0) << (first % 64);
        if (word == last / 64)
            wanted &= ~uint64_t(0) >> (63 - last % 64);
        if (open_[word] & wanted)
            return true;
    }
    return false;
}

void MemorySearch::fill(Scan &scan, const Touch &touch, size_t begin, size_t end,
                        const uint8_t *bytes) const
{
    const Store::Segment &segment = store_.segments()[scan.segment];
    Found found;
    found.status = bytes ? Status::known : Status::lost;
    found.absence = touch.kind == Touch::Kind::gap ? Absence::left_out : Absence::changed;
    found.evidence = touch.kind == Touch::Kind::read       ? Evidence::read
                     : touch.kind == Touch::Kind::write    ? Evidence::write
                     : touch.kind == Touch::Kind::contents ? Evidence::contents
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
        if (!touch.is_look())
            found.status = Status::lost;
        else if (touch.kind == Touch::Kind::contents)
            found.evidence = Evidence::later_contents;
        else if (found.event != event_)
            found.evidence = Evidence::later_read;
    }
    for (size_t at = begin; at < end; ++at)
    {
        Found &byte = scan.bytes[at];
        if (byte.status == Status::done || (scan.is_ahead && byte.status != Status::open))
            continue;
        scan.open -= byte.status == Status::open;
        byte = found;
        if (found.status == Status::known)
            byte.value = bytes[at - begin];
    }
}

void MemorySearch::apply_everywhere(Scan &scan, const Touch &touch) const
{
    if (touch.time >= scan.begin && touch.time < scan.end)
        fill(scan, touch, 0, bytes_.size(), nullptr);
}

void MemorySearch::apply(Scan &scan, const Touch &touch, const View &view) const
{
    if (touch.time < scan.begin || touch.time >= scan.end)
        return;
    const Touch::Part part = touch.find_part(view);
    if (part.empty() || (touch.is_look() && !touch.bytes))
        return;
    fill(scan, touch, view.first + size_t(part.begin), view.first + size_t(part.end),
         touch.bytes ? touch.bytes + (view.address + part.begin - touch.address) : nullptr);
}

void MemorySearch::apply_contents(Scan &scan, const Touch &touch,
                                  std::optional<rxt::ContentsPlace> place,
                                  rxt::ContentsReader &contents, const View &view) const
{
    static constexpr uint8_t zeros[rxt::page_size] = {};
    if (touch.time < scan.begin || touch.time >= scan.end)
        return;
    const Touch::Part part = touch.find_part(view);
    if (place)
        place->offset += view.address + part.begin - touch.address;
    for (uint64_t at = part.begin; at < part.end;)
    {
        const Bytes bytes = place ? contents.read(*place) : Bytes(zeros, sizeof zeros);
        // The file can lack them.
        if (!bytes.size)
            return;
        const uint64_t size = std::min<uint64_t>(part.end - at, bytes.size);
        fill(scan, touch, view.first + size_t(at), view.first + size_t(at + size), bytes.data);
        at += size;
        if (place)
            place->offset += size;
    }
}

void MemorySearch::run_scan(Scan &scan) const
{
    Progress::check(progress_);
    scan.bytes.resize(bytes_.size());
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status != Status::open)
            scan.bytes[at].status = Status::done;
        else
            ++scan.open;
    const rxt::Chunk chunk = store_.chunk(scan.segment);
    const std::vector<rxt::Event> &events = chunk.events();
    Views views(*this, scan.segment);
    rxt::ContentsReader contents(store_.recording());
    size_t next = 0;
    const auto touch_all = [&](const Touch &touch)
    { views.each(touch.address, touch.size, [&](const View &view) { apply(scan, touch, view); }); };
    // Applies events that have physical addresses in a machine.
    const auto pass_store = [&](const rxt::Event &event, Touch &touch)
    {
        const auto store = std::get<rxt::StoreEvent>(*rxt::decode_system_event(event));
        touch.address = store.address;
        touch.size = store.length;
        touch.bytes = store.bytes.size ? store.bytes.data : nullptr;
        for (const View &place : places_)
            apply(scan, touch, place);
    };
    const auto pass_contents = [&](const rxt::Event &event, Touch &touch)
    {
        const auto told = std::get<rxt::ContentsEvent>(*rxt::decode_system_event(event));
        touch.kind = Touch::Kind::contents;
        touch.address = told.address;
        touch.size = told.length;
        const auto show = [&](const View &view)
        { apply_contents(scan, touch, told.place, contents, view); };
        if (translations_)
            std::for_each(places_.begin(), places_.end(), show);
        else
            views.each(touch.address, touch.size, show);
    };
    // Applies the events before an instruction.
    const auto pass = [&](uint32_t position)
    {
        for (; next < events.size() && events[next].position == position; ++next)
        {
            const rxt::Event &event = events[next];
            if (event.is_transfer())
                break;
            Touch touch;
            touch.time = time_before(position);
            touch.kind = Touch::Kind::change;
            touch.address = event.value;
            switch (event.code)
            {
            case rxt::EventCode::memory:
                touch.size = event.bytes.size;
                touch.bytes = event.bytes.data;
                touch_all(touch);
                break;
            case rxt::EventCode::memory_unknown:
                touch.size = event.length;
                if (event.length != ~uint64_t(0))
                    touch_all(touch);
                else if (views.is_here())
                    apply_everywhere(scan, touch);
                break;
            case rxt::EventCode::window:
            case rxt::EventCode::gap:
                touch.kind = Touch::Kind::gap;
                apply_everywhere(scan, touch);
                break;
            default:
                if (translations_ && uint16_t(event.code) == rxt::system_code::stored)
                    pass_store(event, touch);
                else if (uint16_t(event.code) == rxt::system_code::contents)
                    pass_contents(event, touch);
                break;
            }
            views.pass(event, next);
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
    uint32_t position = 0;
    const auto visit = [&](bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        touch_all({write ? Touch::Kind::write : Touch::Kind::read, time_of(position), address, size,
                   bytes});
    };
    for (;; ++position)
    {
        if (time_before(position) < scan.end)
            pass(position);
        if (position == chunk.instructions())
            break;
        if (time_of(position) >= scan.end || (scan.is_ahead && !scan.open))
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
}

bool MemorySearch::is_used(const rxt::Index &group, size_t number) const
{
    std::shared_ptr<const rxt::UsedBytes> used;
    // Whether the chunk uses an open byte of a page, which is given by its
    // position in the index.
    const auto check = [&](size_t at, const View &view)
    {
        const rxt::Index::PageEntry &page = group.pages[at];
        if (!page.reads.contains(number) && !page.changes.contains(number))
            return false;
        if (!used)
            used = store_.used_bytes(lane_, size_t(group.first / rxt::index_group));
        const rxt::SpanLists::List spans = used->get(at, number);
        return spans.size()
                   ? std::any_of(spans.begin(), spans.end(), [&](const rxt::ByteSpan &span)
                                 { return has_open(view, page.number, span.begin, span.end); })
                   : has_open(view, page.number, 0, rxt::page_size);
    };
    const uint32_t chunk = uint32_t(group.first + number);
    for (const View &place : places_)
    {
        if (!translations_)
        {
            const uint64_t last = page_of(place.address + (place.size - 1));
            for (size_t at = group.page_from(page_of(place.address));
                 at < group.pages.size() && group.pages[at].number <= last; ++at)
                if (check(at, place))
                    return true;
            continue;
        }
        const uint64_t frame = page_of(place.address);
        if (!has_open(place, frame, 0, rxt::page_size))
            continue;
        for (const Translations::Use &use : translations_->uses(lane_, frame))
        {
            if (!use.holds_in(chunk))
                continue;
            const size_t at = group.page_from(use.number);
            if (at < group.pages.size() && group.pages[at].number == use.number &&
                check(at, {use.number << rxt::page_bits | offset_of(place.address), place.size,
                           place.first}))
                return true;
        }
    }
    return false;
}

std::optional<MemorySearch::Scan> MemorySearch::plan(uint32_t chunk) const
{
    const Store::LaneData &lane = store_.lane(lane_);
    const rxt::Index &group = lane.index[chunk / rxt::index_group];
    const size_t number = chunk % rxt::index_group;
    Scan scan;
    scan.segment = lane.segments[chunk];
    if (is_used(group, number))
    {
        const std::optional<std::optional<uint32_t>> space = history_.only_space(scan.segment);
        scan.has_accesses = translations_ || !space || *space == space_;
        return scan;
    }
    scan.has_accesses = false;
    const auto is_told = [&](const View &place)
    {
        return has_open(place, page_of(place.address), 0, offset_of(place.address) + place.size) &&
               (history_.has_contents(scan.segment, place.address, place.size) ||
                (translations_ && translations_->has_store(lane_, page_of(place.address), chunk)));
    };
    if (group.chunks[number].barrier || std::any_of(places_.begin(), places_.end(), is_told))
        return scan;
    return std::nullopt;
}

void MemorySearch::merge(const Scan &scan)
{
    for (size_t at = 0; at < bytes_.size(); ++at)
        if (bytes_[at].status == Status::open && scan.bytes[at].status != Status::open)
            bytes_[at] = scan.bytes[at];
}

void MemorySearch::run_scans(std::vector<Scan> &scans)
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
    find_open();
    scans.clear();
}

void MemorySearch::search_event()
{
    // After the event, its own accesses are the last ones in any case.
    const bool is_before = time_ % 2 != 0;
    bool is_reliable = has_changes_;
    for (const View &place : places_)
    {
        if (translations_)
            break;
        for (uint64_t next = 0; next < place.size && is_reliable;
             next += rxt::page_size - offset_of(place.address + next))
            is_reliable = !is_shared(place.address + next);
    }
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
    find_open();
}

void MemorySearch::search_back()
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

void MemorySearch::search_ahead()
{
    std::vector<Found> found = bytes_;
    for (Found &byte : bytes_)
        byte.status = byte.status == Status::known ? Status::done : Status::open;
    find_open();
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

bool MemorySearch::is_shared(uint64_t address) const
{
    const std::optional<MappedMemory> memory =
        history_.find_memory(lane_, instruction_, space_, address);
    return memory && (memory->access & rxt::access::shared);
}

MemoryState MemorySearch::describe() const
{
    MemoryState state;
    if (!translations_)
        state.mapping = history_.find_memory(lane_, instruction_, space_, parts_.front().address);
    // Joins it with the last part when the same is known about both. `next` has
    // no contents, but there is a `value` when its byte is known.
    const auto add = [&](const MemoryPart &next, std::optional<uint8_t> value)
    {
        const auto continues = [&](const MemoryPart &last)
        {
            const std::optional<uint64_t> physical =
                last.physical ? std::optional<uint64_t>(*last.physical + last.size) : std::nullopt;
            return value.has_value() == !last.bytes.empty() && next.event == last.event &&
                   next.is_certain == last.is_certain && next.physical == physical &&
                   (value ? next.evidence == last.evidence : next.absence == last.absence);
        };
        if (!state.parts.empty() && continues(state.parts.back()))
            state.parts.back().size += next.size;
        else
            state.parts.push_back(next);
        if (value)
            state.parts.back().bytes.push_back(*value);
    };
    bool is_page_shared = false;
    for (const Part &part : parts_)
    {
        if (!part.first)
        {
            MemoryPart next;
            next.address = part.address;
            next.size = part.size;
            next.physical = part.physical;
            next.absence = part.absence;
            add(next, std::nullopt);
            continue;
        }
        for (size_t at = 0; at < part.size; ++at)
        {
            const Found &byte = bytes_[*part.first + at];
            MemoryPart next;
            next.address = part.address + at;
            next.size = 1;
            if (part.physical)
                next.physical = *part.physical + at;
            if (!translations_ && (!at || !offset_of(next.address)))
                is_page_shared = has_changes_ && is_shared(next.address);
            if (byte.event != Query::no_event)
                next.event = byte.event;
            next.evidence = byte.evidence;
            next.absence = byte.absence;
            const bool is_known = byte.status == Status::known;
            const bool is_access =
                byte.evidence == Evidence::read || byte.evidence == Evidence::write;
            const bool is_own = next.event == event_ && is_access;
            next.is_certain = is_known && (is_own || (has_changes_ && !is_page_shared));
            add(next, is_known ? std::optional<uint8_t>(byte.value) : std::nullopt);
        }
    }
    return state;
}
} // namespace chernobog::trace
