#include "history.hpp"
#include <algorithm>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
bool has_code(const rxt::Event &event, uint16_t code) { return uint16_t(event.code) == code; }

// Whether an event changes where the next instructions run.
bool is_move(const rxt::Event &event)
{
    return has_code(event, rxt::system_code::process) ||
           has_code(event, rxt::system_code::translation) ||
           has_code(event, rxt::system_code::privilege);
}

// Translation tables that a chunk names.
struct TranslationUse
{
    rxt::TranslationEvent translation;
    uint64_t instructions = 0;
    // Positions in the chunk.
    uint32_t first = 0, last = 0;

    void add(uint32_t begin, uint32_t end)
    {
        if (begin == end)
            return;
        if (!instructions)
            first = begin;
        instructions += end - begin;
        last = end - 1;
    }
};

// What a chunk says, before it is known what happened before it.
struct ChunkFacts
{
    struct Change
    {
        uint32_t position;
        rxt::SystemEvent event;
    };
    // Processes, images, mappings and ends, in their order.
    std::vector<Change> changes;
    // A machine can change its tables very often, but there are few different
    // ones.
    std::vector<TranslationUse> translations;
    // Instructions before the first change of the tables.
    uint32_t before_translation = 0;
    std::optional<size_t> last_translation;
    std::optional<uint64_t> last_privilege;
    // Whether instructions after the first one can have another address space.
    bool changes_space = false;
    ChunkKinds kinds;
    // Memory whose contents events tell.
    std::vector<AddressRange> contents;
};

// Sorts ranges, and joins those that have no gap between them.
void join(std::vector<AddressRange> &ranges)
{
    std::sort(ranges.begin(), ranges.end(), [](const AddressRange &left, const AddressRange &right)
              { return left.first < right.first; });
    size_t count = 0;
    for (const AddressRange &range : ranges)
    {
        AddressRange *last = count ? &ranges[count - 1] : nullptr;
        if (last && (range.first <= last->last || range.first - last->last == 1))
            last->last = std::max(last->last, range.last);
        else
            ranges[count++] = range;
    }
    ranges.resize(count);
    ranges.shrink_to_fit();
}

void add_kind(const rxt::Chunk &chunk, const rxt::Event &event, ChunkKinds &kinds)
{
    const std::optional<Kind> kind = kind_of(event);
    if (!kind)
        return;
    if (event.position >= chunk.instructions())
        kinds.end.insert(*kind);
    else if (!event.position)
        kinds.start.insert(*kind);
    else
        kinds.inside.insert(*kind);
}
} // namespace

// Goes through the lanes, an origin before the lanes that separated from it.
class History::Builder
{
  public:
    Builder(History &history, Progress *progress) : history_(history), store_(history.store_)
    {
        const size_t segments = store_.segments().size();
        facts_.resize(segments);
        if (progress)
            progress->start(segments);
        for_each_parallel(segments,
                          [&](size_t segment)
                          {
                              Progress::step(progress, 1);
                              facts_[segment] = read(store_.chunk(segment));
                          });
        history_.segments_.resize(segments);
        history_.lanes_.resize(store_.recording().lanes().size());
        states_.resize(history_.lanes_.size());
        for (uint32_t lane = 0; lane < states_.size(); ++lane)
            add_lane(lane);
    }

  private:
    enum class State : uint8_t
    {
        unknown,
        open,
        done
    };

    static ChunkFacts read(const rxt::Chunk &chunk);
    void add_lane(uint32_t lane);
    void copy_origin(uint32_t lane, const rxt::Origin &origin);
    void add_segment(size_t segment);
    void change(const rxt::SystemEvent &event, uint64_t instruction);
    void enter_process(const rxt::ProcessEvent &event, uint64_t instruction);
    void end_space(uint32_t space, uint64_t instruction,
                   const std::optional<rxt::Ending> &ending = std::nullopt);
    uint32_t find_translation(const rxt::TranslationEvent &event);
    // Adds instructions of a segment to an address space.
    void count(const std::optional<uint32_t> &space, const Store::Segment &segment, uint32_t begin,
               uint32_t end);

    AddressSpace::OfProcess &owner(uint32_t space)
    {
        return std::get<AddressSpace::OfProcess>(history_.spaces_[space].owner);
    }

    History &history_;
    const Store &store_;
    std::vector<ChunkFacts> facts_;
    std::vector<State> states_;

    // The state of the lane that is being added.
    uint32_t lane_ = 0;
    Setting setting_;
    // Live address spaces by their number and by their process, and loaded
    // images by the number of the module.
    std::unordered_map<uint64_t, uint32_t> spaces_, processes_, images_;
};

ChunkFacts History::Builder::read(const rxt::Chunk &chunk)
{
    ChunkFacts facts;
    std::map<TranslationKey, size_t> known;
    uint32_t since = 0;
    const auto leave = [&](uint32_t position)
    {
        if (facts.last_translation)
            facts.translations[*facts.last_translation].add(since, position);
        else
            facts.before_translation = position;
        since = position;
    };
    for (const rxt::Event &event : chunk.events())
    {
        add_kind(chunk, event, facts.kinds);
        switch (uint16_t(event.code))
        {
        case rxt::system_code::process:
            facts.changes_space |= event.position && event.position < chunk.instructions();
            [[fallthrough]];
        case rxt::system_code::loaded:
        case rxt::system_code::unloaded:
        case rxt::system_code::mapped:
        case rxt::system_code::unmapped:
        case rxt::system_code::is_protected:
        case rxt::system_code::thread:
        case rxt::system_code::process_ended:
            facts.changes.push_back({event.position, *rxt::decode_system_event(event)});
            break;
        case rxt::system_code::translation:
        {
            facts.changes_space |= event.position && event.position < chunk.instructions();
            const auto translation =
                std::get<rxt::TranslationEvent>(*rxt::decode_system_event(event));
            leave(event.position);
            const auto [entry, is_new] =
                known.try_emplace(key_of(translation), facts.translations.size());
            if (is_new)
                facts.translations.push_back({translation, 0, 0, 0});
            facts.last_translation = entry->second;
            break;
        }
        case rxt::system_code::privilege:
            facts.last_privilege =
                std::get<rxt::PrivilegeEvent>(*rxt::decode_system_event(event)).level;
            break;
        case rxt::system_code::contents:
        {
            const auto told = std::get<rxt::ContentsEvent>(*rxt::decode_system_event(event));
            if (told.length)
                facts.contents.push_back({told.address, told.length - 1 > ~told.address
                                                            ? ~uint64_t(0)
                                                            : told.address + (told.length - 1)});
            break;
        }
        default:
            break;
        }
    }
    join(facts.contents);
    leave(chunk.instructions());
    return facts;
}

void History::Builder::add_lane(uint32_t number)
{
    if (states_[number] == State::done)
        return;
    if (states_[number] == State::open)
        fail_invalid("lane that is its own origin");
    states_[number] = State::open;
    const rxt::Lane &lane = store_.recording().lanes()[number];
    std::optional<uint32_t> origin;
    if (lane.origin)
    {
        const rxt::Lane *found = store_.recording().find_lane(lane.origin->lane);
        if (!found)
            fail_invalid("lane without its origin");
        origin = uint32_t(found - store_.recording().lanes().data());
        add_lane(*origin);
    }
    lane_ = number;
    setting_ = {};
    spaces_.clear();
    processes_.clear();
    images_.clear();
    LaneState &state = history_.lanes_[number];
    state.first_space = history_.spaces_.size();
    state.first_image = history_.images_.size();
    state.first_mapping = history_.mappings_.size();
    if (origin)
        copy_origin(*origin, *lane.origin);
    for (const uint32_t segment : store_.lane(number).segments)
        add_segment(segment);
    state.end_space = history_.spaces_.size();
    state.end_image = history_.images_.size();
    state.end_mapping = history_.mappings_.size();
    states_[number] = State::done;
}

// The lane begins with what the origin has after its events at positions before
// the separation. Those at the separation do not count.
void History::Builder::copy_origin(uint32_t number, const rxt::Origin &origin)
{
    const LaneState from = history_.lanes_[number];
    const uint64_t cut = origin.instruction;
    const auto is_alive = [cut](uint64_t begin, const std::optional<uint64_t> &end)
    { return begin < cut && !(end && *end < cut); };
    std::unordered_map<uint32_t, uint32_t> copies;
    for (size_t at = from.first_space; at < from.end_space; ++at)
    {
        const AddressSpace::OfProcess *space = history_.spaces_[at].process();
        if (!space || !is_alive(space->begin, space->end))
            continue;
        AddressSpace::OfProcess copy;
        copy.lane = lane_;
        copy.process = space->process;
        copy.number = space->number;
        copy.is_copy = true;
        const uint32_t index = uint32_t(history_.spaces_.size());
        history_.spaces_.push_back({copy, 0, 0, 0});
        copies.emplace(uint32_t(at), index);
        spaces_[copy.number] = index;
        processes_[copy.process] = index;
    }
    for (size_t at = from.first_image; at < from.end_image; ++at)
    {
        LoadedImage image = history_.images_[at];
        if (!is_alive(image.begin, image.end))
            continue;
        if (image.space)
        {
            const auto copy = copies.find(*image.space);
            if (copy == copies.end())
                continue;
            image.space = copy->second;
        }
        image.lane = lane_;
        image.begin = 0;
        image.end.reset();
        image.is_copy = true;
        images_[image.module.number] = uint32_t(history_.images_.size());
        history_.images_.push_back(std::move(image));
    }
    for (size_t at = from.first_mapping; at < from.end_mapping; ++at)
    {
        MappingChange change = history_.mappings_[at];
        if (change.instruction >= cut)
            break;
        if (change.space)
        {
            const auto copy = copies.find(*change.space);
            if (copy == copies.end())
                continue;
            change.space = copy->second;
        }
        change.instruction = 0;
        history_.mappings_.push_back(std::move(change));
    }
    if (!cut)
        return;
    const std::optional<size_t> last = store_.recording().lanes()[number].chunk_of(cut - 1);
    if (!last)
        return;
    const uint32_t segment = store_.lane(number).segments[*last];
    const rxt::Chunk chunk = store_.chunk(segment);
    setting_ = history_.segments_[segment].start;
    for (const rxt::Event &event : chunk.events())
        if (chunk.base() + event.position < cut)
            history_.apply(number, event, setting_);
    // A process of the origin that has another address space by now is gone.
    if (setting_.space && history_.spaces_[*setting_.space].process())
    {
        const auto copy = copies.find(*setting_.space);
        setting_.space =
            copy == copies.end() ? std::nullopt : std::optional<uint32_t>(copy->second);
    }
}

void History::Builder::add_segment(size_t number)
{
    const Store::Segment &segment = store_.segments()[number];
    const uint64_t base = store_.recording().lanes()[segment.lane].chunks[segment.chunk].base;
    ChunkFacts &facts = facts_[number];
    SegmentState &state = history_.segments_[number];
    state.start = setting_;
    state.contents = std::move(facts.contents);
    uint32_t since = 0;
    std::optional<uint32_t> first;
    const auto leave = [&](uint32_t position)
    {
        if (!since && position)
            first = setting_.space;
        count(setting_.space, segment, since, position);
        since = position;
    };
    for (const ChunkFacts::Change &change : facts.changes)
    {
        if (std::holds_alternative<rxt::ProcessEvent>(change.event))
            leave(change.position);
        this->change(change.event, base + change.position);
    }
    if (facts.last_translation)
    {
        // A lane has either processes or tables.
        leave(facts.before_translation);
        for (const TranslationUse &use : facts.translations)
        {
            const uint32_t space = find_translation(use.translation);
            if (!use.instructions)
                continue;
            AddressSpace &entry = history_.spaces_[space];
            const uint64_t begin = segment.first + use.first, last = segment.first + use.last;
            entry.first = entry.instructions ? std::min(entry.first, begin) : begin;
            entry.last = std::max(entry.last, last);
            entry.instructions += use.instructions;
            if (!use.first)
                first = space;
        }
        setting_.space = find_translation(facts.translations[*facts.last_translation].translation);
    }
    else
        leave(segment.instructions);
    if (facts.last_privilege)
        setting_.privilege = facts.last_privilege;
    state.space = first;
    state.is_only_space = !facts.changes_space;
    state.kinds = facts.kinds;
    history_.kinds_ = history_.kinds_ | facts.kinds.all();
}

void History::Builder::count(const std::optional<uint32_t> &space, const Store::Segment &segment,
                             uint32_t begin, uint32_t end)
{
    if (!space || begin >= end)
        return;
    AddressSpace &entry = history_.spaces_[*space];
    const uint64_t first = segment.first + begin, last = segment.first + end - 1;
    entry.first = entry.instructions ? std::min(entry.first, first) : first;
    entry.last = std::max(entry.last, last);
    entry.instructions += end - begin;
}

uint32_t History::Builder::find_translation(const rxt::TranslationEvent &event)
{
    const auto [entry, is_new] =
        history_.translations_.try_emplace(key_of(event), uint32_t(history_.spaces_.size()));
    if (is_new)
        history_.spaces_.push_back({event, 0, 0, 0});
    return entry->second;
}

void History::Builder::change(const rxt::SystemEvent &event, uint64_t instruction)
{
    if (const auto *process = std::get_if<rxt::ProcessEvent>(&event))
        enter_process(*process, instruction);
    else if (const auto *module = std::get_if<rxt::Module>(&event))
    {
        LoadedImage image;
        image.module = *module;
        image.lane = lane_;
        if (setting_.space && history_.spaces_[*setting_.space].process())
            image.space = setting_.space;
        image.begin = instruction;
        for (const auto &entry : images_)
        {
            LoadedImage &other = history_.images_[entry.second];
            const bool can_meet = !other.space || !image.space || other.space == image.space;
            if (can_meet && (image.contains(other.module.base) || other.contains(module->base)))
                other.is_covered = true;
        }
        images_[module->number] = uint32_t(history_.images_.size());
        history_.images_.push_back(std::move(image));
    }
    else if (const auto *unloaded = std::get_if<rxt::UnloadEvent>(&event))
    {
        const auto image = images_.find(unloaded->module);
        if (image == images_.end())
            return;
        history_.images_[image->second].end = instruction;
        images_.erase(image);
    }
    else if (const auto *mapped = std::get_if<rxt::MapEvent>(&event))
        history_.mappings_.push_back({setting_.space, instruction, *mapped});
    else if (const auto *unmapped = std::get_if<rxt::UnmapEvent>(&event))
        history_.mappings_.push_back({setting_.space, instruction, *unmapped});
    else if (const auto *is_protected = std::get_if<rxt::ProtectEvent>(&event))
        history_.mappings_.push_back({setting_.space, instruction, *is_protected});
    else if (const auto *thread = std::get_if<rxt::ThreadEvent>(&event))
    {
        if (thread->ending)
            history_.thread_ends_.push_back({lane_, thread->context, *thread->ending});
    }
    else if (const auto *process_end = std::get_if<rxt::ProcessEndEvent>(&event))
    {
        const auto space = processes_.find(process_end->process);
        if (space != processes_.end())
            end_space(space->second, instruction, process_end->ending);
    }
}

void History::Builder::enter_process(const rxt::ProcessEvent &event, uint64_t instruction)
{
    const auto known = spaces_.find(event.space);
    uint32_t space = 0;
    if (known != spaces_.end())
    {
        space = known->second;
        AddressSpace::OfProcess &entry = owner(space);
        if (entry.process != event.process && entry.is_copy)
        {
            // The process that was forked has the copy, not its parent.
            processes_.erase(entry.process);
            entry.process = event.process;
        }
    }
    else
    {
        AddressSpace::OfProcess entry;
        entry.lane = lane_;
        entry.process = event.process;
        entry.number = event.space;
        entry.begin = instruction;
        space = uint32_t(history_.spaces_.size());
        history_.spaces_.push_back({entry, 0, 0, 0});
        spaces_[event.space] = space;
    }
    const auto before = processes_.find(event.process);
    if (before != processes_.end() && before->second != space)
        end_space(before->second, instruction);
    processes_[event.process] = space;
    setting_.space = space;
}

void History::Builder::end_space(uint32_t space, uint64_t instruction,
                                 const std::optional<rxt::Ending> &ending)
{
    AddressSpace::OfProcess &entry = owner(space);
    entry.end = instruction;
    entry.ending = ending;
    spaces_.erase(entry.number);
    processes_.erase(entry.process);
    for (auto image = images_.begin(); image != images_.end();)
        if (history_.images_[image->second].space == space)
        {
            history_.images_[image->second].end = instruction;
            image = images_.erase(image);
        }
        else
            ++image;
}

History::History(const Store &store, Progress *progress) : store_(store)
{
    Builder(*this, progress);
}

History::TranslationKey History::key_of(const rxt::TranslationEvent &event)
{
    const rxt::Tables tables = event.tables.value_or(rxt::Tables());
    return {event.tables.has_value(), tables.root, tables.upper, tables.tag};
}

void History::apply(uint32_t lane, const rxt::Event &event, Setting &setting) const
{
    if (!is_move(event))
        return;
    const rxt::SystemEvent decoded = *rxt::decode_system_event(event);
    if (const auto *privilege = std::get_if<rxt::PrivilegeEvent>(&decoded))
        setting.privilege = privilege->level;
    else
        setting.space = find_space(lane, decoded);
}

std::optional<rxt::Tables> History::tables(const Setting &setting) const
{
    const rxt::TranslationEvent *translation =
        setting.space ? spaces_[*setting.space].translation() : nullptr;
    return translation ? translation->tables : std::nullopt;
}

std::optional<uint32_t> History::find_space(uint32_t lane, const rxt::SystemEvent &event) const
{
    if (const auto *translation = std::get_if<rxt::TranslationEvent>(&event))
    {
        const auto found = translations_.find(key_of(*translation));
        return found == translations_.end() ? std::nullopt : std::optional<uint32_t>(found->second);
    }
    const auto *process = std::get_if<rxt::ProcessEvent>(&event);
    const LaneState &state = lanes_[lane];
    for (size_t at = state.end_space; process && at-- > state.first_space;)
    {
        const AddressSpace::OfProcess *space = spaces_[at].process();
        if (space && space->number == process->space)
            return uint32_t(at);
    }
    return std::nullopt;
}

std::optional<uint32_t> History::find_module(uint32_t lane, uint64_t number) const
{
    const LaneState &state = lanes_[lane];
    for (size_t at = state.end_image; at-- > state.first_image;)
        if (images_[at].module.number == number)
            return uint32_t(at);
    return std::nullopt;
}

std::optional<uint64_t> History::find_origin(uint32_t lane,
                                             const std::optional<uint32_t> &space) const
{
    const std::vector<rxt::Lane> &lanes = store_.recording().lanes();
    const AddressSpace::OfProcess *const process = space ? spaces_[*space].process() : nullptr;
    const std::optional<rxt::Origin> &origin = lanes[lane].origin;
    if (!process || !process->is_copy || !origin || !origin->instruction)
        return std::nullopt;
    const auto found = std::find_if(lanes.begin(), lanes.end(), [&](const rxt::Lane &entry)
                                    { return entry.id == origin->lane; });
    if (found == lanes.end())
        return std::nullopt;
    return store_.event_of(uint32_t(found - lanes.begin()), origin->instruction - 1);
}

std::optional<MappedMemory> History::find_memory(uint32_t lane, uint64_t instruction,
                                                 const std::optional<uint32_t> &space,
                                                 uint64_t address) const
{
    const LaneState &state = lanes_[lane];
    const auto is_wanted = [&](const MappingChange &change)
    { return change.space == space && change.contains(address); };
    size_t after = state.first_mapping;
    while (after < state.end_mapping && mappings_[after].instruction <= instruction)
        ++after;
    MappedMemory memory;
    bool has_access = false;
    for (size_t at = after; at-- > state.first_mapping && !memory.source;)
    {
        const MappingChange &change = mappings_[at];
        if (!is_wanted(change))
            continue;
        if (std::holds_alternative<rxt::UnmapEvent>(change.event))
            return std::nullopt;
        if (const auto *protection = std::get_if<rxt::ProtectEvent>(&change.event))
        {
            if (!has_access)
                memory.access = protection->access;
            has_access = true;
            continue;
        }
        memory.source = &std::get<rxt::MapEvent>(change.event);
        memory.begin = change.instruction;
        // A protection does not tell whether the memory is shared.
        const uint8_t kept = has_access ? rxt::access::shared : rxt::access::all;
        memory.access = uint8_t((memory.access & ~kept) | (memory.source->access & kept));
    }
    if (!memory.source)
        return std::nullopt;
    for (size_t at = after; at < state.end_mapping && !memory.end; ++at)
        if (is_wanted(mappings_[at]) &&
            !std::holds_alternative<rxt::ProtectEvent>(mappings_[at].event))
            memory.end = mappings_[at].instruction;
    return memory;
}

bool History::has_contents(size_t segment, uint64_t address, uint64_t size) const
{
    const std::vector<AddressRange> &ranges = segments_[segment].contents;
    const auto range =
        std::partition_point(ranges.begin(), ranges.end(),
                             [address](const AddressRange &entry) { return entry.last < address; });
    return range != ranges.end() && range->first <= address + (size - 1);
}

KindSet History::kinds_before(size_t segment) const
{
    const Store::Segment &place = store_.segments()[segment];
    const std::vector<uint32_t> &segments = store_.lane(place.lane).segments;
    KindSet kinds = chunk_kinds(segment).start;
    // Chunks without instructions can lie between two instructions.
    for (uint32_t chunk = place.chunk; chunk-- > 0;)
    {
        kinds = kinds | chunk_kinds(segments[chunk]).end;
        if (store_.segments()[segments[chunk]].instructions)
            break;
    }
    return kinds;
}

KindSet History::kinds_after(size_t segment) const
{
    const Store::Segment &place = store_.segments()[segment];
    const std::vector<uint32_t> &segments = store_.lane(place.lane).segments;
    KindSet kinds = chunk_kinds(segment).end;
    for (uint32_t chunk = place.chunk + 1; chunk < segments.size(); ++chunk)
    {
        const ChunkKinds &after = chunk_kinds(segments[chunk]);
        if (store_.segments()[segments[chunk]].instructions)
            return kinds | after.start;
        kinds = kinds | after.end;
    }
    return kinds;
}

std::vector<Stay> History::stays(size_t segment, const rxt::Chunk &chunk) const
{
    const uint32_t lane = store_.segments()[segment].lane;
    std::vector<Stay> stays;
    Stay stay;
    stay.setting = segments_[segment].start;
    const auto leave = [&](uint32_t position)
    {
        if (position == stay.begin)
            return;
        stay.end = position;
        if (!stays.empty() && stays.back().setting == stay.setting)
            stays.back().end = position;
        else
            stays.push_back(stay);
        stay.begin = position;
    };
    for (const rxt::Event &event : chunk.events())
        if (is_move(event))
        {
            leave(event.position);
            apply(lane, event, stay.setting);
        }
    leave(chunk.instructions());
    return stays;
}

std::optional<std::optional<uint32_t>> History::only_space(size_t segment) const
{
    const SegmentState &state = segments_[segment];
    if (!state.is_only_space)
        return std::nullopt;
    return state.space;
}

std::optional<uint32_t> History::find_image(uint32_t lane, uint64_t instruction,
                                            const std::optional<uint32_t> &space,
                                            uint64_t address) const
{
    const LaneState &state = lanes_[lane];
    for (size_t at = state.end_image; at-- > state.first_image;)
    {
        const LoadedImage &image = images_[at];
        if (image.contains(address) && image.is_loaded_at(instruction) &&
            (!image.space || image.space == space))
            return uint32_t(at);
    }
    return std::nullopt;
}

Setting SettingReader::setting(uint64_t event)
{
    const size_t segment = store_.segment_of(event);
    if (segment_ != segment)
    {
        stays_ = history_.stays(segment, store_.chunk(segment));
        segment_ = segment;
    }
    const uint64_t position = event - store_.segments()[segment].first;
    const auto after =
        std::upper_bound(stays_.begin(), stays_.end(), position,
                         [](uint64_t wanted, const Stay &stay) { return wanted < stay.begin; });
    return (after - 1)->setting;
}

std::optional<uint32_t> SettingReader::image(const Execution &execution, const Setting &setting)
{
    return history_.find_image(execution.lane, execution.instruction, setting.space,
                               execution.form->address);
}
} // namespace chernobog::trace
