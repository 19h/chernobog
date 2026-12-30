#include "calls.hpp"
#include "happenings.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Nothing is known about what lies between two instructions around these.
constexpr KindSet breaks{Kind::gap, Kind::window};
constexpr KindSet interruptions{Kind::gap, Kind::window, Kind::exception};
constexpr const char *left_out = "execution was left out in between";
constexpr const char *not_clear = "it is not clear how execution came to the end of a call";

bool is_call(rxt::Flow flow) { return flow == rxt::Flow::call || flow == rxt::Flow::indirect_call; }

// Whether the instruction had all its effects.
bool is_completed(const Execution &execution)
{
    return !execution.outcome || *execution.outcome == rxt::Outcome::emulated;
}

// The chunks of the lane in which a context runs.
class Walk
{
  public:
    Walk(const Store &store, const Execution &execution)
        : store_(store), history_(store.history()), lane_(store.lane(execution.lane)),
          context_(execution.context),
          start_(store.segments()[store.segment_of(execution.event)].chunk)
    {
    }
    size_t start() const { return start_; }
    size_t chunks() const { return lane_.segments.size(); }
    const Store::Segment &segment(size_t chunk) const
    {
        return store_.segments()[lane_.segments[chunk]];
    }

    // Null when the chunk has neither instructions of the context nor events of
    // `kinds`.
    std::shared_ptr<const Section> read(size_t chunk, KindSet kinds) const
    {
        const rxt::Index &group = lane_.index[chunk / rxt::index_group];
        const rxt::Index::ContextEntry *entry = group.find_context(context_);
        const bool runs = entry && entry->chunks.contains(chunk % rxt::index_group);
        if (!runs && !history_.chunk_kinds(lane_.segments[chunk]).all().meets(kinds))
            return nullptr;
        return store_.section(lane_.segments[chunk]);
    }

    // The first position from `begin` on at which the context runs.
    std::optional<uint32_t> find_first(const Section &section, uint32_t begin) const
    {
        for (const Span &span : section.spans)
            if (span.end > begin && span.context == context_)
                return std::max(span.begin, begin);
        return std::nullopt;
    }
    // The last one below `end`.
    std::optional<uint32_t> find_last(const Section &section, uint32_t end) const
    {
        for (auto span = section.spans.rbegin(); span != section.spans.rend(); ++span)
            if (span->begin < end && span->context == context_)
                return std::min(span->end, end) - 1;
        return std::nullopt;
    }

  private:
    const Store &store_;
    const History &history_;
    const Store::LaneData &lane_;
    uint64_t context_;
    size_t start_;
};

// The events of a chunk from a position on.
std::vector<rxt::Event>::const_iterator events_from(const Section &section, uint32_t position)
{
    const std::vector<rxt::Event> &events = section.chunk.events();
    return std::lower_bound(events.begin(), events.end(), position,
                            [](const rxt::Event &event, uint32_t wanted)
                            { return event.position < wanted; });
}

bool is_break(const rxt::Event &event)
{
    return event.code == rxt::EventCode::gap || event.code == rxt::EventCode::window;
}

bool can_follow(const Store &store, const Execution &execution)
{
    return store.recording().config().has(rxt::Capability::transitions) &&
           execution.context != rxt::unknown_context;
}

// The last instruction of the context before this one, under the same
// conditions as for `find_continuation`.
std::optional<uint64_t> find_predecessor(const Store &store, const Execution &execution)
{
    if (!can_follow(store, execution))
        return std::nullopt;
    const Walk walk(store, execution);
    for (size_t chunk = walk.start() + 1; chunk-- > 0;)
    {
        const bool is_start = chunk == walk.start();
        const std::shared_ptr<const Section> section = walk.read(chunk, breaks);
        if (!section)
            continue;
        const Store::Segment &segment = walk.segment(chunk);
        const uint32_t end =
            is_start ? uint32_t(execution.event - segment.first) : segment.instructions;
        const std::optional<uint32_t> found = walk.find_last(*section, end);
        // An event at a position comes before the instruction there.
        const auto &events = section->chunk.events();
        for (auto event = events_from(*section, found ? *found + 1 : 0);
             event != events.end() && event->position <= end; ++event)
            if (is_break(*event))
                return std::nullopt;
        if (found)
            return segment.first + *found;
    }
    return std::nullopt;
}

// The events of `kinds` in a chunk, by the instructions of the lane before which
// they are. The kinds are no outcomes.
std::vector<uint64_t> find_kinds(const Store &store, uint32_t segment, KindSet kinds)
{
    std::vector<uint64_t> found;
    if (!store.history().chunk_kinds(segment).all().meets(kinds))
        return found;
    const rxt::Chunk chunk = store.chunk(segment);
    for (const rxt::Event &event : chunk.events())
    {
        const std::optional<Kind> kind = kind_of(event);
        if (kind && kinds.contains(*kind))
            found.push_back(chunk.base() + event.position);
    }
    return found;
}

// Whether something of `kinds` happened between two instructions of a lane.
bool happened_between(const Store &store, uint32_t lane, uint64_t first, uint64_t last,
                      KindSet kinds)
{
    const rxt::Lane &chunks = store.recording().lanes()[lane];
    for (size_t chunk = *chunks.chunk_of(first); chunk <= *chunks.chunk_of(last); ++chunk)
        for (const uint64_t at : find_kinds(store, store.lane(lane).segments[chunk], kinds))
            if (at > first && at <= last)
                return true;
    return false;
}

// The first instruction of a lane behind the break that follows an instruction.
// The lane can end there.
std::optional<uint64_t> find_next_break(const Store &store, const Execution &execution)
{
    const std::vector<uint32_t> &segments = store.lane(execution.lane).segments;
    size_t chunk = *store.recording().lanes()[execution.lane].chunk_of(execution.instruction);
    for (; chunk < segments.size(); ++chunk)
        for (const uint64_t at : find_kinds(store, segments[chunk], breaks))
            if (at > execution.instruction)
                return at;
    return std::nullopt;
}

// The same for the last break before the instruction.
std::optional<uint64_t> find_last_break(const Store &store, const Execution &execution)
{
    const std::vector<uint32_t> &segments = store.lane(execution.lane).segments;
    size_t chunk = *store.recording().lanes()[execution.lane].chunk_of(execution.instruction) + 1;
    while (chunk-- > 0)
    {
        const std::vector<uint64_t> found = find_kinds(store, segments[chunk], breaks);
        for (auto at = found.rbegin(); at != found.rend(); ++at)
            if (*at <= execution.instruction)
                return *at;
    }
    return std::nullopt;
}

// How execution came to an instruction.
enum class Arrival : uint8_t
{
    // Because something returned to it.
    returned,
    other,
    // What the context did before it is not recorded.
    unseen,
    unclear
};

Arrival find_arrival(const Store &store, const Execution &execution)
{
    const Happenings around = find_happenings(store, execution.event);
    for (const Happening &happening : around.before)
        if (happening.kind == Kind::resumed)
        {
            // It says nothing about how execution came here at first.
            const auto event = rxt::decode_system_event(*happening.event);
            if (std::get<rxt::ResumeEvent>(*event).context == execution.context)
                return Arrival::unclear;
        }
    const std::optional<uint64_t> before = find_predecessor(store, execution);
    if (!before)
        return Arrival::unseen;
    const Execution previous = store.execution(*before);
    if (!is_completed(previous))
        // Its effects were undone, and it runs again.
        return previous.form->address == execution.form->address ? Arrival::other
                                                                 : Arrival::unclear;
    switch (previous.form->flow)
    {
    case rxt::Flow::ret:
    // The emulator can carry out a whole function at its first instruction, or
    // instead of it.
    case rxt::Flow::system:
    case rxt::Flow::call:
    case rxt::Flow::indirect_call:
        return Arrival::returned;
    case rxt::Flow::sequential:
    case rxt::Flow::jump:
    case rxt::Flow::conditional_jump:
        return Arrival::other;
    default:
        return Arrival::unclear;
    }
}

// Calls of a place and what comes behind them, seen by one context.
class CallSite
{
  public:
    // `target` is the address behind the calls.
    CallSite(const Store &store, const Execution &execution, uint64_t target) : target_(target)
    {
        // Instructions of different sizes can end there.
        constexpr uint64_t longest = 16;
        const Store::LaneData &lane = store.lane(execution.lane);
        auto number = std::lower_bound(
            lane.by_address.begin(), lane.by_address.end(), target - std::min(target, longest),
            [&](uint32_t form, uint64_t wanted) { return lane.forms[form].address < wanted; });
        for (; number != lane.by_address.end() && lane.forms[*number].address < target; ++number)
        {
            const rxt::Form &form = lane.forms[*number];
            if (is_call(form.flow) && form.address + form.bytes.size() == target)
                addresses_.push_back(form.address);
        }
        filter_.lane = execution.lane;
        filter_.context = execution.context;
        // The same address can have another meaning elsewhere.
        if (const auto space = SettingReader(store).setting(execution.event).space)
            filter_.spaces = {*space};
        filter_.addresses = {{target, target}};
        for (const uint64_t address : addresses_)
            filter_.addresses.push_back({address, address});
    }
    // Whether the lane has any of the calls.
    bool exists() const { return !addresses_.empty(); }
    const Filter &filter() const { return filter_; }

    bool is_call_at(const Execution &execution) const
    {
        return is_call(execution.form->flow) && is_completed(execution) &&
               execution.form->address + execution.form->bytes.size() == target_;
    }
    bool is_target(const Execution &execution) const { return execution.form->address == target_; }

  private:
    uint64_t target_;
    std::vector<uint64_t> addresses_;
    Filter filter_;
};

// Whether an instruction of a machine has the lowest privilege. Only code with
// a higher one can let a CPU go on with another thread.
bool is_user_code(const Store &store, uint64_t event)
{
    const std::optional<uint64_t> privilege = SettingReader(store).setting(event).privilege;
    switch (store.recording().config().architecture.isa)
    {
    case rxt::Isa::x86_64:
        return privilege == 3;
    case rxt::Isa::aarch32:
        return privilege == 0x10;
    case rxt::Isa::aarch64:
    case rxt::Isa::riscv64:
        return privilege == 0;
    default:
        return false;
    }
}

// Whether a CPU can have run another thread between two instructions. The
// contexts of a program are its threads, but those of a machine are CPUs.
bool can_change_thread(const Store &store, const Execution &first, const Execution &last)
{
    return store.recording().config().has(rxt::Capability::domains) &&
           (!is_user_code(store, first.event) ||
            happened_between(store, first.lane, first.instruction, last.instruction,
                             {Kind::privilege, Kind::translation, Kind::exception}));
}

CallEnd found_end(uint64_t event, bool is_uncertain)
{
    return {event, !is_uncertain,
            is_uncertain ? "the CPU can have run another thread of the system in between" : ""};
}
CallEnd missing_end(const char *reason) { return {std::nullopt, false, reason}; }

void check_transitions(const Store &store, const Execution &execution)
{
    if (!store.recording().config().has(rxt::Capability::transitions))
        throw UnavailableError("the recording does not tell which instructions follow each other");
    if (execution.context == rxt::unknown_context)
        throw UnavailableError("the recording does not tell threads or CPUs apart");
}
} // namespace

bool is_transfer(rxt::Flow flow)
{
    return flow != rxt::Flow::unknown && flow != rxt::Flow::sequential && flow != rxt::Flow::system;
}

std::optional<Continuation> find_continuation(const Store &store, const Execution &execution)
{
    if (!can_follow(store, execution) || !is_completed(execution))
        return std::nullopt;
    const Walk walk(store, execution);
    for (size_t chunk = walk.start(); chunk < walk.chunks(); ++chunk)
    {
        const std::shared_ptr<const Section> section = walk.read(chunk, interruptions);
        if (!section)
            continue;
        const Store::Segment &segment = walk.segment(chunk);
        const uint32_t begin =
            chunk == walk.start() ? uint32_t(execution.event - segment.first) + 1 : 0;
        const std::optional<uint32_t> found = walk.find_first(*section, begin);
        const auto &events = section->chunk.events();
        for (auto event = events_from(*section, begin);
             event != events.end() && (!found || event->position <= *found); ++event)
        {
            if (is_break(*event))
                return std::nullopt;
            if (uint16_t(event->code) != rxt::system_code::exception)
                continue;
            const auto exception = std::get<rxt::ExceptionEvent>(*rxt::decode_system_event(*event));
            if (exception.context != execution.context)
                continue;
            // The context was going to continue at the source, unless the
            // instruction itself was the reason.
            if (exception.cause == rxt::Cause::call ||
                (exception.cause == rxt::Cause::instruction &&
                 exception.source == execution.form->address))
                return std::nullopt;
            return Continuation{exception.source, std::nullopt};
        }
        if (found)
        {
            const uint32_t form = section->chunk.forms()[section->path[*found]];
            return Continuation{store.lane(execution.lane).forms[form].address,
                                segment.first + *found};
        }
    }
    return std::nullopt;
}

CallEnd find_return(const Store &store, uint64_t call, Progress *progress)
{
    const Execution start = store.execution(call);
    if (!is_call(start.form->flow) || !is_completed(start))
        throw std::invalid_argument("event " + std::to_string(call) + " is not a completed call");
    check_transitions(store, start);
    store.history(progress);
    const CallSite site(store, start, start.form->address + start.form->bytes.size());
    Filter filter = site.filter();
    filter.begin = call + 1;
    const std::optional<uint64_t> end = find_next_break(store, start);
    const std::optional<uint64_t> end_event = end ? store.event_of(start.lane, *end) : std::nullopt;
    filter.end = end_event.value_or(filter.end);
    const Query query(store, filter, progress);
    // Calls that have not returned.
    uint64_t depth = 1;
    size_t batch = 1;
    for (uint64_t from = call + 1;; batch = std::min<size_t>(batch * 4, 4096))
    {
        const std::vector<uint64_t> events = query.list(from, batch, progress);
        for (const uint64_t event : events)
        {
            const Execution execution = store.execution(event);
            if (site.is_call_at(execution))
                ++depth;
            if (!site.is_target(execution))
                continue;
            const Arrival arrival = find_arrival(store, execution);
            if (arrival == Arrival::unclear || arrival == Arrival::unseen)
                return missing_end(not_clear);
            if (arrival == Arrival::returned && !--depth)
                return found_end(event, can_change_thread(store, start, execution));
        }
        if (events.size() < batch)
            return missing_end(end ? left_out
                                   : "the recording does not show that the call returned");
        from = events.back() + 1;
    }
}

CallEnd find_call(const Store &store, uint64_t event, Progress *progress)
{
    const Execution end = store.execution(event);
    if (end.form->flow != rxt::Flow::ret || !is_completed(end))
        throw std::invalid_argument("event " + std::to_string(event) +
                                    " is not a completed return");
    check_transitions(store, end);
    store.history(progress);
    const std::optional<Continuation> next = find_continuation(store, end);
    if (!next)
        return missing_end("the recording does not show where the return went");
    const std::optional<uint64_t> begin = find_last_break(store, end);
    const char *no_call = begin && *begin ? left_out : "the recording does not have the call";
    const CallSite site(store, end, next->address);
    if (!site.exists())
        return missing_end(no_call);
    Filter filter = site.filter();
    if (begin)
        filter.begin = *store.event_of(end.lane, *begin);
    const Query query(store, filter, progress);
    // Returns whose calls have not come yet.
    uint64_t depth = 1;
    size_t batch = 1;
    for (uint64_t before = event + 1;; batch = std::min<size_t>(batch * 4, 4096))
    {
        const std::vector<uint64_t> events = query.list_before(before, batch, progress);
        for (auto at = events.rbegin(); at != events.rend(); ++at)
        {
            const Execution execution = store.execution(*at);
            if (site.is_call_at(execution) && !--depth)
                return found_end(*at, can_change_thread(store, execution, end));
            if (!site.is_target(execution))
                continue;
            const Arrival arrival = find_arrival(store, execution);
            if (arrival == Arrival::unseen)
                return missing_end(no_call);
            if (arrival == Arrival::unclear)
                return missing_end(not_clear);
            depth += arrival == Arrival::returned;
        }
        if (events.size() < batch)
            return missing_end(no_call);
        before = events.front();
    }
}
} // namespace chernobog::trace
