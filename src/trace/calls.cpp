#include "calls.hpp"
#include "happenings.hpp"
#include "invocations.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Nothing is known about what lies between two instructions around these.
constexpr KindSet breaks{Kind::gap, Kind::window};
constexpr KindSet interruptions{Kind::gap, Kind::window, Kind::exception};

bool is_call(rxt::Flow flow) { return flow == rxt::Flow::call || flow == rxt::Flow::indirect_call; }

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
} // namespace

bool is_completed(const Execution &execution)
{
    return !execution.outcome || *execution.outcome == rxt::Outcome::emulated;
}

Arrival arrival_after(rxt::Flow flow)
{
    switch (flow)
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
    return arrival_after(previous.form->flow);
}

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

namespace
{
CallEnd make_end(const Invocation &invocation, std::optional<uint64_t> event, const char *missing)
{
    if (!event)
        return {std::nullopt, false, missing};
    return {event, invocation.is_certain(), describe(invocation.doubt)};
}

void check_transitions(const Store &store, const Execution &execution)
{
    if (!store.recording().config().has(rxt::Capability::transitions))
        throw UnavailableError("the recording does not tell which instructions follow each other");
    if (execution.context == rxt::unknown_context)
        throw UnavailableError("the recording does not tell threads or CPUs apart");
}
} // namespace

CallEnd find_return(const Store &store, uint64_t call, Progress *progress)
{
    const Execution start = store.execution(call);
    if (!is_call(start.form->flow) || !is_completed(start))
        throw std::invalid_argument("event " + std::to_string(call) + " is not a completed call");
    check_transitions(store, start);
    const Invocations &all = store.invocations(progress);
    const Invocation invocation = all.get(all.begun_by(call).value());
    switch (invocation.end)
    {
    case Invocation::End::returned:
        return make_end(invocation, all.came_back_at(invocation),
                        "the thread was interrupted when the call had returned");
    case Invocation::End::left:
        return {std::nullopt, false, "execution went on elsewhere and did not come back"};
    case Invocation::End::left_out:
        return {std::nullopt, false, "execution was left out before the call returned"};
    case Invocation::End::ended:
        return {std::nullopt, false, "the program or its thread ended before the call returned"};
    default:
        return {std::nullopt, false, "the recording ends before the call returned"};
    }
}

CallEnd find_call(const Store &store, uint64_t event, Progress *progress)
{
    const Execution end = store.execution(event);
    if (end.form->flow != rxt::Flow::ret || !is_completed(end))
        throw std::invalid_argument("event " + std::to_string(event) +
                                    " is not a completed return");
    check_transitions(store, end);
    const Invocations &all = store.invocations(progress);
    const std::optional<uint64_t> number = all.ended_by(event);
    if (!number)
        return {std::nullopt, false,
                find_continuation(store, end)
                    ? "the recording does not have the call"
                    : "the recording does not show where the return went"};
    const Invocation invocation = all.get(*number);
    if (invocation.kind == Invocation::Kind::handler)
        return {std::nullopt, false, "it ended a handler, which no instruction has called"};
    return make_end(invocation, invocation.caller, "the recording does not have the call");
}
} // namespace chernobog::trace
