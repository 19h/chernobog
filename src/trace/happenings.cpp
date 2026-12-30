#include "happenings.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
template <typename Item>
void take_context(const rxt::SystemEvent &event, std::optional<uint64_t> &context)
{
    if (const Item *item = std::get_if<Item>(&event))
        context = item->context;
}

// The context to which something happened. Nothing for what happens to all.
std::optional<uint64_t> context_of(const rxt::Event &event)
{
    std::optional<uint64_t> context;
    const std::optional<rxt::SystemEvent> decoded = rxt::decode_system_event(event);
    if (!decoded)
        return context;
    take_context<rxt::CallEvent>(*decoded, context);
    take_context<rxt::ReturnEvent>(*decoded, context);
    take_context<rxt::ExceptionEvent>(*decoded, context);
    take_context<rxt::ResumeEvent>(*decoded, context);
    take_context<rxt::ThreadEvent>(*decoded, context);
    take_context<rxt::CpuEvent>(*decoded, context);
    return context;
}

// What lies between two instructions of a lane that follow each other.
struct Boundary
{
    std::vector<Happening> happenings;
    // The contexts of the instructions. They are missing at the start and at the
    // end of the lane.
    std::optional<uint64_t> left, right;

    void add(const std::shared_ptr<const Section> &section, uint32_t position)
    {
        const std::vector<rxt::Event> &events = section->chunk.events();
        auto event = std::lower_bound(events.begin(), events.end(), position,
                                      [](const rxt::Event &entry, uint32_t wanted)
                                      { return entry.position < wanted; });
        for (; event != events.end() && event->position == position; ++event)
        {
            const std::optional<Kind> kind = kind_of(*event);
            // An outcome is about the instruction itself.
            if (kind && !is_outcome(*kind))
                happenings.push_back({section, &*event, *kind});
        }
    }

    // Tells for each of them whether it belongs to the instruction on the left.
    std::vector<uint8_t> find_left() const
    {
        std::vector<uint8_t> flags(happenings.size());
        if (!right)
            std::fill(flags.begin(), flags.end(), uint8_t(left.has_value()));
        if (!right || !left || *left == *right)
            return flags;
        bool has_switched = false;
        for (size_t at = 0; at < flags.size(); ++at)
        {
            const Happening &happening = happenings[at];
            has_switched |= happening.kind == Kind::context_switch;
            // Registers are those of the context that runs at this moment.
            flags[at] = happening.kind == Kind::registers ? !has_switched
                                                          : context_of(*happening.event) == left;
        }
        return flags;
    }
};

// The boundary before the instruction at `position`, or after the last one of
// the chunk.
Boundary read_boundary(const Store &store, size_t number,
                       const std::shared_ptr<const Section> &section, uint32_t position)
{
    const Store::Segment &segment = store.segments()[number];
    const std::vector<uint32_t> &segments = store.lane(segment.lane).segments;
    Boundary boundary;
    if (position)
        boundary.left = section->span_at(position - 1).context;
    else
    {
        // The chunks before it can be empty.
        std::vector<std::shared_ptr<const Section>> earlier;
        for (uint32_t chunk = segment.chunk; chunk-- > 0 && !boundary.left;)
        {
            earlier.push_back(store.section(segments[chunk]));
            if (!earlier.back()->path.empty())
                boundary.left = earlier.back()->spans.back().context;
        }
        for (auto before = earlier.rbegin(); before != earlier.rend(); ++before)
            boundary.add(*before, uint32_t((*before)->path.size()));
    }
    boundary.add(section, position);
    if (position < section->path.size())
        boundary.right = section->span_at(position).context;
    for (uint32_t chunk = segment.chunk + 1; chunk < segments.size() && !boundary.right; ++chunk)
    {
        const std::shared_ptr<const Section> after = store.section(segments[chunk]);
        boundary.add(after, 0);
        if (!after->path.empty())
            boundary.right = after->spans.front().context;
    }
    return boundary;
}
} // namespace

Happenings find_happenings(const Store &store, uint64_t event)
{
    const size_t number = store.segment_of(event);
    const std::shared_ptr<const Section> section = store.section(number);
    const uint32_t position = uint32_t(event - store.segments()[number].first);
    Happenings found;
    const auto take = [&](uint32_t at, bool is_left, std::vector<Happening> &list)
    {
        Boundary boundary = read_boundary(store, number, section, at);
        const std::vector<uint8_t> flags = boundary.find_left();
        for (size_t entry = 0; entry < flags.size(); ++entry)
            if (bool(flags[entry]) == is_left)
                list.push_back(std::move(boundary.happenings[entry]));
    };
    take(position, false, found.before);
    take(position + 1, true, found.after);
    return found;
}

std::vector<uint8_t> flag_happenings(const Store &store, size_t number,
                                     const std::shared_ptr<const Section> &section, KindSet kinds)
{
    const uint32_t end = uint32_t(section->path.size());
    std::vector<uint8_t> flags(end);
    if (!end)
        return flags;
    // Flags the instructions around a boundary.
    const auto check = [&](uint32_t position)
    {
        const Boundary boundary = read_boundary(store, number, section, position);
        const std::vector<uint8_t> is_left = boundary.find_left();
        for (size_t entry = 0; entry < is_left.size(); ++entry)
        {
            if (!kinds.contains(boundary.happenings[entry].kind))
                continue;
            if (is_left[entry] && position)
                flags[position - 1] = 1;
            else if (!is_left[entry] && position < end)
                flags[position] = 1;
        }
    };
    std::optional<uint32_t> checked;
    for (const rxt::Event &event : section->chunk.events())
    {
        const uint32_t position = event.position;
        const std::optional<Kind> kind = kind_of(event);
        if (!kind || !kinds.contains(*kind) || position >= end)
            continue;
        if (is_outcome(*kind))
            flags[position] = 1;
        else if (position && checked != position)
        {
            // Mostly the same context goes on.
            if (section->span_at(position - 1).context == section->span_at(position).context)
                flags[position] = 1;
            else
                check(position);
            checked = position;
        }
    }
    // The chunks around this one are read only if that matters.
    const History &history = store.history();
    if (history.kinds_before(number).meets(kinds))
        check(0);
    if (history.kinds_after(number).meets(kinds))
        check(end);
    return flags;
}
} // namespace chernobog::trace
