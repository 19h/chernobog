#include "memory_uses.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using Time = MemoryWalk::Time;
using Touch = MemoryWalk::Touch;

MemoryUse describe_use(const Touch &touch, MemoryUse::Kind kind, const MemoryWalk::View *view,
                       const MemoryWalk &walk)
{
    MemoryUse use;
    use.kind = kind;
    if (touch.is_everywhere)
        return use;
    use.size = touch.size;
    if (touch.bytes)
        use.bytes.assign(touch.bytes, touch.bytes + touch.size);
    if (touch.is_physical)
        use.physical = touch.address;
    else
        use.address = touch.address;
    // An access can begin in the page before, which can be anywhere else.
    if (touch.is_physical || !walk.is_machine() ||
        touch.address >> rxt::page_bits != view->address >> rxt::page_bits)
        return use;
    const auto &places = walk.places();
    const auto place = std::find_if(places.begin(), places.end(), [&](const MemoryWalk::View &other)
                                    { return other.first == view->first; });
    use.physical = place->address + (touch.address - view->address);
    return use;
}
} // namespace

UseSearch::UseSearch(const Store &store, uint64_t event, const MemoryWalk::Range &range,
                     const MemoryUseOrder &order, Progress *progress)
    : store_(store), order_(order), walk_(store, event, Moment::before, range, progress),
      segments_(store.lane(walk_.lane()).segments)
{
}

MemoryUses UseSearch::run()
{
    if (walk_.size())
        order_.is_backwards ? search_back() : search_ahead();
    if (order_.is_backwards)
        std::reverse(found_.uses.begin(), found_.uses.end());
    found_.is_complete = walk_.size() && walk_.has_changes() && !walk_.is_any_shared();
    return std::move(found_);
}

std::optional<MemoryUse::Kind> UseSearch::kind_of(const Touch &touch) const
{
    const auto choose = [](bool is_wanted, MemoryUse::Kind kind)
    { return is_wanted ? std::optional<MemoryUse::Kind>(kind) : std::nullopt; };
    switch (touch.kind)
    {
    case Touch::Kind::read:
        return choose(order_.has_reads, MemoryUse::Kind::read);
    case Touch::Kind::write:
        return choose(order_.has_writes, MemoryUse::Kind::write);
    case Touch::Kind::change:
        return choose(order_.has_changes, MemoryUse::Kind::change);
    case Touch::Kind::gap:
        return choose(order_.has_gaps, MemoryUse::Kind::gap);
    default:
        // The recorder has only looked at it.
        return std::nullopt;
    }
}

void UseSearch::run_scan(Scan &scan) const
{
    std::optional<uint32_t> last;
    walk_.run(scan.plan, scan.begin, scan.end,
              [&](const Touch &touch, const MemoryWalk::View *view, size_t, size_t, const uint8_t *)
              {
                  const std::optional<MemoryUse::Kind> kind = kind_of(touch);
                  // One that is about several pages comes once for each of them.
                  if (!kind || last == touch.number)
                      return true;
                  last = touch.number;
                  const auto event = walk_.event_at(scan.plan.segment, touch.time);
                  std::vector<MemoryUse> &uses = scan.uses;
                  const bool is_next = uses.empty() || uses.back().event != event;
                  uses.push_back(describe_use(touch, *kind, view, walk_));
                  uses.back().event = event;
                  // The list can end in front of this one.
                  if (!order_.is_backwards)
                      return uses.size() <= order_.limit || !is_next || !event;
                  if (uses.size() > 4 * (order_.limit + 64))
                      forget_first(uses);
                  return true;
              });
}

void UseSearch::forget_first(std::vector<MemoryUse> &uses) const
{
    // Leaves enough of them, all uses at the event of the last of these, and all
    // at the event before.
    size_t keep = uses.size() - order_.limit - 1;
    if (!uses[keep].event)
        return;
    for (unsigned events = 0; events < 2; ++events)
    {
        while (keep && uses[keep - 1].event == uses[keep].event)
            --keep;
        keep -= keep && !events;
    }
    uses.erase(uses.begin(), uses.begin() + ptrdiff_t(keep));
}

bool UseSearch::add_scans(std::vector<Scan> &scans)
{
    uint64_t instructions = 0;
    for (const Scan &scan : scans)
        if (scan.plan.has_accesses)
            instructions += store_.segments()[scan.plan.segment].instructions;
    run_batch(scans.size(), instructions, [&](size_t number) { run_scan(scans[number]); });
    std::vector<MemoryUse> &uses = found_.uses;
    for (Scan &scan : scans)
    {
        if (order_.is_backwards)
            std::reverse(scan.uses.begin(), scan.uses.end());
        std::move(scan.uses.begin(), scan.uses.end(), std::back_inserter(uses));
    }
    scans.clear();
    // Ends the list between two events. Something without an event cannot be named
    // as the place where it goes on.
    for (size_t at = order_.limit; at < uses.size(); ++at)
    {
        const std::optional<uint64_t> next = order_.is_backwards && at ? uses[at - 1].event
                                             : order_.is_backwards     ? order_.event
                                                                       : uses[at].event;
        if (!next || (at && uses[at].event == uses[at - 1].event))
            continue;
        found_.next = next;
        uses.resize(at);
        return false;
    }
    return true;
}

std::optional<MemoryWalk::Plan> UseSearch::plan(uint32_t chunk) const
{
    const auto matters = [](size_t, size_t) { return true; };
    std::optional<MemoryWalk::Plan> plan = walk_.plan(chunk, matters, order_.has_reads);
    if (plan && !order_.has_reads && !order_.has_writes)
        plan->has_accesses = false;
    return plan;
}

void UseSearch::search_ahead()
{
    const auto segment = [&](uint32_t chunk) -> const Store::Segment &
    { return store_.segments()[segments_[chunk]]; };
    uint32_t chunk = 0;
    while (chunk < segments_.size() && segment(chunk).end() <= order_.event)
        ++chunk;
    std::vector<Scan> scans;
    Time begin = 0;
    if (chunk < segments_.size() && order_.event > segment(chunk).first)
        begin = MemoryWalk::time_before(uint32_t(order_.event - segment(chunk).first));
    else if (chunk)
        // What happened behind the last instruction of the chunk before belongs to
        // the first event of this one.
        if (const auto plan = this->plan(chunk - 1))
            scans.push_back({{plan->segment, false},
                             MemoryWalk::time_before(segment(chunk - 1).instructions),
                             ~Time(0),
                             {}});
    size_t batch = 1;
    for (; chunk < segments_.size(); ++chunk, begin = 0)
    {
        if (const auto plan = this->plan(chunk))
            scans.push_back({*plan, begin, ~Time(0), {}});
        if (scans.size() < batch)
            continue;
        if (!add_scans(scans))
            return;
        batch = std::min(2 * batch, largest_batch);
    }
    add_scans(scans);
}

void UseSearch::search_back()
{
    const auto segment = [&](uint32_t chunk) -> const Store::Segment &
    { return store_.segments()[segments_[chunk]]; };
    uint32_t chunk = uint32_t(segments_.size());
    Time end = ~Time(0);
    // Otherwise the list has everything, also what happened behind the last
    // instruction.
    if (order_.event < store_.events())
    {
        while (chunk && segment(chunk - 1).first >= order_.event)
            --chunk;
        if (!chunk)
            return;
        // What happened behind the last instruction of this chunk belongs to a
        // later event.
        const Store::Segment &last = segment(chunk - 1);
        end = MemoryWalk::time_before(
            uint32_t(std::min<uint64_t>(order_.event - last.first, last.instructions)));
    }
    std::vector<Scan> scans;
    size_t batch = 1;
    for (; chunk; --chunk, end = ~Time(0))
    {
        if (const auto plan = this->plan(chunk - 1))
            scans.push_back({*plan, Time(0), end, {}});
        if (scans.size() < batch)
            continue;
        if (!add_scans(scans))
            return;
        batch = std::min(2 * batch, largest_batch);
    }
    add_scans(scans);
}
} // namespace chernobog::trace
