#include "context_ranges.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// The first range that ends behind an event.
std::vector<EventRange>::const_iterator find_range(const std::vector<EventRange> &ranges,
                                                   uint64_t event)
{
    return std::partition_point(ranges.begin(), ranges.end(),
                                [event](const EventRange &range) { return range.end <= event; });
}
} // namespace

void ContextRanges::add(const Invocation &invocation)
{
    if (invocation.first && invocation.last)
        add(invocation.lane, invocation.context, {*invocation.first, *invocation.last + 1});
}

void ContextRanges::add(uint32_t lane, uint64_t context, EventRange range)
{
    if (range.begin >= range.end)
        return;
    std::vector<EventRange> &ranges = ranges_[{lane, context}];
    // Those that it meets or touches become a part of it.
    const auto first =
        std::partition_point(ranges.begin(), ranges.end(),
                             [&](const EventRange &other) { return other.end < range.begin; });
    auto behind = first;
    for (; behind != ranges.end() && behind->begin <= range.end; ++behind)
        range = {std::min(range.begin, behind->begin), std::max(range.end, behind->end)};
    ranges.insert(ranges.erase(first, behind), range);
}

std::vector<EventRange> ContextRanges::within(uint32_t lane, uint64_t context,
                                              const EventRange &events) const
{
    std::vector<EventRange> found;
    const auto ranges = ranges_.find({lane, context});
    if (ranges == ranges_.end())
        return found;
    for (auto range = find_range(ranges->second, events.begin);
         range != ranges->second.end() && range->begin < events.end; ++range)
        found.push_back({std::max(range->begin, events.begin), std::min(range->end, events.end)});
    return found;
}

bool ContextRanges::meets(uint32_t lane, const EventRange &events) const
{
    for (auto ranges = ranges_.lower_bound({lane, 0});
         ranges != ranges_.end() && ranges->first.first == lane; ++ranges)
    {
        const auto range = find_range(ranges->second, events.begin);
        if (range != ranges->second.end() && range->begin < events.end)
            return true;
    }
    return false;
}
} // namespace chernobog::trace
