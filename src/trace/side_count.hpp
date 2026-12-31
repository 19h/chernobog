#pragma once
#include <algorithm>
#include <cstddef>
#include <cstdint>

namespace chernobog::trace
{
// How often something happened in one part of a side.
struct PartCount
{
    uint64_t count = 0;
    // The first event with it, and the address of this event.
    uint64_t event = 0, address = 0;

    void add(uint64_t more, uint64_t at_event, uint64_t at_address)
    {
        if (!count || at_event < event)
        {
            event = at_event;
            address = at_address;
        }
        count += more;
    }
};

// How often something happened in the parts of a side.
struct SideCount
{
    uint64_t count = 0;
    // In the part that had the fewest and in the one that had the most.
    uint64_t least = 0, most = 0;
    // How many parts have it at all. The first of them, its first event with it, and the
    // address of this event there.
    uint32_t parts = 0, part = 0;
    uint64_t event = 0, address = 0;

    // For each part that has it, in their order.
    void add(uint32_t number, const PartCount &added)
    {
        if (!parts++)
        {
            part = number;
            event = added.event;
            address = added.address;
        }
        count += added.count;
        least = parts == 1 ? added.count : std::min(least, added.count);
        most = std::max(most, added.count);
    }
    // Afterwards, the other ones of so many parts count as zero.
    void finish(size_t all)
    {
        if (parts < all)
            least = 0;
    }
};
} // namespace chernobog::trace
