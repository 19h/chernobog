#include "statements.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
std::vector<bool> find_copies(const std::vector<std::vector<AddressRange>> &statements)
{
    // How the statements change at an address.
    std::map<uint64_t, std::vector<std::pair<size_t, int>>> changes;
    for (size_t statement = 0; statement < statements.size(); ++statement)
        for (const AddressRange &range : statements[statement])
        {
            changes[range.first].emplace_back(statement, 1);
            if (range.last != ~uint64_t(0))
                changes[range.last + 1].emplace_back(statement, -1);
        }
    // Those that share the addresses up to the next change. The ranges of one
    // statement can overlap.
    std::vector<std::vector<size_t>> groups;
    std::map<size_t, int> present;
    std::vector<bool> has_own(statements.size()), is_copy(statements.size());
    for (const auto &[address, entries] : changes)
    {
        for (const auto &[statement, change] : entries)
            if (!(present[statement] += change))
                present.erase(statement);
        if (present.size() == 1)
            has_own[present.begin()->first] = true;
        else if (!present.empty())
        {
            std::vector<size_t> &group = groups.emplace_back();
            for (const auto &entry : present)
                group.push_back(entry.first);
        }
    }
    for (std::vector<size_t> &group : groups)
    {
        group.erase(std::remove_if(group.begin(), group.end(),
                                   [&](size_t statement) { return has_own[statement]; }),
                    group.end());
        if (group.size() > 1)
            for (const size_t statement : group)
                is_copy[statement] = true;
    }
    return is_copy;
}
} // namespace chernobog::trace
