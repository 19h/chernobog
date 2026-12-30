#include "coverage.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
std::vector<CoveredCode> find_code(const Store &store, const Filter &filter, Progress *progress)
{
    std::vector<CoveredCode> found;
    const auto add = [&](const Filter &wanted, uint64_t base)
    {
        const std::vector<std::vector<uint64_t>> executions =
            Query(store, wanted, progress).executions(progress);
        for (size_t lane = 0; lane < executions.size(); ++lane)
            for (size_t number = 0; number < executions[lane].size(); ++number)
                if (executions[lane][number])
                {
                    const rxt::Form &form = store.lane(lane).forms[number];
                    found.push_back({form.address - base, &form, executions[lane][number]});
                }
    };
    if (filter.images.empty())
        add(filter, 0);
    // One after the other, because another image can be loaded at the same
    // addresses later.
    std::vector<uint32_t> images = filter.images;
    std::sort(images.begin(), images.end());
    images.erase(std::unique(images.begin(), images.end()), images.end());
    for (const uint32_t image : images)
    {
        Filter wanted = filter;
        wanted.images = {image};
        add(wanted, store.history(progress).images().at(image).module.base);
    }
    const auto site = [](const CoveredCode &code)
    { return std::tie(code.address, code.form->mode, code.form->bytes); };
    std::sort(found.begin(), found.end(), [&](const CoveredCode &first, const CoveredCode &second)
              { return site(first) < site(second); });
    // Forms of the same instruction differ only in what it did.
    std::vector<CoveredCode> code;
    for (const CoveredCode &entry : found)
        if (!code.empty() && site(code.back()) == site(entry))
            code.back().executions += entry.executions;
        else
            code.push_back(entry);
    return code;
}

std::vector<CoveredAddress> join_code(const std::vector<CoveredCode> &code)
{
    std::vector<CoveredAddress> addresses;
    for (const CoveredCode &entry : code)
    {
        if (addresses.empty() || addresses.back().address != entry.address)
            addresses.push_back({entry.address, 0, 0, 0});
        CoveredAddress &covered = addresses.back();
        covered.size = std::max(covered.size, uint32_t(entry.form->bytes.size()));
        covered.executions += entry.executions;
        ++covered.versions;
    }
    return addresses;
}

std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          Progress *progress)
{
    return join_code(find_code(store, filter, progress));
}

std::vector<CoveredRange> join_coverage(const std::vector<CoveredAddress> &addresses)
{
    std::vector<CoveredRange> ranges;
    // The last address that the last range covers.
    uint64_t last = 0;
    for (const CoveredAddress &entry : addresses)
    {
        const uint64_t size = std::max<uint64_t>(entry.size, 1);
        // Code at the end of the address space can continue at its start.
        const uint64_t covered = std::min(size - 1, ~entry.address) + entry.address;
        // Instructions can overlap.
        if (ranges.empty() || (entry.address > last && entry.address - last > 1))
        {
            ranges.push_back({entry.address, 0, 0, 0});
            last = covered;
        }
        last = std::max(last, covered);
        CoveredRange &range = ranges.back();
        range.end = last + 1;
        ++range.instructions;
        range.executions += entry.executions;
    }
    return ranges;
}
} // namespace chernobog::trace
