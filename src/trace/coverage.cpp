#include "coverage.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          Progress *progress)
{
    struct Counted
    {
        uint64_t address;
        const rxt::Form *form;
        uint64_t executions;

        auto site() const { return std::tie(address, form->mode, form->bytes); }
    };
    std::vector<Counted> counted;
    const auto add = [&](const Filter &wanted, uint64_t base)
    {
        const std::vector<std::vector<uint64_t>> executions =
            Query(store, wanted, progress).executions(progress);
        for (size_t lane = 0; lane < executions.size(); ++lane)
            for (size_t number = 0; number < executions[lane].size(); ++number)
                if (executions[lane][number])
                {
                    const rxt::Form &form = store.lane(lane).forms[number];
                    counted.push_back({form.address - base, &form, executions[lane][number]});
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
    std::sort(counted.begin(), counted.end(), [](const Counted &first, const Counted &second)
              { return first.site() < second.site(); });
    std::vector<CoveredAddress> addresses;
    const Counted *previous = nullptr;
    for (const Counted &entry : counted)
    {
        if (!previous || previous->address != entry.address)
            addresses.push_back({entry.address, 0, 0, 0});
        CoveredAddress &covered = addresses.back();
        covered.size = std::max(covered.size, uint32_t(entry.form->bytes.size()));
        covered.executions += entry.executions;
        // Forms of the same instruction differ only in what it did.
        covered.versions += !previous || previous->site() != entry.site();
        previous = &entry;
    }
    return addresses;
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
