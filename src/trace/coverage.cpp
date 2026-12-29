#include "coverage.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
std::vector<CoveredAddress> find_coverage(const Store &store, const Query &query,
                                          Progress *progress)
{
    struct Counted
    {
        const rxt::Form *form;
        uint64_t executions;

        auto site() const { return std::tie(form->address, form->mode, form->bytes); }
    };
    const std::vector<std::vector<uint64_t>> executions = query.executions(progress);
    std::vector<Counted> counted;
    for (size_t lane = 0; lane < executions.size(); ++lane)
        for (size_t form = 0; form < executions[lane].size(); ++form)
            if (executions[lane][form])
                counted.push_back({&store.lane(lane).forms[form], executions[lane][form]});
    std::sort(counted.begin(), counted.end(), [](const Counted &first, const Counted &second)
              { return first.site() < second.site(); });
    std::vector<CoveredAddress> addresses;
    const Counted *previous = nullptr;
    for (const Counted &entry : counted)
    {
        if (!previous || previous->form->address != entry.form->address)
            addresses.push_back({entry.form->address, 0, 0, 0});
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
