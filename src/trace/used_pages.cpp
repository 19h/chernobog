#include "used_pages.hpp"
#include <algorithm>

namespace chernobog::trace
{
UsedPages::UsedPages(const Store &store)
{
    for (size_t lane = 0; lane < store.recording().lanes().size(); ++lane)
    {
        const Store::LaneData &data = store.lane(lane);
        for (const rxt::Index &index : data.index)
            for (const rxt::Index::PageEntry &page : index.pages)
                pages_.push_back(page.number);
        for (size_t form = 0; form < data.forms.size(); ++form)
            pages_.push_back(data.forms[form].address >> rxt::page_bits);
    }
    std::sort(pages_.begin(), pages_.end());
    pages_.erase(std::unique(pages_.begin(), pages_.end()), pages_.end());
}

bool UsedPages::has_near(uint64_t address, uint64_t distance) const
{
    const uint64_t page = address >> rxt::page_bits;
    const auto next = std::lower_bound(pages_.begin(), pages_.end(), page);
    return (next != pages_.end() && *next - page <= distance) ||
           (next != pages_.begin() && page - next[-1] <= distance);
}
} // namespace chernobog::trace
