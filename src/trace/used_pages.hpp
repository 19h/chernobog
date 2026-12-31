#pragma once
#include "store.hpp"

namespace chernobog::trace
{
// The pages that instructions of a recording have used or ran in, in any address space.
class UsedPages
{
  public:
    explicit UsedPages(const Store &store);

    // Whether the page of an address was used.
    bool has(uint64_t address) const { return has_near(address, 0); }
    // Or one that is at most so many pages away.
    bool has_near(uint64_t address, uint64_t distance) const;

  private:
    // In ascending order.
    std::vector<uint64_t> pages_;
};
} // namespace chernobog::trace
