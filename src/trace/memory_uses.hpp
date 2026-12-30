#pragma once
#include "memory_walk.hpp"

namespace chernobog::trace
{
// Lists what used and changed memory, from an event on or back from it.
class UseSearch
{
  public:
    // The range is the one that the event finds. The order must outlive this.
    UseSearch(const Store &store, uint64_t event, const MemoryWalk::Range &range,
              const MemoryUseOrder &order, Progress *progress);
    MemoryUses run();

  private:
    // The uses in one chunk between two times, in their order.
    struct Scan
    {
        MemoryWalk::Plan plan;
        MemoryWalk::Time begin = 0, end = ~MemoryWalk::Time(0);
        std::vector<MemoryUse> uses;
    };

    // The kind of a use, or nothing when nobody wants it.
    std::optional<MemoryUse::Kind> kind_of(const MemoryWalk::Touch &touch) const;
    void run_scan(Scan &scan) const;
    // Drops uses at the beginning that a backwards search does not need.
    void forget_first(std::vector<MemoryUse> &uses) const;
    // How a chunk has to be read, or nothing when it has none of the wanted uses.
    std::optional<MemoryWalk::Plan> plan(uint32_t chunk) const;
    // Restores chunks and takes their uses. False when that is enough.
    bool add_scans(std::vector<Scan> &scans);
    void search_ahead();
    void search_back();

    const Store &store_;
    const MemoryUseOrder &order_;
    const MemoryWalk walk_;
    // The segments of the lane.
    const std::vector<uint32_t> &segments_;
    // Backwards while it is searched backwards.
    MemoryUses found_;
};
} // namespace chernobog::trace
