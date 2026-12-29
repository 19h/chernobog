#pragma once
#include "progress.hpp"
#include "store.hpp"

namespace chernobog::trace
{
// Addresses from `first` to `last`, both included.
struct AddressRange
{
    uint64_t first = 0;
    uint64_t last = ~uint64_t(0);
};

// Which events are wanted. Everything that is set must apply.
struct Filter
{
    // Where the instruction starts. Empty stands for every address.
    std::vector<AddressRange> addresses;
    // Position in `rxt::Recording::lanes`.
    std::optional<uint32_t> lane;
    std::optional<uint64_t> context, window;
    // Numbers of events. `end` is not included.
    uint64_t begin = 0, end = ~uint64_t(0);
};

// Finds events. The store must outlive the query. An operation throws Cancelled
// when its progress is cancelled, which it notices after each chunk.
class Query
{
  public:
    Query(const Store &store, Filter filter);

    // The first event from `event` on.
    std::optional<uint64_t> next(uint64_t event, const Progress *progress = nullptr) const;
    // The last event before `event`.
    std::optional<uint64_t> previous(uint64_t event, const Progress *progress = nullptr) const;
    // At most `limit` events from `event` on, in ascending order.
    std::vector<uint64_t> list(uint64_t event, size_t limit,
                               const Progress *progress = nullptr) const;
    uint64_t count(Progress *progress = nullptr) const;
    // How often each form was executed, by the position of the lane and the
    // number of the form.
    std::vector<std::vector<uint64_t>> executions(Progress *progress = nullptr) const;

  private:
    // What a lane has to offer.
    struct Selection
    {
        // Ascending numbers of the wanted forms. Ignored when all are wanted.
        std::vector<uint32_t> forms;
        // The chunks of each group that can contain wanted events.
        std::vector<rxt::ChunkSet> chunks;
    };
    // Positions in a chunk. `end` is not included.
    struct Run
    {
        uint32_t begin = 0, end = 0;
    };

    Selection select(uint32_t lane) const;
    bool may_match(const Store::Segment &segment) const;
    // The instructions of a chunk that fit apart from their address.
    std::vector<Run> runs(const Store::Segment &segment, const Section &section) const;
    // For each local form whether it is wanted. Empty when all are.
    std::vector<uint8_t> local_forms(const Store::Segment &segment, const Section &section) const;
    // Adds what the index knows and returns the segments that must be read.
    std::vector<size_t> count_indexed(std::vector<std::vector<uint64_t>> &executions) const;

    const Store &store_;
    Filter filter_;
    std::vector<Selection> lanes_;
};
} // namespace chernobog::trace
