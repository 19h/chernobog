#pragma once
#include "results.hpp"
#include "trace/mapping.hpp"

// Which ways through a function a recording shows, in all calls. Only addresses are compared, so
// that this is exact and quick also for functions that were called very often.
namespace chernobog::symbolic
{
struct RecordedWays
{
    // At the ends of the blocks of the code.
    std::map<RecordedStep, Seen> steps;
    // The ways that the addresses tell. In copies of a block, and in blocks that are only a part
    // of an instruction, several ways can have the same addresses. After a call and at the start,
    // `Seen::first` is the first instruction of the next block.
    std::map<Ways::Way, Seen> ways;
    // Ways that execution can have taken, because others have the same addresses.
    std::set<Ways::Way> uncertain;
    // Steps for which the code has no way, or only ways that are called impossible. `from` is
    // `elsewhere` for the first instruction of a block to which nothing leads.
    std::map<RecordedStep, Seen> refuted;
};

// Throws what the constructor of `trace::Query` does, and Cancelled.
RecordedWays count_ways(const Description &description, const trace::Store &store,
                        const trace::Mapping &mapping, trace::Progress *progress = nullptr);
} // namespace chernobog::symbolic
