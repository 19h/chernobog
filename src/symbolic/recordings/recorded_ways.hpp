#pragma once
#include "symbolic/explore/describe.hpp"
#include "trace/mapping.hpp"
#include <map>

// Which ways through a function a recording shows, in all calls. Only addresses are compared, so
// that this is exact and quick also for functions that were called very often.
namespace chernobog::symbolic
{
// Something that happened in a recording.
struct Seen
{
    uint64_t count = 0;
    // The last instruction before the first time.
    uint64_t first = 0;

    void add(const Seen &other)
    {
        first = count == 0 ? other.first : std::min(first, other.first);
        count += other.count;
    }
};

// From an instruction that decides what comes next to the next one of the same context. Both are
// addresses of the database.
struct RecordedStep
{
    uint64_t from = 0, to = 0;
    // Instead of an address that the program does not have, or that nobody knows.
    static constexpr uint64_t elsewhere = ~uint64_t(0);

    bool operator<(const RecordedStep &other) const
    {
        return from != other.from ? from < other.from : to < other.to;
    }
};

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
