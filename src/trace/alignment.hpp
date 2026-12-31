#pragma once
#include "strands.hpp"
#include <array>

// Finds which parts of two executions correspond.
namespace chernobog::trace
{
// Consecutive instructions of two strands. Positions behind the last one are not
// included.
struct AlignedRegion
{
    enum class Kind : uint8_t
    {
        // Both ran the same.
        same,
        // Only one of them ran something, and then both went on in the same way.
        added,
        // They ran something else, and then went on in the same way.
        changed,
        // Only one of them was interrupted, by a signal or a device for example.
        interrupted,
        // Nothing tells what corresponds in these parts.
        unmatched
    };
    Kind kind = Kind::same;
    // Of the first strand and of the second one.
    struct Part
    {
        uint64_t begin = 0, end = 0;

        uint64_t size() const { return end - begin; }
        bool operator==(const Part &other) const
        {
            return begin == other.begin && end == other.end;
        }
    };
    std::array<Part, 2> parts;
};
const char *name_of(AlignedRegion::Kind kind);

// Two strands that are taken for the same thread or CPU.
struct AlignedPair
{
    std::array<Strand, 2> strands;
    // They follow each other and have all instructions of both.
    std::vector<AlignedRegion> regions;
    // Whether they differ so much that not everything was tried.
    bool is_limited = false;

    // How many instructions correspond.
    uint64_t same() const;
    // The first region with a difference that is not an interruption, or the end.
    std::vector<AlignedRegion>::const_iterator divergence() const;
    // The position in the other strand of what corresponds to a position. Nothing when
    // it has no counterpart.
    std::optional<uint64_t> find_other(size_t side, uint64_t position) const;
};

struct Alignment
{
    std::vector<AlignedPair> pairs;
    // Threads or CPUs without a counterpart, of the first side and of the second one.
    std::array<std::vector<Strand>, 2> unpaired;
};

// How much is tried to find where two executions correspond again.
struct AlignmentLimits
{
    // Instructions that are left out on both sides until they agree.
    uint32_t edits = 2000;
    // Instructions of an invocation that are searched for the next one that the other
    // side has.
    uint64_t reach = uint64_t(1) << 20;
    // Comparisons for a pair, after which only little is tried.
    uint64_t work = uint64_t(1) << 30;
    size_t regions = size_t(1) << 20;
};

// Follows both executions and looks for the next common instruction when they differ.
// This happens within the innermost invocations that correspond, so that what one of
// them called more often is not taken for something else. Of the filters, only the lane,
// the context, the window and the events count. When each side is only one thread, the
// pair is given. Otherwise the threads that began at the same place correspond in the
// order in which they began. Throws Cancelled.
Alignment align(const CommonPlaces &places, const std::array<ComparedPart, 2> &sides,
                const AlignmentLimits &limits = {}, Progress *progress = nullptr);
} // namespace chernobog::trace
