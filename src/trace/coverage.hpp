#pragma once
#include "query.hpp"

namespace chernobog::trace
{
// Code that was executed at an address.
struct CoveredAddress
{
    // Counted from the first byte of the image when only some images were
    // wanted.
    uint64_t address = 0;
    // Bytes of the longest instruction, or zero when the recording has none.
    uint32_t size = 0;
    uint64_t executions = 0;
    // Different instructions that ran here, because the code or the mode
    // changed.
    uint32_t versions = 0;
};

// Consecutive addresses that were covered by instructions.
struct CoveredRange
{
    uint64_t begin = 0;
    // Not included. It is zero for a range that ends at the highest address.
    uint64_t end = 0;
    // Number of addresses at which instructions start.
    uint64_t instructions = 0;
    uint64_t executions = 0;
};

// The executed addresses in ascending order. Code of wanted images that has the
// same place in them is counted together, wherever they were loaded.
std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          Progress *progress = nullptr);
// Joins addresses to ranges. Where the sizes of instructions are not known, a
// range covers only the address itself.
std::vector<CoveredRange> join_coverage(const std::vector<CoveredAddress> &addresses);
} // namespace chernobog::trace
