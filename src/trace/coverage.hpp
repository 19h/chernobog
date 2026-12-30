#pragma once
#include "query.hpp"

namespace chernobog::trace
{
// An instruction that was executed at an address. There can be another one when
// the code or the mode changed.
struct CoveredCode
{
    // Counted from the first byte of the image when only some images were
    // wanted.
    uint64_t address = 0;
    // Has the mode and the bytes, which can be missing. It belongs to the store.
    const rxt::Form *form = nullptr;
    uint64_t executions = 0;
};

// Code that was executed at an address.
struct CoveredAddress
{
    // As in `CoveredCode`.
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

// The executed instructions in the order of their addresses. Code of wanted
// images that has the same place in them is counted together, wherever they were
// loaded.
std::vector<CoveredCode> find_code(const Store &store, const Filter &filter,
                                   Progress *progress = nullptr);
// The same for each address. The code must be in the order of its addresses.
std::vector<CoveredAddress> join_code(const std::vector<CoveredCode> &code);
std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          Progress *progress = nullptr);
// Joins addresses to ranges. Where the sizes of instructions are not known, a
// range covers only the address itself.
std::vector<CoveredRange> join_coverage(const std::vector<CoveredAddress> &addresses);
} // namespace chernobog::trace
