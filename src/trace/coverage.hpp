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
    // Every time that it was started.
    uint64_t executions = 0;
    // How many of them did not complete, if that was wanted.
    uint64_t failures = 0;
    // The first event, or `Query::no_event` when it was not wanted.
    uint64_t first = Query::no_event;
    // The position of its recording for `combine_code`.
    uint32_t recording = 0;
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
    // changed, or because recordings differ.
    uint32_t versions = 0;
    uint64_t failures = 0;
    uint64_t first = Query::no_event;
    // How many recordings have it.
    uint32_t recordings = 1;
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
    uint64_t failures = 0;
    uint64_t first = Query::no_event;
};

// What is found besides the number of executions. It can take longer, because
// the index of a recording does not have it.
struct CoverageDetails
{
    bool failures = false, first = false;
};

// The executed instructions in the order of their addresses. Code of wanted
// images that has the same place in them is counted together, wherever they were
// loaded.
std::vector<CoveredCode> find_code(const Store &store, const Filter &filter,
                                   CoverageDetails details = {}, Progress *progress = nullptr);
// Puts the code of several recordings together, which must have the same
// addresses. The result has the code of the first `wanted` ones at addresses that
// none of the others have. When it must be `shared`, all wanted ones have to have
// the address.
std::vector<CoveredCode> combine_code(std::vector<std::vector<CoveredCode>> recordings,
                                      size_t wanted, bool shared);
// The same for each address. The code must be in the order of its addresses.
std::vector<CoveredAddress> join_code(const std::vector<CoveredCode> &code);
std::vector<CoveredAddress> find_coverage(const Store &store, const Filter &filter,
                                          CoverageDetails details = {},
                                          Progress *progress = nullptr);
// Joins addresses to ranges. Where the sizes of instructions are not known, a
// range covers only the address itself.
std::vector<CoveredRange> join_coverage(const std::vector<CoveredAddress> &addresses);
} // namespace chernobog::trace
