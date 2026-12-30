#pragma once
#include "invocations.hpp"

namespace chernobog::trace
{
// Execution came to some code: with a call, with a jump from another function, or
// because the recording begins there. Loops back to it do not count.
struct CodeEntry
{
    uint64_t event = 0;
    // The one that was entered, or in which the jump was.
    uint64_t invocation = 0;
    bool is_jump = false;
};

struct CodeEntries
{
    std::vector<CodeEntry> entries;
    // The event of the next one.
    std::optional<uint64_t> next;
};
// The first ones from an event on. The filter has one address, or the same offset
// in several images. Throws UnavailableError and Cancelled.
CodeEntries find_entries(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                         Progress *progress = nullptr);
} // namespace chernobog::trace
