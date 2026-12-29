#pragma once
#include "progress.hpp"
#include "store.hpp"

namespace chernobog::trace
{
// What a guest thread or CPU has executed in a lane.
struct ContextSummary
{
    // Position in `rxt::Recording::lanes`.
    uint32_t lane = 0;
    // Or `rxt::unknown_context`.
    uint64_t context = 0;
    uint64_t instructions = 0;
};

// In ascending order of lanes and contexts, without those that executed
// nothing.
std::vector<ContextSummary> find_contexts(const Store &store, Progress *progress = nullptr);
} // namespace chernobog::trace
