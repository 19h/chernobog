#pragma once
#include "progress.hpp"
#include "store.hpp"
#include <array>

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
    // Its first and last event.
    uint64_t first = 0, last = 0;
};

// What a lane has executed in a recording window.
struct WindowSummary
{
    uint64_t window = 0;
    uint32_t lane = 0;
    uint64_t instructions = 0;
    uint64_t first = 0, last = 0;
};

// Facts about a whole recording that need a look at each chunk.
struct Summary
{
    // In ascending order of lanes and contexts, and of windows and lanes.
    // Those that executed nothing are not included.
    std::vector<ContextSummary> contexts;
    std::vector<WindowSummary> windows;
    // Instructions with each `rxt::Outcome`.
    std::array<uint64_t, 5> outcomes{};
    // Places where execution was left out.
    uint64_t gaps = 0;
};

Summary summarize(const Store &store, Progress *progress = nullptr);
} // namespace chernobog::trace
