#pragma once
#include "builder.hpp"
#include <optional>
#include <string>
#include <vector>

// Functions such as `_BitScanForward` that stand for a machine instruction.
namespace chernobog::symbolic
{
struct HelperArgument
{
    // A step, or a register whose address the function gets.
    uint32_t value = Step::none;
    std::optional<Place> place;
};

struct HelperUse
{
    std::string name;
    std::vector<HelperArgument> arguments;
    // Of the result. Zero when nobody wants it.
    uint32_t bits = 0;
    // The register that gets the result, when it is one.
    std::optional<Place> destination;
    // Registers with the first address of the segments FS and GS.
    std::optional<Place> fs_base, gs_base;
};

// Adds steps that do exactly what the function does. The result is a step with the wanted
// bits, or `Step::none` when none are wanted. Nothing is added, and there is no result, when
// the function has no model or gets other arguments than expected.
std::optional<uint32_t> add_helper(Builder &builder, const HelperUse &use);
} // namespace chernobog::symbolic
