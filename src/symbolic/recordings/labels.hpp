#pragma once
#include "function_check.hpp"

// How each way through a function is known to be possible.
namespace chernobog::symbolic
{
// What is known from one recording. Without both of them, it is as if there were no recording.
struct Evidence
{
    const RecordedWays *ways = nullptr;
    const FunctionCheck *check = nullptr;
};

// Only from recordings: what none of them shows is `unknown`, or `impossible` when that is proved.
// `evidence` has one entry for each recording.
Labels label_recorded(const Description &description, const std::vector<Evidence> &evidence);
// Searches inputs for everything that is `unknown`. `options.known` is not used.
void find_inputs(Labels &labels, const Description &description, WitnessOptions options = {});
// Both.
Labels label_ways(const Description &description, const std::vector<Evidence> &evidence,
                  const WitnessOptions &options = {});
} // namespace chernobog::symbolic
