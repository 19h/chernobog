#pragma once
#include "recorded_calls.hpp"
#include "recorded_ways.hpp"

// Compares the model of a function with what the function did in a recording.
namespace chernobog::symbolic
{
struct FunctionCheckOptions
{
    // Of each function. They are spread over the recording.
    size_t most_calls = 16;
    // What the recording shows of the function. When it has steps that are in none of these
    // calls, others are followed, too.
    const RecordedWays *ways = nullptr;
    size_t most_more_calls = 64;
    // When inputs have a value from somebody: how many calls can show whether they had it.
    size_t most_tried_calls = 2000;
    // Of each call, without those that it called.
    size_t most_instructions = 4000;
    // Of the model. An instruction that repeats itself has many.
    size_t most_nodes = 20000;
    // The registers in which somebody wants the results. Called functions have to keep those on
    // which they depend.
    std::vector<Place> results = {};
    // After it, there is no result.
    Deadline deadline;
};

// The function at this place in the list of `calls`. Nothing else may use the description
// meanwhile, because its terms grow. Throws `OutOfTime` after a deadline.
FunctionCheck check_function(const Description &description, const RecordedCalls &calls,
                             size_t function, const FunctionCheckOptions &options = {});
} // namespace chernobog::symbolic
