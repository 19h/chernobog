#pragma once
#include "recorded_calls.hpp"
#include "recorded_ways.hpp"

// Compares the model of a function with what the function did in a recording.
namespace chernobog::symbolic
{
// Something that the model says in another way than the recording.
struct FunctionProblem
{
    // The last instruction before it.
    uint64_t event = 0;
    // Of `Description::code`.
    uint32_t block = 0;
    // Such as "register rax", "memory" or "next instruction".
    std::string place;
    std::string recorded, calculated;
};

struct FunctionCheck
{
    // Recorded calls, how many of them were followed, and how many of these to their end.
    uint64_t calls = 0, followed = 0, complete = 0;
    uint64_t instructions = 0;
    // Steps of `RecordedWays` that are in none of the followed calls.
    uint64_t left_out = 0;
    // How often execution was in each block of `Description::code`.
    std::map<uint32_t, Seen> blocks;
    // Values that are equal.
    uint64_t equal = 0;
    // Those that the model does not know, by their place and the reason: the name of a result
    // that only the recording has, or `unseen_memory`. The latter can also mean that the model
    // is wrong, when the recording has everything that the function reads.
    static constexpr const char *unseen_memory = "memory that nobody has read or written";
    std::map<std::pair<std::string, std::string>, Seen> unknown;
    // Why calls were not followed any longer, and how often.
    std::map<std::string, uint64_t> ends;
    // How often execution took each way of the model in the followed calls.
    std::map<Ways::Way, Seen> ways;
    // How many calls had a problem. Only the first ones are listed.
    uint64_t wrong = 0;
    std::vector<FunctionProblem> problems;
    // Assumptions that did not hold, with the first event that shows it. What the model says
    // about these calls does not count.
    std::map<std::string, uint64_t> refuted;
};

struct FunctionCheckOptions
{
    // Of each function. They are spread over the recording.
    size_t most_calls = 16;
    // What the recording shows of the function. When it has steps that are in none of these
    // calls, others are followed, too.
    const RecordedWays *ways = nullptr;
    size_t most_more_calls = 64;
    // Of each call, without those that it called.
    size_t most_instructions = 4000;
    // Of the model. An instruction that repeats itself has many.
    size_t most_nodes = 20000;
};

// The function at this place in the list of `calls`. Nothing else may use the description
// meanwhile, because its terms grow.
FunctionCheck check_function(const Description &description, const RecordedCalls &calls,
                             size_t function, const FunctionCheckOptions &options = {});
} // namespace chernobog::symbolic
