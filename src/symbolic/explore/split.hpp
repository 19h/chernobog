#pragma once
#include "model.hpp"
#include <functional>
#include <set>

// Takes loops apart whose start chooses with a number what comes next, such as those of
// flattened functions.
namespace chernobog::symbolic
{
struct SplitOptions
{
    // Of the new code. A loop that needs more stays as it is.
    size_t most_blocks = 4096;
    // How many more copies there can be, in percent, than blocks that do more than to choose the
    // next one. In a flattened function there are hardly any. A loop that reads the input of a
    // small machine needs a copy for each state of the machine, and is easier to read as it is.
    size_t most_growth = 50;
    // Gets a line for each loop that chooses with a number.
    std::function<void(const std::string &line)> explain;
};

struct Split
{
    static constexpr uint32_t none = ~uint32_t(0);

    Code code;
    // For each block, the one that it is a copy of, or `none` when it only chooses a copy.
    std::vector<uint32_t> origins;
    // For the start of each loop that was split: the block of the new code that begins the loop
    // as it was, for all numbers that nobody expects.
    std::map<uint32_t, uint32_t> rest;
};

// Each number that the start of such a loop can have gets its own copy of the blocks that
// execution can reach with it. The numbers come from the model, but nothing depends on them:
// where a way led to the start of the loop, the new code compares the number, and goes to the
// loop as it was when it is another one. So it does the same as before for every input.
//
// Leaves out the loops that start at a block in `refused`. Returns nothing when there is no
// loop to split.
std::optional<Split> split_loops(const Code &code, Model &model, const std::set<uint32_t> &refused,
                                 const SplitOptions &options = {});
} // namespace chernobog::symbolic
