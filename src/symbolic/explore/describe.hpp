#pragma once
#include "explorer.hpp"
#include "split.hpp"
#include "ways.hpp"

namespace chernobog::symbolic
{
struct DescribeOptions
{
    ExploreOptions explore;
    WayOptions ways;
    SplitOptions split;
    // How often loops are split. Each time, those inside of the last ones follow.
    uint32_t most_splits = 6;
    // For everything, instead of the one in `explore`. What is there by then is the result.
    Deadline deadline;
};

struct Description
{
    // The function without what is proved to be impossible, and with split loops. The model
    // belongs to it.
    std::unique_ptr<const Code> code;
    std::unique_ptr<Model> model;
    // For each block, the one of the function that it is a copy of, or `Split::none` when it
    // only chooses a copy.
    std::vector<uint32_t> origins;
    // What Z3 says about the ways of the model that have a condition. In one that is not complete,
    // some of them can be impossible. Otherwise they are left out.
    std::map<Ways::Way, Answer> answers;
    bool is_impossible(const Ways::Way &way) const
    {
        const auto found = answers.find(way);
        return found != answers.end() && found->second == Answer::impossible;
    }
    size_t questions = 0;
    // The loops that were split.
    size_t splits = 0;
    // Whether the deadline was not reached. Otherwise, more ways can be impossible, and more loops
    // could be split.
    bool is_complete = true;
};

// Makes the model of a function, and removes the ways that Z3 proves to be impossible until it
// finds no more of them. In the end, each proof is made again in the model without all of them:
// the first of these ways that execution could take would contradict it.
//
// Then it splits the loops that choose with a number what comes next. When it cannot prove
// that no other number is possible, the loop stays as it was.
//
// At the deadline, the last model is the result in which everything that it leaves out is proved.
// When there is none yet, or somebody has cancelled the work, it throws `OutOfTime`.
Description describe(Code code, const DescribeOptions &options = {});
} // namespace chernobog::symbolic
