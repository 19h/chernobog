#pragma once
#include "model.hpp"

namespace chernobog::symbolic
{
struct ExploreOptions
{
    // The function is executed again until nothing changes, but not more often than this. Then
    // loops are taken to change everything.
    uint32_t most_passes = 40;
    // For functions that take too long otherwise. Where ways meet, each register that one of them
    // can have written gets a variable, instead of a choice. The model is as right, and tells
    // less: nothing connects a value with the way that it came on.
    bool is_quick = false;
    // After it, `explore` throws `OutOfTime`. It stays in the terms of the model for the work that
    // comes next.
    Deadline deadline;
    // Gets a line for everything that makes another pass necessary.
    std::function<void(const std::string &line)> explain;
};

// Executes a function once for all inputs. The code must live as long as the model.
//
// Each block is executed after those that lead to it, and where ways meet, a value is a choice
// between them. At the start of a loop, nothing is known about what the loop changes. Which
// registers and places these are is found by trying: at first it is nothing, and whatever
// differs after a round is added, until a pass through the whole function adds nothing more.
// What is left out then is the same in every round, by induction.
std::unique_ptr<Model> explore(const Code &code, const ExploreOptions &options = {});
} // namespace chernobog::symbolic
