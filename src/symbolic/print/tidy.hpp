#pragma once
#include "outline.hpp"

namespace chernobog::symbolic
{
// Makes an outline shorter, and keeps what it means: nodes without statements disappear,
// conditions that lead to the same node become one, variables that are copies of each other
// share a name, and a variable has only the bits that something uses.
//
// At the deadline, it finishes the step at which it is, and returns false when more are left. It
// throws `OutOfTime` only when somebody has cancelled the work. The outline is of no use then.
bool tidy(Outline &outline, const Deadline &deadline = {});
} // namespace chernobog::symbolic
