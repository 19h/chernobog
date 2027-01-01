#pragma once
#include "outline.hpp"

namespace chernobog::symbolic
{
// Makes an outline shorter, and keeps what it means: nodes without statements disappear,
// conditions that lead to the same node become one, variables that are copies of each other
// share a name, and a variable has only the bits that something uses.
void tidy(Outline &outline);
} // namespace chernobog::symbolic
