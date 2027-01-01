#pragma once
#include "symbolic/code/code.hpp"

// Shows what a called function does in the place of its call.
namespace chernobog::symbolic
{
// The code of `caller` with the blocks of `callee` in the place of every call of it. The address
// to return to goes on the stack, as the processor puts it there, and the copy returns to it. So
// nothing is assumed: when the function changes that address, the model shows the other way.
//
// Calls in the copy stay calls, also of the same function. Returns nothing when there is no
// call with a fixed address, when one of them cannot be replaced, or when the function ends
// with a jump to another one.
std::optional<Code> insert_function(const Code &caller, const Code &callee);
} // namespace chernobog::symbolic
