#pragma once
#include "../function_text.hpp"

struct cfunc_t;

namespace chernobog::trace::ida
{
// Reads what the decompiler shows for a function. The text must be ready.
//
// A recording knows registers and memory, but no variables. An assignment is
// only used when its instruction gives exactly this value to the place of the
// variable. Otherwise the definition has a reason instead of a place.
FunctionText read_function(cfunc_t &function);
} // namespace chernobog::trace::ida
