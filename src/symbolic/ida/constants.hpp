#pragma once
#include "symbolic/code/code.hpp"

namespace chernobog::symbolic
{
// Copies the read-only memory whose address is in the steps of a function, and the tables of its
// switches. Each one goes on until something else has a name or a reference. When the program
// `is_fixed` to its addresses, a number of the right size that is mapped counts as an address.
// Only the main thread can call it, and the database stays the same.
void copy_constants(Code &code, bool is_fixed);
} // namespace chernobog::symbolic
