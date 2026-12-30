#pragma once
#include "decompiler.hpp"
#include "../program_code.hpp"

namespace chernobog::trace::ida
{
// How people read a number of this type.
NumberLook look_of(const tinfo_t &type);
// Nothing when the database has no type for the function that starts at an
// address, or when there is no decompiler to name its registers.
std::optional<Prototype> read_prototype(ea_t function);
} // namespace chernobog::trace::ida
