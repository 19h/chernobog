#pragma once
#include "code.hpp"

// Gives inputs of a function a value, because somebody wants to know what it does then.
namespace chernobog::symbolic
{
// Everything that follows from the code is only right when the input has this value. Throws
// std::invalid_argument when it cannot have one, and says why.
void fix_value(Code &code, const Fixed &fixed);
} // namespace chernobog::symbolic
