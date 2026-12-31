#pragma once
#include "code.hpp"

namespace chernobog::symbolic
{
// One line for each step, so that code of real functions can be a fixture for tests.
std::string to_text(const Code &code);
// Reads what `to_text` wrote. Throws std::invalid_argument with the number of the line.
Code parse_code(const std::string &text);
} // namespace chernobog::symbolic
