#pragma once
#include "value.hpp"

namespace chernobog::trace
{
// Reads JSON as far as options, saved choices and answers need it: numbers are
// not negative, and are whole or have three decimal places, and an object has
// each name once. Throws std::invalid_argument with a message for people.
Value parse_json(const std::string &text);
} // namespace chernobog::trace
