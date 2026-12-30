#pragma once
#include "value.hpp"

namespace chernobog::trace
{
// Reads JSON as far as options and saved choices need it: numbers are whole and
// not negative, and an object has each name once. Throws std::invalid_argument
// with a message for people.
Value parse_json(const std::string &text);
} // namespace chernobog::trace
