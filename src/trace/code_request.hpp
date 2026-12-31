#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// Code that the program made or changed.
Value ask_code(const Context &context, Options &options);
} // namespace chernobog::trace
