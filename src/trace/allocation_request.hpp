#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// Memory that the program had from its allocation functions, see `answer`.
Value ask_allocations(const Context &context, Options &options);
} // namespace chernobog::trace
