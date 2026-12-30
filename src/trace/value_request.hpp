#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// The values that places at instructions had, counted or one after the other.
Value ask_values(const Context &context, Options &options);
} // namespace chernobog::trace
