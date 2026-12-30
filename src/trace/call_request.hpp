#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// "calls": which functions called each other, with their places in the database.
Value ask_calls(const Context &context, Options &options);
} // namespace chernobog::trace
