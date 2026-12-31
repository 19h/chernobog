#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// The settings for the order of checks, which can be changed, and what the analyses have
// looked at since their last look at each function.
Value ask_priority(const Context &context, Options &options);
} // namespace chernobog::trace
