#pragma once
#include "options.hpp"
#include "request_parts.hpp"

namespace chernobog::trace
{
// Compares what analyses of the database conclude with recordings, or writes the claims down
// for the command line.
Value ask_consistency(const Context &context, Options &options);
} // namespace chernobog::trace
