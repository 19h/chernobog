#pragma once
#include "request_parts.hpp"

// Choosing which coverage the windows of a database show as colors.
namespace chernobog::trace
{
Value ask_overlay(const Context &context, Options &options);
// Finds the coverage again when recordings were changed since then. When that is
// not possible, the overlay has a problem and no content.
void update_overlay(const Context &context);
} // namespace chernobog::trace
