#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// Lists the bookmarks of a recording after it has changed, imported or exported
// them.
Value ask_bookmarks(const Context &context, Options &options);
} // namespace chernobog::trace
