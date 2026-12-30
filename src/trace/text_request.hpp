#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// "strings": texts that instructions used, with their places in the database, and
// whether other recordings have them, too.
Value ask_strings(const Context &context, Options &options);
} // namespace chernobog::trace
