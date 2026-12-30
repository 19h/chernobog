#pragma once
#include "request_parts.hpp"

namespace chernobog::trace
{
// The registers and the memory at an event.
Value ask_registers(const Context &context, Options &options);
Value ask_memory(const Context &context, Options &options);
} // namespace chernobog::trace
