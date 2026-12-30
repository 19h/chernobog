#pragma once
#include "request_parts.hpp"
#include "state_report.hpp"

namespace chernobog::trace
{
// The registers and the memory at an event.
Value ask_registers(const Context &context, Options &options);
Value ask_memory(const Context &context, Options &options);

// Adds the facts and the rows.
Value finish_answer(Value start, StateReport report);
} // namespace chernobog::trace
