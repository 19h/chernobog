#pragma once
#include "arguments.hpp"
#include "trace/report.hpp"

namespace chernobog::trace::cli
{
// Rows in the chosen format.
std::string render(const Table &table, Format format);
// A single object as text or JSON.
std::string render(const Value &object, Format format);
} // namespace chernobog::trace::cli
