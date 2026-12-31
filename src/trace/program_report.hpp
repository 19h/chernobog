#pragma once
#include "mapping.hpp"
#include "options.hpp"

// The program of a database, as answers and files have it.
namespace chernobog::trace
{
const char *name_of(rxt::Isa isa);
// Null for an unknown one.
Value describe_format(rxt::ImageFormat format);
Value describe_program(const DatabaseImage &program);
// Reads what `describe_program` makes. Throws std::invalid_argument.
DatabaseImage read_program(Options &options);
} // namespace chernobog::trace
