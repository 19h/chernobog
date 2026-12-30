#pragma once
#include "effects.hpp"
#include "happenings.hpp"
#include "value.hpp"

// Members that several kinds of rows have.
namespace chernobog::trace
{
template <typename Number> Value describe_number(const std::optional<Number> &number)
{
    return number ? Value::number(*number) : Value();
}
Value describe_context(uint64_t context);
// The process of an address space, when it belongs to one.
Value describe_process(const History &history, const std::optional<uint32_t> &space);
// Adds "address", and "module" and "offset" for its image, which is a position in
// `History::images`.
void set_address(Value &row, const History &history, uint64_t address,
                 const std::optional<uint32_t> &image);
// A number of `size` bytes from its bytes in ascending order. Those that are
// not known become question marks.
std::string wide_number(const std::vector<std::optional<uint8_t>> &bytes);
Value describe_register(const rxt::Register &entry, const Cells &cells);
// Adds "address", "size", "access", "shared", "offset" and "name" of a mapping
// with these rights.
void set_mapping(Value &row, const rxt::MapEvent &mapping, uint8_t rights);
// Adds how a thread or a process ended.
void set_ending(Value &row, const std::optional<rxt::Ending> &ending);
// An object with "kind", which is the name of the kind, and what is known about
// it. `lane` has the event.
Value describe_happening(const Store &store, uint32_t lane, const Happening &happening);
} // namespace chernobog::trace
