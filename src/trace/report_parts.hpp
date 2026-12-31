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
// Adds "mode" and "bytes" of an instruction.
void set_code(Value &row, rxt::Isa isa, const rxt::Form &form);
// A number of `size` bytes from its bytes in ascending order. Those that are
// not known become question marks.
std::string wide_number(const std::vector<std::optional<uint8_t>> &bytes);
Value describe_register(const rxt::Register &entry, const Cells &cells);
// Adds "address", "size", "access", "shared", "offset" and "name" of a mapping
// with these rights.
void set_mapping(Value &row, const rxt::MapEvent &mapping, uint8_t rights);
// The same for mapped memory that an instruction of a lane found, with the first
// event that finds it like this as "from", and the first one that does not as
// "until".
Value describe_mapped(const Store &store, uint32_t lane, const MappedMemory &memory);
// Adds how a thread or a process ended.
void set_ending(Value &row, const std::optional<rxt::Ending> &ending);
// An object for each of them with "kind", which is the name of the kind, and what
// is known about it. Those that tell the contents of memory which adjoins become
// one. `lane` has the events.
Value describe_happenings(const Store &store, uint32_t lane,
                          const std::vector<Happening> &happenings);
} // namespace chernobog::trace
