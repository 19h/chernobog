#pragma once
#include "register_part.hpp"

namespace chernobog::trace
{
// Memory that an instruction names, such as a variable on the stack.
struct NamedMemory
{
    // The cell of the register to which the address is relative, with the value
    // that the instruction finds there. When it is missing, the address counts
    // as that of the instruction does.
    std::optional<uint16_t> base;
    uint64_t address = 0;
    // At most 64 bytes.
    uint8_t size = 8;
};

// Something that can have a value when an instruction runs.
struct ValuePlace
{
    enum class Kind : uint8_t
    {
        // A register when the instruction starts.
        before,
        // A register when the instruction has completed. It need not have changed.
        after,
        // A register when a call has just returned to the instruction: a result of
        // the call in front of it.
        returned,
        // Memory that the instruction reads or writes.
        read,
        write,
        // Where this memory is.
        read_address,
        write_address,
        // The address where the thread or CPU goes on after the instruction.
        next
    };
    Kind kind = Kind::before;
    // For the first three.
    RegisterPart part = {};
    // Which of the reads, or of the writes, is meant, starting at zero. When both
    // are missing, there must be only one. Memory can only be named for `read`
    // and `write`.
    std::optional<uint32_t> number = {};
    std::optional<NamedMemory> memory = {};
};

// Reads what people and scripts write:
//
//   eax                a register, or a part of one, before the instruction
//   eax:after          after the instruction
//   eax:returned       when a call has returned to the instruction
//   read, write        the only read or write of the instruction
//   read:1             the second one
//   read-address, write-address, read-address:1
//                      where that is
//   read[rbp-0x8,4]    the memory at this address, with its size
//   write[0x404040,4]
//   next               where execution goes on
//
// Throws std::invalid_argument for something else, and UnavailableError when the
// recording lacks the register.
ValuePlace parse_place(const rxt::Architecture &architecture, const std::string &text);
// Why no value can be known in a recording, or empty.
std::string find_obstacle(const rxt::Config &config, const ValuePlace &place);
// Throws UnavailableError when this is so for all places.
void check_places(const rxt::Config &config, const std::vector<ValuePlace> &places);
} // namespace chernobog::trace
