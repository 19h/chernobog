#pragma once
#include "rxt/config.hpp"
#include <string>

namespace chernobog::trace
{
// Consecutive bytes of the registers of a recording.
struct RegisterPart
{
    // The cell that has the first byte, and its position there.
    uint16_t cell = 0;
    uint8_t offset = 0;
    // At most 64 bytes.
    uint8_t size = 8;

    // The first cell behind it.
    uint16_t end_cell() const { return uint16_t(cell + (offset + size + 7u) / 8); }
};

// Finds a register by its name in the recording, or by any other name that
// assemblers have for it or for a part of it, such as "eax" and "w0". Capital
// letters are the same. "xmm0[8,4]" are the 4 bytes that begin behind the first
// 8. Throws std::invalid_argument for a name that the instruction set does not
// have, and UnavailableError when the recording lacks the register.
RegisterPart find_register(const rxt::Architecture &architecture, const std::string &name);

// How `find_register` names the first bytes of a register, which can have more.
// Empty when there is no such register, or when it has less.
std::string name_first_bytes(rxt::Isa isa, const std::string &name, size_t size);
} // namespace chernobog::trace
