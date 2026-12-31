#pragma once
#include "rxt/config.hpp"

namespace chernobog::trace
{
// Where functions find their first arguments, and where they leave their result, when
// all of these are numbers.
struct Convention
{
    // Registers. When they are empty, the arguments are on the stack, one after the
    // other, from the stack pointer on that was there before the call.
    const char *arguments[4];
    const char *result;
    // Of each of them, in bytes.
    uint32_t size;

    bool has_registers() const { return *arguments[0]; }
};
// `mode` is that of the instruction that calls. Null for an instruction set whose rules
// are not known.
const Convention *find_convention(rxt::Isa isa, uint8_t mode, bool is_windows);
} // namespace chernobog::trace
