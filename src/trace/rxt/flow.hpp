#pragma once
#include "config.hpp"
#include "form.hpp"

namespace chernobog::trace::rxt
{
// How the instruction in `bytes` can continue. The bytes contain nothing else.
// Recordings tell it for every instruction; other traces need this. It follows
// from the encoding, so that a conditional call is a call. What really happened
// follows from the next instruction.
//
// The mode can be `unknown_mode`. For Arm code, the result is then unknown.
Flow classify(Isa isa, uint8_t mode, Bytes bytes);
} // namespace chernobog::trace::rxt
