#pragma once
#include "decompiler.hpp"
#include "../claims.hpp"

namespace chernobog::trace::ida
{
// What the microcode says about a register: that it always has the result of a term after an
// instruction of the program. The term is that of the instruction in the block which contains
// `part`. Nothing when it has something that a recording cannot tell, or when it is not
// certain which values of the program the operands are. This only works up to `MMAT_LOCOPT`:
// after that, the registers of the microcode can have other values than those of the program.
std::optional<Claim> read_term(const mblock_t &block, const minsn_t &part);
} // namespace chernobog::trace::ida
