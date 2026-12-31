#pragma once
#include "decompiler.hpp"
#include "../../common/warn_off.h"
#include <ua.hpp>
#include "../../common/warn_on.h"
#include <optional>
#include <string>
#include <vector>

// Questions about the instructions of the current database.
namespace chernobog::trace::ida
{
// Nothing when there is no code.
std::optional<insn_t> decode(ea_t address);
// Where the database says that it can go, except to the one behind it.
std::vector<ea_t> find_targets(const insn_t &instruction);
// Whether the one behind it can be next, also after a call.
bool goes_on(const insn_t &instruction);
// The target that is written in a conditional jump, whatever the references in the database say.
std::optional<ea_t> read_conditional_target(const insn_t &instruction);

struct ConditionalJump
{
    ea_t address = BADADDR, target = BADADDR, next = BADADDR;
};
std::optional<ConditionalJump> read_conditional_jump(const insn_t &instruction);
// Where the program certainly goes on in the same function when the instruction
// has completed. A call returns.
std::optional<ea_t> find_successor(const insn_t &instruction);
// Whether an instruction for 32-bit ARM only does something when a condition is
// true.
bool is_predicated(const insn_t &instruction);
// Whether a target can keep what it had before.
bool is_conditional_move(const insn_t &instruction);

// As `find_register` of the engine reads it: the first bytes of a register that
// has a number of the processor module or of the decompiler. Empty when the
// recordings have no such name.
std::string name_register(int number, size_t size);
std::string name_decompiler_register(int number, size_t size);

// Whether an operand gives a value of this size to a register, which has a
// number of the decompiler. Writing the lower half of a 64-bit register sets all
// of it.
bool sets_register(const insn_t &instruction, int number, size_t size);
// The position of the only operand in memory that is written, or that is only
// read. It must have this size.
std::optional<int> find_written_memory(const insn_t &instruction, size_t size);
std::optional<int> find_read_memory(const insn_t &instruction, size_t size);
} // namespace chernobog::trace::ida
