#pragma once
#include "instructions.hpp"
#include "common/warn_off.h"
#include <ua.hpp>
#include "common/warn_on.h"

// Hex-Rays leaves out instructions that people do not want to see: those that make and remove
// the frame, save registers, check the stack protector, or load a table of jumps. The rules
// here translate them from the instruction itself, and also those for which the microcode has
// something else than the processor.
namespace chernobog::symbolic
{
struct X86Rule
{
    enum class Kind : uint8_t
    {
        // There is no rule.
        none,
        // Execution goes on behind it.
        plain,
        jump,
        // It jumps under a condition.
        branch,
        call,
        // The target comes from a register or from memory. Hex-Rays never leaves these out.
        computed_jump,
        computed_call,
        leave
    };
    Kind kind = Kind::none;
    // It changes the stack pointer. The microcode can have a part of it, such as the flags.
    bool changes_frame = false;
    // The microcode has something else than the processor, for example the carry of
    // SBB RDX, -1. docs/specifications/symbolic/steps.md has a list.
    bool replaces_microcode = false;
    // Of a jump or a call.
    ea_t target = BADADDR;
};

// Everything here is only for instructions of x86 processors.
X86Rule find_x86_rule(const insn_t &instruction);

// Adds the steps of a plain instruction.
void add_x86_steps(Translator &translator, const insn_t &instruction);

// Writes something unknown to a place in memory that the instruction has as an operand.
// Returns false when it is not clear how large the place is.
bool forget_x86_memory(Translator &translator, const insn_t &instruction, const op_t &operand,
                       const std::string &name);

// Whether the instruction loads all registers of x87 and all vector registers from memory. The
// microcode has it as a function that changes none of them.
bool restores_x86_vectors(uint16 type);

// Whether the registers ST(0), ST(1) and so on are others afterwards than the microcode says.
bool changes_x87_stack(uint16 type);

// Whether an instruction with this name uses the registers of x87, and no memory without an
// operand for it.
bool is_x87_instruction(const insn_t &instruction, const std::string &name);

// Adds what the microcode of an x87 instruction does not tell about the status word. It comes
// after the other steps of the instruction.
void add_x87_status(Translator &translator, const insn_t &instruction);

// Whether the instruction has a number with 80 bits in memory.
bool has_long_double(const insn_t &instruction);

// Where a computed jump, a computed call or a return goes. A return also moves the stack pointer.
uint32_t find_x86_target(Translator &translator, const insn_t &instruction);

// Whether a branch is taken, as a step with one bit.
uint32_t find_x86_condition(Translator &translator, const insn_t &instruction);
} // namespace chernobog::symbolic
