#pragma once
#include "writer.hpp"

// What the variables of a text are in the program, for somebody who wants to see their values in
// a recording.
namespace chernobog::symbolic
{
struct VariableNote
{
    // Where a recording can have its value.
    struct Source
    {
        uint64_t address = 0;
        // What to ask for there, as recordings understand it: `rdi` is the register when the
        // instruction starts, `eax:after` the register after it, `rax:returned` the register when
        // a call has just returned to the instruction, and `write` what it stores. The variable can
        // have only the lowest bits of that, when nothing uses the others. Empty for what has no
        // name there, such as a flag.
        std::string of;
        // The lines that give this value to the variable. None for what the caller gives.
        std::vector<size_t> lines = {};
    };

    Outline::Variable::Kind kind = Outline::Variable::Kind::held;
    // Its place in the frame, as the distance to the stack pointer at the start.
    std::optional<int64_t> slot;
    std::vector<Source> sources;

    // Where the caller leaves a parameter.
    struct Input
    {
        // A register or a part of it, as for `Source`. Otherwise empty.
        std::string of;
        // The distance to the stack pointer at the start.
        std::optional<uint64_t> slot;
        // In bytes.
        uint32_t size = 0;
    };
    std::optional<Input> input;
};
const char *name_of(Outline::Variable::Kind kind);

// By the names in the text.
std::map<std::string, VariableNote> list_variables(const Code &code, const Outline &outline,
                                                   const Signature &signature, const Text &text);
} // namespace chernobog::symbolic
