#pragma once
#include "writer.hpp"

// Places in a text, for somebody who looks at something else.
namespace chernobog::symbolic
{
// The first line that comes from the instruction at an address. When there is none, it is the
// first one of the closest instruction before it, and nothing when all of them are behind it.
std::optional<size_t> find_line(const Text &text, uint64_t address);
// The first line with these words from a line on, or the last one up to it. Large and small
// letters from A to Z are the same. Nothing has no words.
std::optional<size_t> find_line(const Text &text, const std::string &words, size_t from,
                                bool is_backward = false);

// The lines with a variable.
struct VariableLines
{
    // As in its declaration, with a space or a star at the end: `u32 `, `node *`.
    std::string type;
    // Those that give it a value, and those that use it. A line can do both.
    std::vector<size_t> set, used;
};
// Nothing when the text has no variable of this name.
std::optional<VariableLines> find_variable(const Text &text, const std::string &name);
} // namespace chernobog::symbolic
