#pragma once
#include "outline.hpp"

// The text of an outline. Every expression has one meaning, so that the text can be read and
// executed again; docs/specifications/symbolic/text.md describes the language.
namespace chernobog::symbolic
{
struct Token
{
    enum class Kind : uint8_t
    {
        // Operations, brackets and spaces.
        plain,
        keyword,
        type,
        number,
        variable,
        // Something at an address of the program, an operation that is known by name, or a
        // register.
        name,
        // Of a structure.
        field,
        label,
        comment
    };
    Kind kind = Kind::plain;
    std::string text;
    // Where a name is in the program.
    std::optional<uint64_t> address = std::nullopt;
};

struct Line
{
    uint32_t indent = 0;
    std::vector<Token> tokens;
    // The instruction that it comes from, when there is one.
    std::optional<uint64_t> address;
    // The statement: a node of the outline, and the place in its list.
    std::optional<std::pair<uint32_t, uint32_t>> statement;
    // What it gives to variables. Counters are not among them.
    std::vector<Outline::Given> given;
    // The ways of the model that lead into the lines below it, or that execution takes when it
    // comes to this line. Each time, it takes exactly one of them.
    std::vector<Ways::Way> ways;
    // Without ways: the node of the model that is executed each time when this line is. In the
    // first line of a loop, this is also so when a `goto` leads behind it.
    std::optional<uint32_t> node;
    // The line with the name of the function. It has neither ways nor a node, because it belongs
    // to the start, to which execution comes once for each call.
    bool is_start = false;
};

struct Text
{
    std::vector<Line> lines;
    // Comments for `Code::fixed`. They belong in front of the others.
    std::vector<Line> fixed;
    // Lines with `goto`.
    size_t jumps = 0;
    // The names of variables, with the terms of the outline.
    std::map<std::string, Term> variables;
    // The names of those of the signature, in its order, and nothing for one that is not there.
    std::vector<std::string> parameters;
    // As the text has them, each one only once.
    Names names;
};

// Without names, they are made from addresses. It throws `OutOfTime` after the deadline of the terms
// of the outline. For a view, this is only when somebody has cancelled the work.
Text write_text(const Code &code, Outline &outline, const Signature &signature,
                const Names &names = {});
std::string to_text(const Text &text);
// The addresses of the program whose names a text can need.
std::vector<uint64_t> list_addresses(const Code &code, const Outline &outline);
} // namespace chernobog::symbolic
