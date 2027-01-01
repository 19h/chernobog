#pragma once
#include "outline.hpp"

// The text of an outline. Every expression has one meaning, so that the text can be read and
// executed again; docs/specifications/symbolic/text.md describes the language.
namespace chernobog::symbolic
{
// What the database calls something. Without it, names are made from addresses.
class Names
{
  public:
    struct Item
    {
        std::string name;
        // How many bytes after its start the place is, and how many the whole item has. That is
        // 0 for a function.
        uint64_t distance = 0, size = 0;
    };

    virtual ~Names() = default;
    virtual std::optional<Item> find(uint64_t) const { return std::nullopt; }
    // In the frame, by the distance to the stack pointer at the start.
    virtual std::optional<Item> find_slot(int64_t) const { return std::nullopt; }
};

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
        // Something at an address of the program, or an operation that is known by name.
        name,
        label,
        comment
    };
    Kind kind = Kind::plain;
    std::string text;
};

struct Line
{
    uint32_t indent = 0;
    std::vector<Token> tokens;
    // The instruction that it comes from, when there is one.
    std::optional<uint64_t> address;
    // The statement: a node of the outline, and the place in its list.
    std::optional<std::pair<uint32_t, uint32_t>> statement;
    // The ways of the model that lead into the lines below it, or that the line takes.
    std::vector<Ways::Way> ways;
};

struct Text
{
    std::vector<Line> lines;
    size_t jumps = 0;
    // The names of variables, with the terms of the outline.
    std::map<std::string, Term> variables;
};

Text write_text(const Code &code, Outline &outline, const Signature &signature, const Names &names);
std::string to_text(const Text &text);
} // namespace chernobog::symbolic
