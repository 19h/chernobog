#pragma once
#include "query.hpp"
#include <string>

// The text that a decompiler makes for a function, as far as a recording can
// tell something about it. Every address is one of the database.
namespace chernobog::trace
{
// How people read a number.
struct NumberLook
{
    enum class Kind : uint8_t
    {
        number,
        character,
        // Of code or data.
        address,
        floating
    };
    Kind kind = Kind::number;
    bool is_signed = false;

    bool operator==(const NumberLook &other) const
    {
        return kind == other.kind && is_signed == other.is_signed;
    }
};

// Something in the text that has an instruction of its own.
struct Site
{
    enum class Kind : uint8_t
    {
        // A condition, with what its jumps do.
        branch,
        call,
        // A value at an instruction.
        value
    };
    // Where a jump goes when the condition is true, or when it is false. Between
    // the parts of a condition there are jumps with only one of both.
    struct Way
    {
        uint64_t jump = 0, target = 0;
        bool is_true = false;

        bool operator==(const Way &other) const
        {
            return jump == other.jump && target == other.target && is_true == other.is_true;
        }
    };

    Kind kind = Kind::value;
    // Position of the line.
    uint32_t line = 0;
    // For a branch, that of its first jump.
    uint64_t address = 0;
    // What people call the value, such as the name of a variable. Whether the
    // line tells it already.
    std::string label;
    bool is_obvious = false;
    // As `parse_place` reads it. Only for values.
    std::string place;
    NumberLook look;
    // Whether only those who want details need it.
    bool is_detail = false;
    // Whether the program computes the target of the call.
    bool is_indirect = false;
    // Only for branches.
    std::vector<Way> ways;

    bool operator==(const Site &other) const
    {
        return kind == other.kind && line == other.line && address == other.address &&
               label == other.label && is_obvious == other.is_obvious && place == other.place &&
               look == other.look && is_detail == other.is_detail &&
               is_indirect == other.is_indirect && ways == other.ways;
    }
};

// A variable that the decompiler shows.
struct Variable
{
    // Where it gets a value.
    struct Definition
    {
        uint64_t address = 0;
        // As `parse_place` reads it. Empty when nobody can tell which value the
        // variable gets, and then `problem` has the reason.
        std::string place, problem;
        uint32_t line = 0;
    };
    // `location` is for people, such as "rbx".
    std::string name, type, location;
    bool is_argument = false;
    // Then other functions and statements can change it, too.
    bool is_address_taken = false;
    NumberLook look;
    std::vector<Definition> definitions;
};

struct FunctionText
{
    struct Line
    {
        uint32_t number = 0;
        // Of its statements.
        std::vector<AddressRange> code;

        bool operator==(const Line &other) const
        {
            return number == other.number && code == other.code;
        }
    };
    // Where the function starts, and the line with its name.
    uint64_t address = 0;
    uint32_t header = 0;
    // In the order of their numbers. Lines without code are missing.
    std::vector<Line> lines;
    std::vector<Site> sites;
    std::vector<Variable> variables;

    // Whether the same notes fit both.
    bool has_same_sites(const FunctionText &other) const
    {
        return address == other.address && header == other.header && lines == other.lines &&
               sites == other.sites;
    }
};
} // namespace chernobog::trace
