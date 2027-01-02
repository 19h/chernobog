#pragma once
#include "writer.hpp"

// The text of a view for solvers, in SMT-LIB 2. It says what has to hold when execution comes to
// a place, for every input. So no solution is a proof that it never does, as long as what the text
// assumes is true. docs/specifications/symbolic/formulas.md describes the names in it.
namespace chernobog::symbolic
{
struct Formulas
{
    // Something without a definition, for which a solver looks for a value.
    struct Symbol
    {
        enum class Kind : uint8_t
        {
            // At the start of the function.
            input,
            // Where a loop begins a later round, or can be entered at several places.
            merged,
            // After a statement.
            result,
            // Whether this is not the first visit of the node since the last one of its dominator.
            // In a loop with several entries, it also holds when nodes before this one were
            // executed after it.
            again,
            // How far the program is from its place in the database.
            moved
        };
        Kind kind = Kind::input;
        std::string name;
        // The variable of the outline. Nothing for memory and for what is no variable.
        Term term = nullptr;
        bool is_memory = false;
        // Of the outline, and the place of the statement.
        uint32_t node = 0, statement = 0;
    };

    std::string text;
    std::vector<Symbol> symbols;
    // For each line of the text: the condition that holds when execution comes to it. It is empty
    // for a line to which execution does not come, such as a bracket.
    std::vector<std::string> conditions;
};

// `text` belongs to the outline. Throws `OutOfTime` after the deadline of its terms.
Formulas write_formulas(const Code &code, const Outline &outline, const Signature &signature,
                        const Text &text);
// What comes behind the formulas to ask for an input with which execution comes to a line. Throws
// std::invalid_argument when nobody can ask for it.
std::string write_question(const Formulas &formulas, const Text &text, size_t line);
} // namespace chernobog::symbolic
