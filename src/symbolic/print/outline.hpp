#pragma once
#include "symbolic/explore/ways.hpp"
#include <limits>

// What a function does, without what nobody can notice: only what it stores for others, what it
// calls, what it returns, and the conditions that decide about that. Everything that only
// prepares it is a part of an expression, or a variable with a name.
namespace chernobog::symbolic
{
// How a function gets its arguments, and what it leaves for its caller.
struct Signature
{
    struct Parameter
    {
        std::string name;
        // A register. Otherwise a place behind the address to which the function returns.
        std::optional<Place> place;
        uint64_t distance = 0;
        uint32_t bits = 64;
    };
    std::vector<Parameter> parameters;
    // Registers.
    std::vector<Place> results;
    // Those that have the same value for the caller afterwards.
    std::vector<Place> saved;
};

// Expressions are terms, too. These are their differences to the ones of a model:
// - Each `input` is a variable, which can change.
// - There is one memory without stores, which stands for what memory has where the expression is.
//   Every other memory is a variable that holds all of it as it was before.
// - The stack pointer at the start is an input. Addresses in the frame are sums with it.
struct Outline
{
    struct Variable
    {
        enum class Kind : uint8_t
        {
            // From the caller. The name is that of the register, or of the parameter.
            parameter,
            // Gets a value on each way to a node.
            merged,
            // The number of rounds before this one.
            rounds,
            // Holds the value of an expression.
            held,
            // From a call, or from elsewhere.
            result
        };
        Term term = nullptr;
        Kind kind = Kind::held;
        // Where the function has it: in a register, or at an address in the frame, as the
        // distance to the stack pointer at the start.
        std::optional<Place> place;
        std::optional<int64_t> slot;
        // Of a parameter: how the model calls it.
        std::string name;
    };

    struct Statement
    {
        enum class Kind : uint8_t
        {
            // `to` gets `value`.
            assign,
            // Memory at `address` gets `value`.
            store,
            // `to` gets the results that something uses.
            call,
            // The same for a step that gets its result from elsewhere. `name` tells which one.
            obtain
        };
        Kind kind = Kind::assign;
        // The block of the code, and the step or `Step::none`.
        uint32_t block = 0, step = Step::none;
        std::vector<Term> to;
        // Of a call: the registers with the results in `to`.
        std::vector<Place> places;
        Term address = nullptr, value = nullptr;
        const Call *call = nullptr;
        Term target = nullptr;
        std::vector<Term> arguments;
        // Addresses in the frame in other registers that the function can read.
        std::vector<std::pair<Place, Term>> others;
        std::string name;
    };

    struct Way
    {
        static constexpr uint32_t outside = ~uint32_t(0);
        // Another node, or `outside`.
        uint32_t target = outside;
        // Nothing for the only way.
        Term condition = nullptr;
        // What variables of the target get, all at once.
        std::vector<std::pair<Term, Term>> values;
        // The ways of the model that it stands for.
        std::vector<Ways::Way> of;

        // For `outside`: the values for the caller.
        std::vector<std::pair<Place, Term>> results;
        // When the function jumps elsewhere instead of returning.
        Term jump = nullptr;
    };

    struct Node
    {
        // Of the code.
        uint32_t block = 0;
        std::vector<Statement> statements;
        // Without any, execution stops here.
        std::vector<Way> ways;
    };

    std::unique_ptr<Terms> terms;
    Term memory = nullptr, stack = nullptr;
    // The first one is the start.
    std::vector<Node> nodes;
    std::vector<Variable> variables;
    // From here on, other functions can read the frame, because the function has shown them an
    // address in it. This is the distance to the stack pointer at the start, and larger than all
    // others when the function shows nothing.
    int64_t shown_from = std::numeric_limits<int64_t>::max();
    // Where the frame has registers for the caller, which nothing else uses. Other functions
    // could read that, and nobody tells them.
    std::map<int64_t, Place> saved;
    // Stores that only the function itself could read, and it does not, and those to `saved`.
    size_t hidden_stores = 0;
    // Conditions that decide about nothing.
    size_t hidden_conditions = 0;
    // Variables that hold all of memory as it was, because something loads from it later.
    size_t older_memories = 0;
};

// Uses the terms of the model and adds to them. It can also add to its assumptions.
Outline make_outline(Model &model, const Signature &signature);
} // namespace chernobog::symbolic
