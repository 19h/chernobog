#pragma once
#include "symbolic/memory/changes.hpp"
#include "symbolic/terms/state.hpp"
#include <memory>

// What a function does for every input: which way it takes under which conditions, what it
// calls and stores, and what registers and memory have in the end. All of it is calculated from
// the inputs of the function, and from variables that begin anew where a loop does.
namespace chernobog::symbolic
{
// A value at the start of a node, mostly of a loop. Each edge to the node gives it a number.
struct Variable
{
    enum class Kind : uint8_t
    {
        // What a register or a place in memory has.
        value,
        // The same, as the distance to the address of `object`.
        distance,
        // The number of rounds before this one.
        rounds
    };

    // An input of this name.
    Term term = nullptr;
    Kind kind = Kind::value;
    // The register, or the place in memory.
    std::optional<Place> place;
    Term address = nullptr;
    Term object = nullptr;
};

struct Effect
{
    enum class Kind : uint8_t
    {
        store,
        call
    };
    Kind kind = Kind::store;
    // In the block.
    uint32_t step = 0;
    // Of a store.
    Term address = nullptr, value = nullptr;
    // Of a call. The arguments are those of `call`, and the results are inputs.
    const Call *call = nullptr;
    Term target = nullptr;
    std::vector<Term> arguments;
    // What is in the registers of `Call::more`.
    std::vector<std::pair<Place, Term>> more;
    // Addresses in the frame that are in other registers for arguments.
    std::vector<std::pair<Place, Term>> others;
    std::vector<std::pair<Place, Term>> results;
    // All of memory before and after the effect.
    Term before = nullptr, after = nullptr;
};

// A step that loads from memory, or whose result comes from elsewhere.
struct Reading
{
    // In the block, and how many effects come before it.
    uint32_t step = 0, effects = 0;
    Term value = nullptr;
    // Nothing for what comes from elsewhere. That has operands.
    Term address = nullptr;
    std::vector<Term> of;
    // Whether no store and no call changes the place in memory.
    bool is_constant = false;
};

// A step that gives a register a value.
struct Writing
{
    uint32_t step = 0;
    Place place;
    Term value = nullptr;
};

struct ModelEdge
{
    uint32_t target = 0;
    // The place in `Block::targets`.
    uint32_t way = 0;
    // One bit, for the case that the start of the edge is reached.
    Term condition = nullptr;
    // For the only way that is left, because the others were proved to be impossible: what its
    // condition was. It always holds there, and the rules do not know that.
    Term proved = nullptr;
    bool goes_back = false;
    // The new values of `ModelNode::variables` of the target, and its memory.
    std::vector<Term> values;
    Term memory = nullptr;
};

struct ModelNode
{
    // It is left out when nothing leads to it.
    bool is_reached = false;
    // Mostly for the start of a loop, when the loop changes something. The memory is nothing when
    // it stays the same.
    std::vector<Variable> variables;
    Term memory = nullptr;
    // What holds whenever the node is reached, besides the facts of its dominator: the last node
    // that every way to this one goes through, or nothing for the first.
    std::vector<Term> facts;
    uint32_t dominator = none;
    static constexpr uint32_t none = ~uint32_t(0);
    std::vector<Effect> effects;
    std::vector<ModelEdge> edges;
    // The code says that execution never goes there. The model is right when none of these
    // conditions can hold.
    std::vector<ModelEdge> impossible;
    // Registers and memory at the start and at the end.
    std::optional<State> start, end;
    // In the order of their steps.
    std::vector<Reading> readings;
    std::vector<Writing> writings;

    enum class Leave : uint8_t
    {
        // The function goes on in another node, or stops there.
        no,
        returns,
        // To `leave_target`, which is no part of the function.
        jumps
    };
    Leave leave = Leave::no;
    // One bit. When the code says that execution stays in the function, it is there without
    // `leave`, and never holds.
    Term leave_condition = nullptr;
    Term leave_target = nullptr;
};

struct Model
{
    explicit Model(const Code &described);

    const Code *code;
    Terms terms;
    Regions regions{terms};
    Changes changes{terms, regions};
    // One for each block of the code.
    std::vector<ModelNode> nodes;
    // The registers and memory at the start, each register with its name, and the same with the
    // values that somebody has given to some of them.
    const State inputs;
    State start;
    // The stack pointer at the start, and the address to which the function returns.
    Term stack = nullptr, return_address = nullptr;
    // The node in which an input gets its number, for all but those of the start.
    std::unordered_map<Term, uint32_t> defined_in;
    // How often the function was executed until nothing changed anymore.
    uint32_t passes = 0;
    // Each node where ways meet begins anew, as the start of a loop does.
    bool is_quick = false;
    // A store that can change a place that should always have the same value. The model is wrong
    // then.
    struct Overwritten
    {
        uint32_t node = 0, step = 0;
        uint64_t address = 0;
    };
    std::optional<Overwritten> overwritten;
};

// For tests and messages.
std::string to_text(const Model &model);
} // namespace chernobog::symbolic
