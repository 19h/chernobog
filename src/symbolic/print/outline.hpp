#pragma once
#include "names.hpp"
#include "symbolic/explore/ways.hpp"
#include <algorithm>
#include <limits>
#include <map>
#include <set>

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
        // In `Names`.
        uint32_t type = Type::none;
        // Nobody knows whether the function has it. It is only there when something uses it, or
        // one behind it.
        bool is_guess = false;
    };
    std::vector<Parameter> parameters;
    // Registers.
    std::vector<Place> results;
    // Of a result in one register.
    uint32_t result_type = Type::none;
    // Those that have the same value for the caller afterwards.
    std::vector<Place> saved;
    // Those in which a function can have arguments, when this one ends with a jump to it.
    std::vector<Place> passed;
};

// Expressions are terms, too. These are their differences to the ones of a model:
// - Each `input` is a variable, which can change.
// - There is one memory without stores, which stands for what memory has where the expression is.
//   Every other memory is a variable that holds all of it as it was before.
// - The stack pointer at the start is an input. Addresses in the frame are sums with it.
struct Outline
{
    // An instruction that calculates a value, or gets it.
    struct Source
    {
        uint64_t address = 0;
        // The register that has it afterwards, or nothing when the instruction stores it.
        std::optional<Place> place;
        // For the result of a call: the instruction behind the call, where it is there.
        std::optional<uint64_t> returned = std::nullopt;

        bool operator==(const Source &other) const
        {
            return address == other.address && place == other.place && returned == other.returned;
        }
    };

    // A variable gets a value.
    struct Given
    {
        Term to = nullptr, value = nullptr;
        // There can be others, and a number can have none.
        std::vector<Source> sources = {};

        // With any sources.
        bool operator==(const Given &other) const { return to == other.to && value == other.value; }
        // It stands for the other one, too.
        void add_sources(const Given &other)
        {
            for (const Source &each : other.sources)
                if (std::find(sources.begin(), sources.end(), each) == sources.end())
                    sources.push_back(each);
        }
    };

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
        // Those of everything that it gets. Counters and parameters have none.
        std::vector<Source> sources = {};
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
        // Of each variable in `to`.
        std::vector<std::vector<Source>> sources;
        // Of a call: the registers with the results in `to`.
        std::vector<Place> places;
        Term address = nullptr, value = nullptr;
        const Call *call = nullptr;
        Term target = nullptr;
        // The registers of `Call::more` come after those of `Call::arguments`. There, a parameter
        // with fewer bits than its register tells nothing about the bits above it.
        std::vector<Term> arguments;
        // There can be more arguments, in registers that this function has given no value: they
        // have what the caller, or another function, has left there.
        bool has_more = false;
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
        std::vector<Given> values;
        // The ways of the model that it stands for. Whenever execution takes this one, it takes
        // exactly one of them, and never otherwise.
        std::vector<Ways::Way> of;

        // When the function jumps elsewhere instead of returning.
        Term jump = nullptr;
        // For `outside`: the results, or the arguments of a jump with `has_more` as for a call.
        // Behind this number of them, there are registers that the caller expects unchanged.
        std::vector<std::pair<Place, Term>> results;
        size_t result_count = 0;
        bool has_more = false;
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
    // Blocks of the model between such a condition and the place where its ways come together.
    // Execution passes them there, and the outline does not. A node for one of them is for
    // other ways that lead to it.
    std::set<uint32_t> passed;
    // Blocks that lead back to themselves until this way is taken, and nothing is different then.
    // The outline comes to them once for all rounds.
    std::map<uint32_t, Ways::Way> idle_loops;
    // Variables that hold all of memory as it was, because something loads from it later.
    size_t older_memories = 0;
};

// Gives every variable the sources of its values. Call it when they have changed.
void collect_sources(Outline &outline);
// Whether a variable is this parameter, or a part of it. No variable is a parameter on the stack.
// That one is a place in memory.
bool is_same(const Signature::Parameter &parameter, const Outline::Variable &variable);
// The value that somebody has given to it in `Code::fixed`, or null. It can have fewer bits than
// one that is only possible.
const Fixed *find_fixed(const Code &code, const Signature::Parameter &parameter);
// All that occur in it, operands first.
std::vector<Term> list_terms(const Outline &outline);
// The registers that it shows at the end of the function.
std::vector<Place> list_results(const Outline &outline);

struct OutlineOptions
{
    // How many times as long as usual the search for shorter terms can take.
    unsigned patience = 1;
    // A value can need a variable that gets what is left of it on each way to a node. This can
    // need another one on a way, and so on. Without any, the text has the value as it is, with
    // memory as it was before, or byte by byte.
    uint32_t most_splits = 200;
    // For tests: without it, a value from before a store is always written byte by byte.
    bool has_older_memory = true;
    Deadline deadline;
};

// Uses the terms of the model and adds to them. It can also add to its assumptions. After the
// deadline, it throws `OutOfTime`, and the model is as good as before.
Outline make_outline(Model &model, const Signature &signature, const OutlineOptions &options = {});
} // namespace chernobog::symbolic
