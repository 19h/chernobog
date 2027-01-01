#pragma once
#include "describe.hpp"
#include <chrono>

// Finds inputs with which a function takes its ways. Without one, nobody knows whether
// execution ever gets to a place that Z3 could not exclude.
namespace chernobog::symbolic
{
// The start of a function, and what it gets from outside on its way.
struct Witness
{
    // What something has after so many executed nodes, by its name in the model.
    using Time = std::pair<size_t, std::string>;

    // Registers and bytes of memory. Those that are not there are 0, apart from the stack pointer
    // and what never changes.
    std::map<std::string, Number> registers;
    std::map<uint64_t, uint8_t> memory;
    // How far the running program is away from its place in the database.
    uint64_t distance = 0;
    // Results of calls, and values from the processor or the system. When there are any, it is
    // not proved that they can occur.
    std::map<Time, Number> given;
    // What calls write.
    std::map<Time, std::map<uint64_t, uint8_t>> changes;
    // Every way that execution takes, one after the other.
    std::vector<Ways::Way> ways;
};

struct WitnessOptions
{
    // Where the program and the stack pointer are.
    uint64_t distance = 0;
    uint64_t stack = 0x7ffd0000;
    // For all ways of a function. Those that are left have no input then.
    std::chrono::milliseconds most{2000};
    // Ends the search, too. When somebody cancels it, there is no result.
    Deadline deadline;
    // How many steps of paths are tried for each way, and how many of them are kept together.
    size_t most_steps = 2000, most_kept = 200000;
    // Of the conditions of a path, and how many are calculated before Z3 gets a question.
    size_t most_terms = 20000, most_searched = 20000;
    // For each way.
    size_t most_questions = 40;
    // For each question. There are many, and an answer is no proof, so they are short.
    Limits limits{300000, 1000, 1024, 30000};
    // Which ways have one already, such as those that were recorded.
    std::set<Ways::Way> known;
};

struct Witnesses
{
    // Every one is executed in the model: it takes the way, no assumption is refuted before, and
    // nothing decides that nobody can choose.
    std::map<Ways::Way, std::shared_ptr<const Witness>> found;

    // Why the other ways have none. It is no proof that there is none.
    enum class Reason : uint8_t
    {
        // On every path, something decides that nobody can choose: a flag that the processor
        // leaves undefined, or an operation that only has a name.
        undecided,
        // No path is possible with this stack pointer and this place of the program.
        no_path,
        // There were too many paths, or a question was too hard.
        limit
    };
    std::map<Ways::Way, Reason> open;
    // That Z3 got.
    size_t questions = 0;
};
const char *name_of(Witnesses::Reason reason);

Witnesses find_witnesses(const Description &description, const WitnessOptions &options = {});
} // namespace chernobog::symbolic
