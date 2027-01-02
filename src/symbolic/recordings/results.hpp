#pragma once
#include "symbolic/explore/witness.hpp"

// What recordings say about a function. These are only results, so that everybody can show them
// without the reader of recordings.
namespace chernobog::symbolic
{
// Something that happened in a recording.
struct Seen
{
    uint64_t count = 0;
    // The last instruction before the first time.
    uint64_t first = 0;

    void add(const Seen &other)
    {
        first = count == 0 ? other.first : std::min(first, other.first);
        count += other.count;
    }
};

// From an instruction that decides what comes next to the next one of the same context. Both are
// addresses of the database.
struct RecordedStep
{
    uint64_t from = 0, to = 0;
    // Instead of an address that the program does not have, or that nobody knows.
    static constexpr uint64_t elsewhere = ~uint64_t(0);

    bool operator<(const RecordedStep &other) const
    {
        return from != other.from ? from < other.from : to < other.to;
    }
};

// Something that the model says in another way than the recording.
struct FunctionProblem
{
    // The last instruction before it.
    uint64_t event = 0;
    // Of `Description::code`.
    uint32_t block = 0;
    // Such as "register rax", "memory" or "next instruction".
    std::string place;
    std::string recorded, calculated;
};

struct FunctionCheck
{
    // Recorded calls, how many of them were followed, and how many of these to their end.
    uint64_t calls = 0, followed = 0, complete = 0;
    // When inputs have a value from somebody, `calls` are only those that had it. These had
    // another one, or the recording does not tell.
    uint64_t calls_with_others = 0, calls_without_values = 0;
    // Whether somebody has looked at each call.
    bool has_all_calls = true;
    // The first instruction of the first call.
    uint64_t first = 0;
    uint64_t instructions = 0;
    // Steps of `RecordedWays` that are in none of the followed calls.
    uint64_t left_out = 0;
    // How often execution was in each block of `Description::code`.
    std::map<uint32_t, Seen> blocks;
    // Values that are equal.
    uint64_t equal = 0;
    // Those that the model does not know, by their place and the reason: the name of a result
    // that only the recording has, or `unseen_memory`. The latter can also mean that the model
    // is wrong, when the recording has everything that the function reads.
    static constexpr const char *unseen_memory = "memory that nobody has read or written";
    std::map<std::pair<std::string, std::string>, Seen> unknown;
    // Why calls were not followed any longer, and how often.
    std::map<std::string, uint64_t> ends;
    // How often execution took each way of the model in the followed calls.
    std::map<Ways::Way, Seen> ways;
    // How many calls had a problem. Only the first ones are listed.
    uint64_t wrong = 0;
    std::vector<FunctionProblem> problems;
    // Assumptions that did not hold, with the first event that shows it. What the model says
    // about these calls does not count.
    std::map<std::string, uint64_t> refuted;
};

enum class Label : uint8_t
{
    // At least one recording shows it.
    recorded,
    // No recording shows it, but an input leads there.
    proved,
    // Nobody knows whether execution can get there.
    unknown,
    // It cannot. Only a description that is not complete still has such a way.
    impossible
};
const char *name_of(Label label);

// How something is known to be possible: a way, a node, or a line of the text.
struct Labelled
{
    Label label = Label::unknown;
    // Of `recorded`. It can be more often when only some calls were followed.
    uint64_t count = 0;
    bool is_exact = false;
    // The place of the first recording that shows it, and `Seen::first` of it.
    size_t recording = 0;
    uint64_t event = 0;
    // For the other labels: a recording can show it. Its addresses are those of another way, or,
    // for the start of the function, nobody has looked for calls.
    bool is_uncertain = false;
    // Of `proved`, apart from the start of the function. When it needs results of calls, nobody
    // knows whether these can occur.
    std::shared_ptr<const Witness> witness;
    // Of `unknown`.
    Witnesses::Reason reason = Witnesses::Reason::limit;
};
// For what is there when one of them is, and each time only one. Nothing leads to it without any.
Labelled join_labels(const std::vector<const Labelled *> &ways);

struct Labels
{
    // All ways out of the nodes that are reached.
    std::map<Ways::Way, Labelled> ways;
    // The start of the function, when somebody calls it. `event` is its first instruction.
    Labelled start;
    // How each node is reached: by the ways to it, and the first one also by the start.
    std::vector<Labelled> nodes;
    // That Z3 got.
    size_t questions = 0;
};
} // namespace chernobog::symbolic
