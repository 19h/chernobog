#pragma once
#include "function_check.hpp"
#include "symbolic/explore/witness.hpp"

// How each way through a function is known to be possible.
namespace chernobog::symbolic
{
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

struct LabelledWay
{
    Label label = Label::unknown;
    // Of `recorded`. It can be more often when only some calls were followed.
    uint64_t count = 0;
    bool is_exact = false;
    // The position of a recording that shows it, and `Seen::first` of it.
    size_t recording = 0;
    uint64_t event = 0;
    // For the other labels: a recording can show it, because its addresses are those of another
    // way.
    bool is_uncertain = false;
    // Of `proved`. When it needs results of calls, nobody knows whether these can occur.
    std::shared_ptr<const Witness> witness;
    // Of `unknown`.
    Witnesses::Reason reason = Witnesses::Reason::limit;
};

// What is known from one recording.
struct Evidence
{
    const RecordedWays *ways = nullptr;
    const FunctionCheck *check = nullptr;
};

struct Labels
{
    // All ways out of the nodes that are reached.
    std::map<Ways::Way, LabelledWay> ways;
    // How each node is reached, by the best label of a way to it, and `impossible` without one. The
    // start of the function is recorded when one of its calls is.
    std::vector<Label> nodes;
    // That Z3 got.
    size_t questions = 0;
};

// `evidence` has one entry for each recording. `options.known` is not used.
Labels label_ways(const Description &description, const std::vector<Evidence> &evidence,
                  WitnessOptions options = {});
} // namespace chernobog::symbolic
