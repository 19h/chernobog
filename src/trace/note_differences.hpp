#pragma once
#include "notes.hpp"

// Notes for the text of a function that tell what differs between recordings.
namespace chernobog::trace
{
// What both sides observed at a site.
struct SiteDifference
{
    // For each side, why none of its recordings can tell anything, or empty.
    std::array<std::string, 2> obstacles;
    // The values, or where calls went. For a branch, 1 stands for true and 0 for false.
    ComparedValues values;
    // The values of `values`, as one of the recordings had them.
    std::map<CommonValue, ObservedValue> looks;
    // Of the values as numbers. Whether some of them are addresses, whose numbers can be others
    // in each execution.
    std::array<std::optional<ValueStatistics::Range>, 2> ranges;
    std::array<bool, 2> has_addresses = {false, false};
    // How many different values each side has, and how many of them only this side has. They
    // are also known when `values` has not all of them. Not for a branch.
    std::array<size_t, 2> distinct = {0, 0}, alone = {0, 0};
    // Whether a recording has more different values than anybody compares. Then only `ranges`
    // tell something.
    bool is_open = false;
};

struct DifferenceFacts
{
    // It keeps the recordings.
    std::shared_ptr<const Comparison> comparison;
    // The code of the lines that ran in each part, with addresses of the database.
    std::array<std::vector<std::vector<CoveredCode>>, 2> coverage;
    // For all sites of the text.
    std::vector<SiteDifference> sites;
    // See the functions of `Comparison` with these names.
    std::array<uint64_t, 2> instructions = {0, 0};
    std::array<bool, 2> is_complete = {false, false};
};
// Can run in another thread. Throws RequestError, UnavailableError, std::invalid_argument for
// a part that a recording does not have, and Cancelled.
DifferenceFacts find_differences(const NoteOrder &order, Progress *progress = nullptr);

// As `write_notes`. Only what differs has a text.
std::vector<Note> write_differences(const NoteOrder &order, const DifferenceFacts &facts,
                                    DatabaseReader &database);
} // namespace chernobog::trace
