#pragma once
#include "comparisons.hpp"
#include "coverage.hpp"
#include "function_text.hpp"
#include "request_parts.hpp"
#include "values.hpp"

// Notes for the text of a function that tell what a recording observed there,
// such as how often a condition was true.
namespace chernobog::trace
{
enum class NoteMode : uint8_t
{
    off,
    // How often each line was executed.
    minimal,
    // Conditions, calls, and the values of variables and arguments.
    standard,
    // Everything, with where it comes from.
    detailed,
    // What there was last at a chosen event.
    historical,
    // What differs between recordings.
    differential
};
const char *name_of(NoteMode mode);
// Throws std::invalid_argument for another name.
NoteMode parse_note_mode(const std::string &name);

// What notes are made from. It does not change when the session does.
struct NoteOrder
{
    NoteMode mode = NoteMode::standard;
    // Only for `NoteMode::historical`.
    uint64_t event = 0;
    // Not for `NoteMode::differential`.
    std::shared_ptr<const LoadedRecording> recording;
    // Which executions count. It must be about the program.
    FilterOrder filter;
    // Only for `NoteMode::differential`, with what keeps comparisons. It must live longer.
    SidesOrder sides;
    Comparisons *comparisons = nullptr;
    std::shared_ptr<const FunctionText> text;
    // What the database has at the instructions of the sites, by their address.
    std::map<uint64_t, DatabaseCode> code;
};

// How many different values are counted for a site.
constexpr size_t most_noted_values = 256;

// A value that was observed, for the first time or at last in this event.
struct SeenValue
{
    ObservedValue value;
    uint64_t count = 0, event = 0;
    // The address of the database that it is.
    std::optional<uint64_t> address;
};

// What was observed at a site.
struct SiteFacts
{
    // Why the recording cannot tell anything, or empty.
    std::string obstacle;
    // The values, or where calls went. Without the list of values.
    ValueStatistics statistics;
    // How many different values there are. Missing when there are too many.
    std::optional<size_t> distinct;
    // The most frequent ones.
    std::vector<SeenValue> values;
    // Of a branch. When it is not known where a jump went, it is not counted.
    uint64_t when_true = 0, when_false = 0, unclear = 0;

    // For `NoteMode::historical`: the last event, with its value unless this is
    // not known, or with the result of the condition.
    std::optional<uint64_t> last;
    std::optional<SeenValue> last_value;
    bool last_result = false;
};

struct DifferenceFacts;
struct NoteFacts
{
    // Only for `NoteMode::differential`, which has nothing else.
    std::shared_ptr<const DifferenceFacts> differences;

    // Whether the recording tells which executions did not complete.
    bool has_failures = false;
    // The code of the lines, with addresses of the database.
    std::vector<CoveredCode> coverage;
    // For all sites of the text.
    std::vector<SiteFacts> sites;
    // The last time that the function was entered, for `NoteMode::historical`.
    std::optional<uint64_t> entry;
};
// Can run in another thread. Throws RequestError, UnavailableError and
// Cancelled.
NoteFacts find_facts(const NoteOrder &order, Progress *progress = nullptr);

struct Note
{
    enum class Kind : uint8_t
    {
        // Of the function.
        entry,
        // Of a line.
        executions,
        branch,
        call,
        value
    };
    Kind kind = Kind::value;
    uint32_t line = 0;
    // For a line, that of its first instruction.
    uint64_t address = 0;
    // As in `Site`.
    std::string label, place;
    // What the line shows.
    std::string text;
    // Everything about it, for those who point at the line.
    std::vector<std::string> details;
};
const char *name_of(Note::Kind kind);

// Asks the database for names. The notes of a line follow each other.
std::vector<Note> write_notes(const NoteOrder &order, const NoteFacts &facts,
                              DatabaseReader &database);
// The notes of each line as one text, by the number of the line. When there is
// too much for a line, the text ends with an ellipsis.
std::map<uint32_t, std::string> join_notes(const std::vector<Note> &notes, NoteMode mode);
} // namespace chernobog::trace
