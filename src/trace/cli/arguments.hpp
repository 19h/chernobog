#pragma once
#include "trace/query.hpp"
#include <stdexcept>
#include <string>
#include <vector>

namespace chernobog::trace::cli
{
// The command line cannot be understood.
struct UsageError : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

enum class Command
{
    inspect,
    verify,
    events,
    coverage,
    contexts,
    import
};

enum class Format
{
    text,
    json,
    jsonl,
    csv
};

struct Arguments
{
    Command command = Command::inspect;
    std::string file;
    std::string output;
    Format format = Format::text;
    Filter filter;
    // Number of an event, or an address for coverage.
    uint64_t from = 0;
    std::optional<uint64_t> limit;
    // Print only the number of events.
    bool count = false;
    bool ranges = false;
    // Print the help or the version and nothing else.
    bool help = false, version = false;
};

extern const char *const help_text;

// `arguments` starts after the name of the program.
Arguments parse_arguments(const std::vector<std::string> &arguments);
} // namespace chernobog::trace::cli
