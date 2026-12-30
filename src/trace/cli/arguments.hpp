#pragma once
#include "trace/options.hpp"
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

enum class Command : uint8_t
{
    inspect,
    stats,
    verify,
    events,
    registers,
    memory,
    exports,
    coverage,
    contexts,
    spaces,
    modules,
    windows,
    import,
    index,
    cache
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
    // They belong to the filter.
    FilterNames names;
    // Number of an event, or an address for coverage.
    uint64_t from = 0;
    // Print the last events before this one.
    std::optional<uint64_t> before;
    // Print only the other end of the call at this event.
    std::optional<uint64_t> return_of, call_of;
    std::optional<uint64_t> limit;
    // The event whose state is wanted, and whether that after it is meant.
    std::optional<uint64_t> event;
    bool after = false;
    // The wanted memory, which must be a single range, and whether it has physical
    // addresses.
    std::vector<AddressRange> memory;
    bool is_physical = false;
    // Print only the number of events.
    bool count = false;
    bool ranges = false;
    // Print the first event of each address.
    bool first = false;
    // Directory of the cache, or empty for the default.
    std::string cache;
    bool no_cache = false;
    // Key of an entry of the cache.
    std::string remove;
    bool remove_stale = false, remove_all = false;
    // Print the help or the version and nothing else.
    bool help = false, version = false;
};

extern const char *const help_text;

// `arguments` starts after the name of the program.
Arguments parse_arguments(const std::vector<std::string> &arguments);
} // namespace chernobog::trace::cli
