#pragma once
#include "trace/allocation_report.hpp"
#include "trace/claim_checks.hpp"
#include "trace/options.hpp"
#include "trace/text_report.hpp"
#include <array>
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
    values,
    calls,
    strings,
    allocations,
    code,
    exports,
    coverage,
    compare,
    consistency,
    regression,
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
    // Number of an event, an address for coverage, or a position in the list of
    // different values.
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
    // Which uses of the memory are printed instead of its contents, if any.
    std::vector<std::string> uses;
    // Print the parts of registers, too.
    bool parts = false;
    // What has the wanted values at the address of the filter, and whether they
    // are printed one after the other.
    std::vector<std::string> places;
    bool history = false;
    // The event whose callers are wanted or when memory was there, or the invocation of
    // which the calls are.
    std::optional<uint64_t> at, by;
    // Where counted calls are made.
    Filter sites;
    // Which texts are wanted, without the filter and the limits. `is_complete` and
    // `has_lifetime` have members of their own.
    TextOrder texts;
    bool is_complete = false, has_lifetime = false;
    // Which allocations are wanted, without the filter, `at` and the limits, and the
    // functions that made them.
    AllocationOrder allocations;
    std::vector<AllocatorFunction> allocators;
    // Print only the allocation that has this address.
    std::optional<uint64_t> owner_of;
    // Which code is wanted, as in `CodeOrder`.
    bool is_changed = false, has_unchanged = false, has_regions = false;
    // The invocation in which something must have happened.
    std::optional<uint64_t> within;
    // Print only the number of events or texts, or how often each call was made.
    bool count = false;
    bool ranges = false;
    // Print the first event of each address.
    bool first = false;
    // What is compared. The first file is that of side A.
    struct Side
    {
        std::vector<std::string> files;
        // Only the lane, the context, the window and the events are set.
        Filter filter;
        // The invocation that is compared instead.
        std::optional<uint64_t> call;
    };
    std::array<Side, 2> sides;
    // Which table is printed, or empty for a summary of all of them. Its rows, together
    // with the addresses and `ranges`, as in `ComparisonOrder`.
    std::string show;
    bool has_same = false, is_ranked = false;
    std::optional<uint32_t> image;
    // Whether files with the same name are taken for the same image.
    bool by_name = false;
    // The file with claims, and which of them are wanted. `mapping` tells where their
    // program is in the recording.
    std::string claims;
    ClaimChoice claim_choice;
    std::vector<Verdict> verdicts;
    MappingChoice mapping;
    bool has_all_spaces = false;
    // The file with what the recording is expected to have, or empty to make one. Whether
    // everything must have run equally often, and whether only the program is wanted.
    std::string baseline;
    bool is_exact = false, is_program = false;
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
