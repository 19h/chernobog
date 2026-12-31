#pragma once
#include "cache.hpp"
#include "calls.hpp"
#include "coverage.hpp"
#include "import.hpp"
#include "mapping.hpp"
#include "summary.hpp"
#include "value.hpp"

// The results of queries for the command line, IDC and Python. A member keeps
// its name and meaning as long as `report_schema` stays the same. A missing
// value means that the recording does not tell.
namespace chernobog::trace
{
constexpr uint64_t report_schema = 1;
// How many events there are when nobody asks for more, and the most rows that
// are collected at once.
constexpr uint64_t default_events = 100;
constexpr uint64_t max_rows = 1000000;

// Rows with the same members.
struct Table
{
    std::vector<std::string> columns;
    // Objects.
    std::vector<Value> rows;
    // Where the rows go on when there were more than the limit: the number of
    // an event, or an address.
    Value next;

    // An object with the schema and everything above.
    Value value() const;
};

const char *name_of(rxt::EndReason reason);
// What a recording contains, where it comes from and how it ended.
Value describe_recording(const OpenTrace &trace);
// A window counts once when several lanes have a part of it.
uint64_t count_windows(const Summary &summary);
// How much code and memory was used, and what the recording takes.
Value describe_statistics(const Store &store, const Summary &summary, Progress *progress = nullptr);
// Events from number `from` on.
Table describe_events(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                      Progress *progress = nullptr);
// The last events before number `before`, in ascending order. The result goes on
// before `next`.
Table describe_events_before(const Store &store, const Filter &filter, uint64_t before,
                             size_t limit, Progress *progress = nullptr);
// The columns of both, and all events from number `from` on, one after the
// other.
const std::vector<std::string> &event_columns();
void visit_events(const Store &store, const Filter &filter, uint64_t from,
                  const std::function<void(const Value &)> &visit, Progress *progress = nullptr);
// The event of the other end of a call, or no row when it was not found. The
// result also has "certain" and "reason".
Table describe_call_end(const Store &store, const CallEnd &end, Progress *progress = nullptr);
void set_call_end(Value &result, const CallEnd &end);
// What is shown of coverage.
struct CoverageView
{
    // Ranges of addresses instead of single ones.
    bool ranges = false;
    // The first event and the number of recordings.
    bool shows_first = false, shows_recordings = false;
    // From this address on.
    uint64_t from = 0;
    size_t limit = size_t(max_rows);
    // Whether the addresses are offsets from the first byte of an image, and
    // whether the recording tells which executions did not complete.
    bool is_relative = false, has_failures = false;
};
// Executed addresses. With images in the filter, they are offsets from the first
// byte of the image. The last two members of the view are not used.
Table describe_coverage(const Store &store, const Filter &filter, CoverageView view,
                        Progress *progress = nullptr);
// The same for coverage that was found already.
Table describe_coverage(const std::vector<CoveredAddress> &addresses, const CoverageView &view);
// Guest threads or CPUs, and recording windows.
Table describe_contexts(const Store &store, const Summary &summary, Progress *progress = nullptr);
Table describe_windows(const Summary &summary);
// Address spaces: programs that processes ran, or translation tables of a
// machine. "program" is the number of a module.
Table describe_spaces(const Store &store, Progress *progress = nullptr);
// Loaded images. Throws UnavailableError when the recording has none and does
// not tell that there were none.
Table describe_modules(const Store &store, Progress *progress = nullptr);
// How a recording fits the program of a database: "state", "match", "problem",
// the "modules" that match, and the "spaces" in which the program ran.
Value describe_mapping(const Store &store, const Mapping &mapping);
// What is in a cache, and what was put into it.
Table describe_cache(const std::vector<Cache::Entry> &entries);
Value describe_added(const Cache::Added &added);
} // namespace chernobog::trace
