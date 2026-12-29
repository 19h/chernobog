#pragma once
#include "import.hpp"
#include "query.hpp"
#include "value.hpp"

// The results of queries for the command line, IDC and Python. A member keeps
// its name and meaning as long as `report_schema` stays the same. A missing
// value means that the recording does not tell.
namespace chernobog::trace
{
constexpr uint64_t report_schema = 1;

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

// What a recording contains, where it comes from and how it ended.
Value describe_recording(const OpenTrace &trace);
// Events from number `from` on.
Table describe_events(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                      const Progress *progress = nullptr);
// Executed addresses, or ranges of them, from address `from` on.
Table describe_coverage(const Store &store, const Filter &filter, bool ranges, uint64_t from,
                        size_t limit, Progress *progress = nullptr);
// Guest threads or CPUs.
Table describe_contexts(const Store &store, Progress *progress = nullptr);
} // namespace chernobog::trace
