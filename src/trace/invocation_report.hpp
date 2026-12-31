#pragma once
#include "invocations.hpp"
#include "report.hpp"

// Calls as results of queries, see report.hpp. These functions throw
// UnavailableError when the recording does not tell which instructions follow
// each other, and Cancelled.
namespace chernobog::trace
{
// Rows, and what they are about in the same order.
struct CallRows
{
    Table table;
    std::vector<Invocation> calls;
    // Positions in `History::spaces` for the first instruction of each.
    std::vector<std::optional<uint32_t>> spaces;
};

// The invocations around an event, the innermost one first.
CallRows describe_calls_around(const Store &store, uint64_t event, Progress *progress = nullptr);
// A single one. Throws std::invalid_argument when there is no such invocation.
CallRows describe_call(const Store &store, uint64_t invocation, Progress *progress = nullptr);
// What an invocation has called, from a position in this list on. "next" is a
// position, too. Throws like `describe_call`.
CallRows describe_calls_by(const Store &store, uint64_t invocation, uint64_t from, size_t limit,
                           Progress *progress = nullptr);
// Those without a known caller, in the same way. The filter chooses their lanes,
// contexts and windows, and events of which they must have had one.
CallRows describe_first_calls(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                              Progress *progress = nullptr);
// How execution came to some code, as `find_entries` tells it. The rows also have
// "event" and "entered", and "next" is an event.
CallRows describe_calls_of(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                           Progress *progress = nullptr);
// The most rows of these functions when nobody says how many.
constexpr size_t default_calls = 100;

// Which calls are counted.
struct CallChoice
{
    // As for `Invocations::edges`.
    Filter filter;
    // Where the instructions are, and where the calls came to at first or with
    // their first jump. Only addresses, images and spaces are used. When an address
    // had several images, the one at the first of these calls counts.
    Filter sites, targets;
};
// The most frequent ones come first. Calls in modules of a machine are the same ones in
// all its address spaces, and have the space of the first of them.
std::vector<CallEdge> count_calls(const Store &store, const CallChoice &choice,
                                  Progress *progress = nullptr);
// One row for each from a position on. "next" is a position. "space" tells rows
// apart that have code outside of modules.
Table describe_call_counts(const Store &store, const std::vector<CallEdge> &edges, uint64_t from,
                           size_t limit, Progress *progress = nullptr);

// Finds the images at addresses of calls without restoring their chunks.
class CallPlaces
{
  public:
    // The store must outlive this.
    explicit CallPlaces(const Store &store, Progress *progress = nullptr)
        : store_(store), history_(store.history(progress))
    {
    }
    const History &history() const { return history_; }
    // What was at an address of a space when an event ran. Position in
    // `History::images`.
    std::optional<uint32_t> image(uint64_t event, const std::optional<uint32_t> &space,
                                  uint64_t address) const;
    // Whether a filter selects such an address. Only its addresses, images and spaces
    // are used, and one without any of them selects everything, even what is not known.
    bool has(const Filter &code, uint64_t event, const std::optional<uint32_t> &space,
             std::optional<uint64_t> address) const;
    // Adds `name`, `name`_module and `name`_offset. "address" has the others
    // without its own name.
    void set(Value &row, const std::string &name, uint64_t event,
             const std::optional<uint32_t> &space, const std::optional<uint64_t> &address) const;

  private:
    const Store &store_;
    const History &history_;
};
} // namespace chernobog::trace
