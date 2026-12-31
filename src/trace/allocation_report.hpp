#pragma once
#include "allocations.hpp"
#include "report.hpp"

// Memory that programs got from functions as results of queries, see report.hpp.
namespace chernobog::trace
{
// Which allocations are wanted. Everything that is set must apply.
struct AllocationOrder
{
    // The call that allocated it, or otherwise the one that released it. Registers,
    // accesses, flows and kinds are not used.
    Filter calls;
    // It was there when this event ran, for the program that ran it.
    std::optional<uint64_t> event;
    // It has a byte in one of these ranges, if there are any.
    std::vector<AddressRange> memory;
    // Not set when it does not matter.
    std::function<bool(const Allocation &)> is_wanted;
    // Names of its states, and of the function that allocated it, if there are any.
    std::vector<std::string> states, functions;
    // Fewest bytes.
    uint64_t least = 0;
    // Position in the list of what is wanted, and the most rows.
    uint64_t from = 0;
    size_t limit = 0;
};

struct AllocationRows
{
    // "next" is a position in the list.
    Table table;
    std::vector<Allocation> allocations;
    // How many are wanted, and the sum of the sizes that are known.
    uint64_t count = 0, bytes = 0;
};

// In the order in which they were allocated. Throws std::invalid_argument for a state
// that does not exist, and Cancelled.
AllocationRows describe_allocations(const Store &store, const Allocations &all,
                                    const AllocationOrder &order, Progress *progress = nullptr);
// The one to which an address belonged when an event ran, or the last one before, if
// there was any. The row also has "there" and the "offset" of the address.
AllocationRows describe_allocation_at(const Store &store, const Allocations &all, uint64_t event,
                                      uint64_t address, Progress *progress = nullptr);
constexpr size_t default_allocations = 100;
// Adds what is known about all rows.
void set_facts(Value &result, const Allocations &all, const AllocationRows &rows);

// Whether one of the ranges has a byte of it, when its first byte is at `address`.
bool has_part_in(const Allocation &allocation, uint64_t address,
                 const std::vector<AddressRange> &ranges);
// "released-again" when something came back that was not there.
std::string state_of(const Allocation &allocation);
// The functions that were called, with how often.
Value describe_allocators(const Allocations &all);
} // namespace chernobog::trace
