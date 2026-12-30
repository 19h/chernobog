#pragma once
#include "report.hpp"
#include "state.hpp"

// States as results of queries, see report.hpp.
namespace chernobog::trace
{
// Rows with members that are about all of them.
struct StateReport
{
    // An object.
    Value facts;
    Table table;

    // An object with the schema, the facts and the table.
    Value value() const;
};

// The registers of the thread or CPU that executes an event, one per row, with
// their contents before and after it. "certain" is false when the recording
// does not tell everything that changes registers.
StateReport describe_registers(const Store &store, uint64_t event);
// Memory at an event, with one row for bytes about which the same is known.
// "mapped" is what a program has mapped at the first address. For a machine, the
// rows tell where the memory is among the physical addresses. The range can also
// be one of these.
StateReport describe_memory(const Store &store, uint64_t event, Moment moment,
                            const AddressRange &range, bool is_physical,
                            Progress *progress = nullptr);
// "before" or "after". Throws std::invalid_argument for other text.
Moment parse_moment(const std::string &text);
} // namespace chernobog::trace
