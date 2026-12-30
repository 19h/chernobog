#pragma once
#include "state_report.hpp"
#include "values.hpp"

// Observed values as results of queries, see report.hpp.
namespace chernobog::trace
{
// How many different values are shown when nobody asks for more.
constexpr uint64_t default_values = 100;

// The members of a value: "value", or "offset" when it is an address that counts
// from the first byte of the image in which the instruction ran.
void set_value(Value &row, const ObservedValue &value, bool has_images);
// "known", "unknown", "absent" or "different".
const char *name_of(ValueState state);

// One row for each different value, the most frequent ones first, with how often
// it was observed and in which event at first. The facts tell how many executions
// have a value, and which are the lowest and the highest one. `has_images` tells
// whether the filter had some. The rows begin with the value at position `from`.
StateReport describe_values(const ValueStatistics &statistics, bool has_images, uint64_t from,
                            size_t limit);

// One row for each event and place, in the order of the events. "place" is a
// position in the list of probes.
Table describe_values(const ValueList &list, bool has_images);
} // namespace chernobog::trace
