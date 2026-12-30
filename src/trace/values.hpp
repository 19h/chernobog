#pragma once
#include "program_code.hpp"
#include "value_place.hpp"

// Which values something had whenever an instruction ran, such as a register or
// the memory that it reads.
namespace chernobog::trace
{
// A place at an instruction.
struct Probe
{
    // Of the instruction, as the addresses of the filter count.
    uint64_t address = 0;
    ValuePlace place;
    // What must have run there. Otherwise the value belongs to other code. Not
    // compared when it is missing.
    std::optional<DatabaseCode> code = {};
    // Probes with the same group have their values counted together.
    uint32_t group = 0;
};

enum class ValueState : uint8_t
{
    known,
    // There was one, but the recording does not have it, or nobody can tell which
    // of several ones is meant.
    unknown,
    // The instruction did nothing of this kind this time.
    absent,
    // Other code ran at the address.
    different
};

struct ObservedValue
{
    // In ascending order of their significance, at most 64.
    std::vector<uint8_t> bytes;
    // Whether it is an address that counts as those of the filter do. This is only
    // possible for `ValuePlace::Kind::next`, where it is false for a target
    // outside the image of the instruction.
    bool is_relative = false;

    // The first eight bytes as a number.
    uint64_t number() const
    {
        return load_little(bytes.data(), bytes.size() < 8 ? bytes.size() : 8);
    }
    bool operator==(const ObservedValue &other) const
    {
        return bytes == other.bytes && is_relative == other.is_relative;
    }
};

struct ValueCount
{
    ObservedValue value;
    uint64_t count = 0;
    // The first event that had it.
    uint64_t first = 0;
};

struct ValueStatistics
{
    // Executions by the state of the value.
    uint64_t known = 0, unknown = 0, absent = 0, different = 0;
    // Only when no value has more than eight bytes. The signed ones take the
    // highest bit of a value for its sign.
    struct Range
    {
        uint64_t lowest = 0, highest = 0;
        int64_t lowest_signed = 0, highest_signed = 0;
        // The most bytes that a value has.
        uint8_t size = 0;
    };
    std::optional<Range> range;
    // The first and the last event with a known value.
    std::optional<uint64_t> first, last;
    // All different values, the most frequent ones first. Missing when there are
    // more than were wanted.
    std::optional<std::vector<ValueCount>> values;
};

// How many different values are counted when nobody asks for less.
constexpr size_t usual_values = size_t(1) << 16;

// Counts the values of all executions that fit the filter, whose addresses are
// not used. The result has one element for every group. Throws UnavailableError
// and Cancelled.
std::vector<ValueStatistics> count_values(const Store &store, const Filter &filter,
                                          const std::vector<Probe> &probes, size_t groups,
                                          size_t most_values = usual_values,
                                          Progress *progress = nullptr);

struct ValueAt
{
    uint64_t event = 0;
    // Position in the list of probes.
    uint32_t probe = 0;
    ValueState state = ValueState::known;
    // Only when it is known.
    ObservedValue value;
};
struct ValueList
{
    // In the order of their events. An event has one for each probe at its
    // address.
    std::vector<ValueAt> values;
    // The event with which the list goes on, or before which it goes on.
    std::optional<uint64_t> next;
};
// The values of the first events from `event` on, or of the last ones before it,
// but not of more than `limit` events.
ValueList list_values(const Store &store, const Filter &filter, const std::vector<Probe> &probes,
                      uint64_t event, size_t limit, Progress *progress = nullptr);
ValueList list_values_before(const Store &store, const Filter &filter,
                             const std::vector<Probe> &probes, uint64_t event, size_t limit,
                             Progress *progress = nullptr);
} // namespace chernobog::trace
