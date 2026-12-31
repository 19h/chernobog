#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <tuple>
#include <vector>

// The values that something had in several recordings, and what differs between them.
namespace chernobog::trace
{
// A number that a register or memory had, as several recordings can have it.
struct CommonValue
{
    enum class Kind : uint8_t
    {
        number,
        // An address in an image, wherever that was loaded.
        place,
        // An address of other memory. Nothing tells which memory of another recording
        // is the same, so that all of these are equal.
        memory
    };
    Kind kind = Kind::number;
    // Position in `CommonImages::list`, for a place.
    uint32_t image = 0;
    // For a place, counted from the first byte of its image. Zero for other memory.
    uint64_t number = 0;

    bool operator==(const CommonValue &other) const
    {
        return kind == other.kind && image == other.image && number == other.number;
    }
    bool operator<(const CommonValue &other) const
    {
        return std::tie(kind, image, number) < std::tie(other.kind, other.image, other.number);
    }
};

// How often something had each of its values.
class ValueSet
{
  public:
    // With more different values than these, only their range and a checksum are known.
    static constexpr size_t most = 64;
    struct Entry
    {
        CommonValue value;
        uint64_t count = 0;
        // The first event that had it.
        uint64_t event = 0;
    };

    void add(const CommonValue &value, uint64_t event)
    {
        note(value, event);
        if (last_ < entries_.size() && entries_[last_].value == value)
            ++entries_[last_].count;
        else if (is_many_)
            checksum_ += checksum_of(value);
        else
            add_entry({value, 1, event});
    }
    // Several times the same value. Only the first event is known, so that `last_event` and
    // `last` do not count.
    void add(const Entry &entry);
    // There was one, but the recording does not have it.
    void add_unknown(uint64_t count = 1) { unknown_ += count; }
    void add(const ValueSet &other);

    uint64_t known() const { return known_; }
    uint64_t unknown() const { return unknown_; }
    // Whether there were too many different ones.
    bool is_many() const { return is_many_; }
    // Without an order. Empty when there were too many.
    const std::vector<Entry> &entries() const { return entries_; }
    // Only when there were too many: equal for the same values in any order, if each one
    // occurs equally often.
    uint64_t checksum() const { return checksum_; }
    // Those that are numbers. The first one is greater when there is none.
    uint64_t lowest() const { return lowest_; }
    uint64_t highest() const { return highest_; }
    // Of the events with a known value.
    uint64_t first_event() const { return first_event_; }
    uint64_t last_event() const { return last_event_; }
    const CommonValue &last() const { return last_value_; }

  private:
    void note(const CommonValue &value, uint64_t event)
    {
        ++known_;
        if (value.kind == CommonValue::Kind::number)
        {
            lowest_ = value.number < lowest_ ? value.number : lowest_;
            highest_ = value.number > highest_ ? value.number : highest_;
        }
        first_event_ = event < first_event_ ? event : first_event_;
        if (event >= last_event_)
        {
            last_event_ = event;
            last_value_ = value;
        }
    }
    static uint64_t checksum_of(const CommonValue &value);
    void add_entry(const Entry &entry);
    // Keeps only a checksum of the entries.
    void drop_entries();

    std::vector<Entry> entries_;
    // The entry that was used last.
    size_t last_ = 0;
    uint64_t known_ = 0, unknown_ = 0;
    uint64_t lowest_ = ~uint64_t(0), highest_ = 0;
    uint64_t first_event_ = ~uint64_t(0), last_event_ = 0;
    uint64_t checksum_ = 0;
    CommonValue last_value_;
    bool is_many_ = false;
};

// The different values that one recording tells.
struct DistinctValues
{
    // In ascending order. Empty when there are too many.
    std::vector<CommonValue> values;
    // Those of a `ValueSet` with too many.
    uint64_t checksum = 0, known = 0;

    bool operator==(const DistinctValues &other) const
    {
        return values == other.values && checksum == other.checksum && known == other.known;
    }
    bool operator<(const DistinctValues &other) const
    {
        return std::tie(values, checksum, known) <
               std::tie(other.values, other.checksum, other.known);
    }
};

// In how many recordings something had the same values.
struct Agreement
{
    // Those that tell some of its values, and the most of them that have the same ones.
    // Recordings with too many of them agree only if they have each one equally often.
    uint32_t applicable = 0, agreeing = 0;
    // The values of those that agree, in ascending order. Empty when there are too many.
    std::vector<CommonValue> values;

    bool is_complete() const { return agreeing == applicable; }
};
Agreement find_agreement(std::vector<DistinctValues> recordings);

struct ValueDifference
{
    // Values that only one side has, or that it must have because it has more different
    // ones.
    bool is_lost = false, is_new = false;
    // Whether a value is more frequent in every part of one side than in all parts of the
    // other one.
    bool has_other_shares = false;
    // Whether all parts have the same values equally often.
    bool is_same = true;
};

// The values of something on two sides. Each side can have several parts.
struct ComparedValues
{
    struct Side
    {
        // How often the parts tell the value, or that they do not know it.
        uint64_t known = 0, unknown = 0;
        // How many parts tell some. The first of them, and its first event.
        uint32_t parts = 0, part = 0;
        uint64_t event = 0;
        bool is_many = false;
        // As those of a `ValueSet`.
        uint64_t lowest = ~uint64_t(0), highest = 0;
        // Only with one part: the value of the last event.
        std::optional<CommonValue> last;
    };
    struct Value
    {
        CommonValue value;
        struct Count
        {
            uint64_t count = 0;
            // Among the known values of a part: of the one where it is least frequent, and
            // of the one where it is most frequent.
            double least = 0, most = 0;
            // The first part that has it, and its first event there.
            uint32_t part = 0;
            uint64_t event = 0;
        };
        std::array<Count, 2> sides;
    };

    std::array<Side, 2> sides;
    // In ascending order. Those of a side with too many are missing.
    std::vector<Value> values;
    Agreement agreement;

    // Whether both sides tell some.
    bool is_known() const { return sides[0].known && sides[1].known; }
    ValueDifference difference() const;
    // How much the shares of all values differ, from 0 to 1.
    double distance() const;
};
// The sets of all parts of each side. Null for a part without one.
ComparedValues compare_values(const std::array<std::vector<const ValueSet *>, 2> &sides);
} // namespace chernobog::trace
