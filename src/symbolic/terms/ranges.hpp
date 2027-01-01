#pragma once
#include "rules.hpp"

// Between which numbers a term is, for every input or under conditions.
namespace chernobog::symbolic
{
// The numbers from `start` to `start + length`. After the largest number comes 0, so that a
// range can go from -4 to 4. The range of all numbers starts at 0.
struct Range
{
    uint32_t bits = 64;
    uint64_t start = 0, length = 0;

    static Range all(uint32_t bits) { return {bits, 0, mask_of(bits)}; }
    static Range one(uint32_t bits, uint64_t value) { return {bits, value & mask_of(bits), 0}; }

    bool is_all() const { return length == mask_of(bits); }
    // Whether the largest number and 0 are both in it, as neighbours.
    bool wraps() const { return length > mask_of(bits) - start; }
    uint64_t last() const { return (start + length) & mask_of(bits); }
    bool contains(uint64_t value) const { return ((value - start) & mask_of(bits)) <= length; }
    // Whether all of it is between two numbers.
    bool is_within(uint64_t first, uint64_t last) const;
};

Range add(const Range &a, const Range &b);
// With a number that can stand for a negative one.
Range multiply(const Range &a, uint64_t factor);
// The shortest range that has both.
Range unite(const Range &a, const Range &b);
// A range with all numbers that are in both. It can have others, too.
Range intersect(const Range &a, const Range &b);

// Two places in memory, with the numbers of their bytes.
struct PlacePair
{
    Term a = nullptr, b = nullptr;
    uint32_t size_a = 0, size_b = 0;

    bool operator==(const PlacePair &other) const
    {
        return a == other.a && b == other.b && size_a == other.size_a && size_b == other.size_b;
    }
};
struct HashPlaces
{
    size_t operator()(const PlacePair &places) const
    {
        uint64_t hash = uint64_t(places.a->number) << 32 | places.b->number;
        hash = (hash ^ hash >> 32) * 0x9e3779b97f4a7c15u;
        hash = (hash ^ (uint64_t(places.size_a) << 32 | places.size_b)) * 0xff51afd7ed558ccdu;
        return size_t(hash ^ hash >> 32);
    }
};

class Ranges
{
  public:
    static constexpr uint32_t everywhere = ~uint32_t(0);

    Ranges() = default;
    // Under conditions that hold, of one bit each, and those of `other`. They can hold only in
    // one place of a function, which has this number.
    explicit Ranges(const std::vector<Term> &conditions, const Ranges *other = nullptr,
                    uint32_t place = everywhere);

    uint32_t place() const { return place_; }
    // For terms with up to 64 bits.
    Range range_of(Term term);
    Range range_of(const Sum &sum);
    // Only makes room. The conditions stay.
    void forget()
    {
        known_ = {};
        are_apart = {};
    }

    // What `Regions` has found out with these conditions.
    std::unordered_map<PlacePair, bool, HashPlaces> are_apart;

  private:
    // Beyond this many terms, only the bits of a term tell its range. But for each question, a
    // few more can be looked at.
    static constexpr size_t most_known = 4000, most_new = 200;
    // The same condition can be a part of one in many places.
    static constexpr size_t most_parts_of_condition = 1000;
    // `budget` tells how many more parts to look at.
    void learn(Term condition, bool holds, size_t &budget);
    // One of the conditions holds, or does not, but nobody knows which one.
    void learn_cases(const std::vector<Term> &conditions, bool holds, size_t &budget);
    void limit(Term term, const Range &range);
    Range find(Term term);

    uint32_t place_ = everywhere;
    std::unordered_map<Term, Range> known_;
    // What the conditions tell.
    std::unordered_map<Term, Range> limits_;
    std::unordered_map<Term, std::vector<uint64_t>> excluded_;
};
} // namespace chernobog::symbolic
