#pragma once
#include "rules.hpp"

// Between which numbers a term is, for every input.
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

class Ranges
{
  public:
    // For terms with up to 64 bits.
    Range range_of(Term term);
    Range range_of(const Sum &sum);

  private:
    Range find(Term term);

    std::unordered_map<Term, Range> known_;
};
} // namespace chernobog::symbolic
