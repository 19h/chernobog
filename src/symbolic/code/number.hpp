#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace chernobog::symbolic
{
// 1 to 512 bits. Calculations wrap around, and operands have the same number of bits
// unless something else is said. Whether there is a sign depends on the calculation.
class Number
{
  public:
    static constexpr uint32_t most_bits = 512;

    Number() = default;
    // The value is cut off to the bits. Throws std::invalid_argument for other numbers of them.
    explicit Number(uint32_t bits, uint64_t value = 0);
    static Number ones(uint32_t bits);
    // The first byte has the lowest bits. There are at most 64 bytes.
    static Number from_bytes(const uint8_t *bytes, size_t size);
    void to_bytes(uint8_t *bytes) const;
    // As `to_text` writes it, without "0x". Throws std::invalid_argument.
    static Number from_text(uint32_t bits, const std::string &text);
    // Hexadecimal, without zeros in front.
    std::string to_text() const;

    uint32_t bits() const { return bits_; }
    // The lowest 64 bits, or 64 bits from further up.
    uint64_t low() const { return words_[0]; }
    uint64_t word(size_t index) const { return words_[index]; }
    void set_word(size_t index, uint64_t value);
    bool bit(uint32_t index) const { return words_[index / 64] >> (index % 64) & 1; }
    void set_bit(uint32_t index, bool value);
    bool is_zero() const;
    bool is_ones() const { return *this == ones(bits_); }
    // Whether the highest bit is set.
    bool is_negative() const { return bit(bits_ - 1); }
    // Whether nothing but the lowest 64 bits is set.
    bool is_short() const;
    // How many bits are 0 above the highest 1, and below the lowest 1. All of them for zero.
    uint32_t count_leading_zeros() const;
    uint32_t count_trailing_zeros() const;
    uint32_t count_ones() const;

    // Numbers with different bits are different.
    bool operator==(const Number &other) const;
    bool operator!=(const Number &other) const { return !(*this == other); }

  private:
    void cut();

    std::array<uint64_t, most_bits / 64> words_{};
    uint32_t bits_ = 1;
};

// Nothing stands for a number that nobody knows.
using MaybeNumber = std::optional<Number>;

Number add(const Number &a, const Number &b);
Number subtract(const Number &a, const Number &b);
Number multiply(const Number &a, const Number &b);
Number negate(const Number &a);
// Rounded towards zero. The divisor must not be zero.
Number divide(const Number &a, const Number &b);
Number remainder(const Number &a, const Number &b);
Number divide_signed(const Number &a, const Number &b);
// It has the sign of `a`.
Number remainder_signed(const Number &a, const Number &b);
Number bit_and(const Number &a, const Number &b);
Number bit_or(const Number &a, const Number &b);
Number bit_xor(const Number &a, const Number &b);
Number bit_not(const Number &a);
// Any distance is possible. Nothing but the sign is left when it reaches the number of bits.
Number shift_left(const Number &a, uint64_t distance);
Number shift_right(const Number &a, uint64_t distance);
Number shift_right_signed(const Number &a, uint64_t distance);
// To at least as many bits.
Number zero_extend(const Number &a, uint32_t bits);
Number sign_extend(const Number &a, uint32_t bits);
// `bits` of them from bit `from` on.
Number extract(const Number &a, uint32_t from, uint32_t bits);
// The operands can have different numbers of bits.
Number join(const Number &high, const Number &low);
bool is_below(const Number &a, const Number &b);
bool is_less(const Number &a, const Number &b);
// The distance of a shift, which can have any number of bits.
uint64_t to_distance(const Number &a);
} // namespace chernobog::symbolic
