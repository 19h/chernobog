#include "number.hpp"
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t word_bits = 64;

uint32_t count_words(uint32_t bits) { return (bits + word_bits - 1) / word_bits; }

void need(bool condition, const char *message)
{
    if (!condition)
        throw std::invalid_argument(message);
}

void need_same(const Number &a, const Number &b)
{
    need(a.bits() == b.bits(), "numbers of different size");
}

// The compilers for all systems have no common way to write these as one operation.
uint32_t count_ones(uint64_t word)
{
    uint32_t count = 0;
    for (; word; word &= word - 1)
        ++count;
    return count;
}

uint32_t find_highest(uint64_t word)
{
    uint32_t at = 0;
    for (uint32_t step = 32; step; step /= 2)
        if (word >> step)
        {
            word >>= step;
            at += step;
        }
    return at;
}

uint32_t find_lowest(uint64_t word) { return find_highest(word & (~word + 1)); }

// The quotient and the rest of numbers without a sign.
std::pair<Number, Number> divide_long(const Number &a, const Number &b)
{
    need_same(a, b);
    need(!b.is_zero(), "division by zero");
    if (a.is_short() && b.is_short())
        return {Number(a.bits(), a.low() / b.low()), Number(a.bits(), a.low() % b.low())};
    Number quotient(a.bits());
    Number rest(a.bits());
    for (uint32_t at = a.bits() - a.count_leading_zeros(); at-- > 0;)
    {
        // The rest is smaller than the divisor, so that only one bit can be lost.
        const bool is_large = rest.is_negative();
        rest = shift_left(rest, 1);
        rest.set_bit(0, a.bit(at));
        if (is_large || !is_below(rest, b))
        {
            rest = subtract(rest, b);
            quotient.set_bit(at, true);
        }
    }
    return {quotient, rest};
}

Number without_sign(const Number &a) { return a.is_negative() ? negate(a) : a; }
} // namespace

Number::Number(uint32_t bits, uint64_t value) : bits_(bits)
{
    need(bits >= 1 && bits <= most_bits, "a number must have 1 to 512 bits");
    words_[0] = value;
    cut();
}

Number Number::ones(uint32_t bits)
{
    Number result(bits);
    result.words_.fill(~uint64_t(0));
    result.cut();
    return result;
}

Number Number::from_bytes(const uint8_t *bytes, size_t size)
{
    need(size >= 1 && size <= most_bits / 8, "a number must have 1 to 64 bytes");
    Number result(uint32_t(size) * 8);
    for (size_t at = 0; at < size; ++at)
        result.words_[at / 8] |= uint64_t(bytes[at]) << (at % 8 * 8);
    return result;
}

void Number::to_bytes(uint8_t *bytes) const
{
    for (uint32_t at = 0; at < (bits_ + 7) / 8; ++at)
        bytes[at] = uint8_t(words_[at / 8] >> (at % 8 * 8));
}

Number Number::from_text(uint32_t bits, const std::string &text)
{
    need(!text.empty() && text.size() <= most_bits / 4, "not a hexadecimal number");
    Number result(bits);
    uint32_t at = 0;
    for (auto place = text.rbegin(); place != text.rend(); ++place, at += 4)
    {
        const char digit = *place;
        uint64_t value = 0;
        if (digit >= '0' && digit <= '9')
            value = uint64_t(digit - '0');
        else if (digit >= 'a' && digit <= 'f')
            value = uint64_t(digit - 'a' + 10);
        else
            need(false, "not a hexadecimal number");
        result.words_[at / word_bits] |= value << (at % word_bits);
    }
    const Number whole = result;
    result.cut();
    need(result == whole, "a number does not fit its bits");
    return result;
}

std::string Number::to_text() const
{
    std::string text;
    for (uint32_t at = (bits_ + 3) / 4; at-- > 0;)
    {
        const uint64_t digit = words_[at / 16] >> (at % 16 * 4) & 15;
        if (digit || !text.empty() || at == 0)
            text.push_back("0123456789abcdef"[digit]);
    }
    return text;
}

void Number::set_word(size_t index, uint64_t value)
{
    words_[index] = value;
    cut();
}

void Number::set_bit(uint32_t index, bool value)
{
    const uint64_t mask = uint64_t(1) << (index % word_bits);
    uint64_t &word = words_[index / word_bits];
    word = value ? word | mask : word & ~mask;
}

bool Number::is_zero() const
{
    return std::all_of(words_.begin(), words_.end(), [](uint64_t word) { return word == 0; });
}

bool Number::is_short() const
{
    return std::all_of(words_.begin() + 1, words_.end(), [](uint64_t word) { return word == 0; });
}

uint32_t Number::count_leading_zeros() const
{
    for (size_t at = words_.size(); at-- > 0;)
        if (words_[at])
            return bits_ - 1 - uint32_t(at) * word_bits - find_highest(words_[at]);
    return bits_;
}

uint32_t Number::count_trailing_zeros() const
{
    for (size_t at = 0; at < words_.size(); ++at)
        if (words_[at])
            return uint32_t(at) * word_bits + find_lowest(words_[at]);
    return bits_;
}

uint32_t Number::count_ones() const
{
    uint32_t count = 0;
    for (uint64_t word : words_)
        count += symbolic::count_ones(word);
    return count;
}

bool Number::operator==(const Number &other) const
{
    return bits_ == other.bits_ && words_ == other.words_;
}

void Number::cut()
{
    const uint32_t used = count_words(bits_);
    std::fill(words_.begin() + used, words_.end(), 0);
    if (bits_ % word_bits)
        words_[used - 1] &= ~uint64_t(0) >> (word_bits - bits_ % word_bits);
}

Number add(const Number &a, const Number &b)
{
    need_same(a, b);
    Number result(a.bits());
    uint64_t carry = 0;
    for (uint32_t at = 0; at < count_words(a.bits()); ++at)
    {
        const uint64_t sum = a.word(at) + b.word(at);
        result.set_word(at, sum + carry);
        carry = uint64_t(sum < a.word(at)) | uint64_t(sum + carry < sum);
    }
    return result;
}

Number subtract(const Number &a, const Number &b) { return add(a, negate(b)); }

Number negate(const Number &a) { return add(bit_not(a), Number(a.bits(), 1)); }

Number multiply(const Number &a, const Number &b)
{
    need_same(a, b);
    if (a.bits() <= word_bits)
        return Number(a.bits(), a.low() * b.low());
    // In halves of words, so that no product or sum is too large.
    const uint32_t halves = 2 * count_words(a.bits());
    const auto half_of = [](const Number &number, uint32_t at)
    { return at % 2 ? number.word(at / 2) >> 32 : number.word(at / 2) & 0xffffffff; };
    std::array<uint64_t, Number::most_bits / 32> digits{};
    for (uint32_t i = 0; i < halves; ++i)
    {
        uint64_t carry = 0;
        for (uint32_t j = 0; i + j < halves; ++j)
        {
            const uint64_t sum = digits[i + j] + half_of(a, i) * half_of(b, j) + carry;
            digits[i + j] = sum & 0xffffffff;
            carry = sum >> 32;
        }
    }
    Number result(a.bits());
    for (uint32_t at = 0; at < halves; at += 2)
        result.set_word(at / 2, digits[at] | digits[at + 1] << 32);
    return result;
}

Number divide(const Number &a, const Number &b) { return divide_long(a, b).first; }

Number remainder(const Number &a, const Number &b) { return divide_long(a, b).second; }

Number divide_signed(const Number &a, const Number &b)
{
    const Number result = divide_long(without_sign(a), without_sign(b)).first;
    return a.is_negative() != b.is_negative() ? negate(result) : result;
}

Number remainder_signed(const Number &a, const Number &b)
{
    const Number result = divide_long(without_sign(a), without_sign(b)).second;
    return a.is_negative() ? negate(result) : result;
}

Number bit_and(const Number &a, const Number &b)
{
    need_same(a, b);
    Number result(a.bits());
    for (uint32_t at = 0; at < count_words(a.bits()); ++at)
        result.set_word(at, a.word(at) & b.word(at));
    return result;
}

Number bit_or(const Number &a, const Number &b)
{
    need_same(a, b);
    Number result(a.bits());
    for (uint32_t at = 0; at < count_words(a.bits()); ++at)
        result.set_word(at, a.word(at) | b.word(at));
    return result;
}

Number bit_xor(const Number &a, const Number &b)
{
    need_same(a, b);
    Number result(a.bits());
    for (uint32_t at = 0; at < count_words(a.bits()); ++at)
        result.set_word(at, a.word(at) ^ b.word(at));
    return result;
}

Number bit_not(const Number &a) { return bit_xor(a, Number::ones(a.bits())); }

Number shift_left(const Number &a, uint64_t distance)
{
    Number result(a.bits());
    if (distance >= a.bits())
        return result;
    const uint32_t words = uint32_t(distance) / word_bits;
    const uint32_t rest = uint32_t(distance) % word_bits;
    for (uint32_t at = words; at < count_words(a.bits()); ++at)
    {
        uint64_t word = a.word(at - words) << rest;
        if (rest && at > words)
            word |= a.word(at - words - 1) >> (word_bits - rest);
        result.set_word(at, word);
    }
    return result;
}

Number shift_right(const Number &a, uint64_t distance)
{
    if (distance >= a.bits())
        return Number(a.bits());
    return zero_extend(extract(a, uint32_t(distance), a.bits() - uint32_t(distance)), a.bits());
}

Number shift_right_signed(const Number &a, uint64_t distance)
{
    const uint32_t from = uint32_t(std::min<uint64_t>(distance, a.bits() - 1));
    return sign_extend(extract(a, from, a.bits() - from), a.bits());
}

Number zero_extend(const Number &a, uint32_t bits)
{
    need(bits >= a.bits(), "an extension to fewer bits");
    Number result(bits);
    for (uint32_t at = 0; at < count_words(a.bits()); ++at)
        result.set_word(at, a.word(at));
    return result;
}

Number sign_extend(const Number &a, uint32_t bits)
{
    if (!a.is_negative())
        return zero_extend(a, bits);
    return bit_not(zero_extend(bit_not(a), bits));
}

Number extract(const Number &a, uint32_t from, uint32_t bits)
{
    need(bits >= 1 && bits <= a.bits() && from <= a.bits() - bits, "bits that do not exist");
    Number result(bits);
    const uint32_t words = from / word_bits;
    const uint32_t rest = from % word_bits;
    for (uint32_t at = 0; at < count_words(bits); ++at)
    {
        uint64_t word = a.word(at + words) >> rest;
        if (rest && at + words + 1 < count_words(a.bits()))
            word |= a.word(at + words + 1) << (word_bits - rest);
        result.set_word(at, word);
    }
    return result;
}

Number join(const Number &high, const Number &low)
{
    const uint32_t bits = high.bits() + low.bits();
    need(bits <= Number::most_bits, "a number must have 1 to 512 bits");
    return bit_or(shift_left(zero_extend(high, bits), low.bits()), zero_extend(low, bits));
}

bool is_below(const Number &a, const Number &b)
{
    need_same(a, b);
    for (uint32_t at = count_words(a.bits()); at-- > 0;)
        if (a.word(at) != b.word(at))
            return a.word(at) < b.word(at);
    return false;
}

bool is_less(const Number &a, const Number &b)
{
    need_same(a, b);
    return a.is_negative() != b.is_negative() ? a.is_negative() : is_below(a, b);
}

uint64_t to_distance(const Number &a) { return a.is_short() ? a.low() : ~uint64_t(0); }
} // namespace chernobog::symbolic
