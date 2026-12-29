#include "rule.hpp"
#include "trace/wide.hpp"
#include "common/simd.h"
#include <cmath>

namespace chernobog::trace::rxt
{
namespace
{
// Which operands an operation has.
enum : uint8_t
{
    has_x = 1,
    has_y = 2,
    has_z = 4,
    has_constant = 8,
    xy = has_x | has_y,
    xyz = xy | has_z
};

constexpr uint8_t shape(Op op)
{
    switch (op)
    {
    case Op::stored:
    case Op::memory:
        return 0;
    case Op::constant:
    case Op::condition:
        return has_constant;
    case Op::field:
    case Op::field_signed:
    case Op::field_insert:
        return has_x | has_constant;
    case Op::swap_bytes:
    case Op::trailing_zeros:
    case Op::leading_zeros:
    case Op::flags_increment:
    case Op::flags_decrement:
        return has_x;
    case Op::add:
    case Op::sub:
    case Op::extract:
    case Op::select:
    case Op::select_increment:
    case Op::halves:
    case Op::flags_conditional:
        return xy | has_constant;
    case Op::mul_add:
    case Op::mul_sub:
        return xyz;
    case Op::divide:
    case Op::divide_signed:
    case Op::remainder:
    case Op::remainder_signed:
    case Op::fused_double:
        return xyz | has_constant;
    default:
        return xy;
    }
}

// Set in the operation when `y` is the constant.
constexpr uint8_t immediate_y = 0x80;
// Set in the modifiers when an extension and a shift of `y` follow.
constexpr uint8_t modified_y = 0x80;

unsigned width_bits(Width width)
{
    constexpr uint8_t bits[] = {64, 32, 16, 8, 8, 32};
    return bits[unsigned(width)];
}

uint64_t low_mask(unsigned bits) { return ~uint64_t(0) >> (64 - bits); }

// Shifts to the right and copies the sign, for every compiler.
uint64_t shift_signed(uint64_t value, unsigned amount)
{
    return amount && value >> 63 ? ~(~value >> amount) : value >> amount;
}

uint64_t sign_extend(uint64_t value, unsigned bits)
{
    return shift_signed(value << (64 - bits), 64 - bits);
}

uint64_t rotate_right64(uint64_t value, unsigned amount)
{
    amount &= 63;
    return amount ? value >> amount | value << (64 - amount) : value;
}

uint64_t rotate_right32(uint64_t value, unsigned amount)
{
    amount &= 31;
    const uint32_t low = uint32_t(value);
    return amount ? uint32_t(low >> amount | low << (32 - amount)) : low;
}

uint64_t extend(uint64_t value, Extend how)
{
    switch (how)
    {
    case Extend::none:
        return value;
    case Extend::zero32:
        return uint32_t(value);
    case Extend::sign32:
        return sign_extend(value, 32);
    case Extend::zero16:
        return uint16_t(value);
    case Extend::sign16:
        return sign_extend(value, 16);
    case Extend::zero8:
        return uint8_t(value);
    case Extend::sign8:
        return sign_extend(value, 8);
    case Extend::high8:
        return value >> 8 & 0xff;
    }
    return value;
}

uint64_t shift(uint64_t value, unsigned kind, unsigned amount, bool narrow)
{
    if (!amount)
        return value;
    switch (kind)
    {
    case 0:
        return value << amount;
    case 1:
        return narrow ? uint32_t(value) >> (amount & 31) : value >> amount;
    case 2:
        return narrow ? uint32_t(shift_signed(sign_extend(value, 32), amount & 31))
                      : shift_signed(value, amount);
    default:
        return narrow ? rotate_right32(value, amount) : rotate_right64(value, amount);
    }
}

// Puts a result into the previous value of its cell.
uint64_t merge(uint64_t value, uint64_t old, Width width)
{
    switch (width)
    {
    case Width::w64:
        return value;
    case Width::w32:
        return uint32_t(value);
    case Width::w16:
        return (old & ~uint64_t(0xffff)) | (value & 0xffff);
    case Width::w8:
        return (old & ~uint64_t(0xff)) | (value & 0xff);
    case Width::w8_high:
        return (old & ~uint64_t(0xff00)) | (value & 0xff) << 8;
    case Width::w32_signed:
        return sign_extend(value, 32);
    }
    return value;
}

uint64_t negate(uint64_t value) { return 0 - value; }

uint64_t divide(Op op, uint64_t x, uint64_t y, uint64_t z, bool pair, Width width)
{
    const unsigned bits = width_bits(width);
    const uint64_t mask = low_mask(bits);
    x &= mask, y &= mask, z &= mask;
    if (!y)
        return 0;
    const bool with_sign = op == Op::divide_signed || op == Op::remainder_signed;
    Wide dividend{x, 0};
    if (pair && bits == 64)
        dividend.high = z;
    else if (pair)
        dividend.low |= z << bits;
    bool negative = false, negative_divisor = false;
    if (with_sign)
    {
        const unsigned length = pair ? 2 * bits : bits;
        if (length <= 64)
            dividend.low = sign_extend(dividend.low, length);
        negative = (length > 64 ? dividend.high : dividend.low) >> 63;
        if (negative)
        {
            // Without a pair, the upper half is the sign.
            const uint64_t high = length > 64 ? dividend.high : ~uint64_t(0);
            dividend.low = negate(dividend.low);
            dividend.high = ~high + !dividend.low;
        }
        y = sign_extend(y, bits);
        negative_divisor = y >> 63;
        if (negative_divisor)
            y = negate(y);
    }
    const Quotient result = trace::divide(dividend, y);
    if (op == Op::divide || op == Op::divide_signed)
        return negative != negative_divisor ? negate(result.quotient) : result.quotient;
    return negative ? negate(result.remainder) : result.remainder;
}

uint64_t move_field(Op op, uint64_t value, uint64_t old, uint64_t constant, Width width)
{
    const unsigned size = width == Width::w64 ? 64 : 32;
    if (size == 32)
        value = uint32_t(value);
    const unsigned first = constant & 63, last = constant >> 8 & 63;
    unsigned length = last + 1, position = 0;
    if (last >= first)
    {
        value >>= first;
        length = last - first + 1;
    }
    else
        position = (size - (first < size ? first : size)) & 63;
    const uint64_t mask = low_mask(length);
    if (op == Op::field)
        return (value & mask) << position;
    if (op == Op::field_insert)
        return (old & ~(mask << position)) | (value & mask) << position;
    return sign_extend(value, length) << position;
}

double to_double(uint64_t bits)
{
    double value;
    std::memcpy(&value, &bits, sizeof value);
    return value;
}

// Every NaN has the same bits, because hosts differ in them.
uint64_t from_double(double value)
{
    uint64_t bits;
    std::memcpy(&bits, &value, sizeof bits);
    return std::isnan(value) ? uint64_t(0x7ff8) << 48 : bits;
}

// The C runtime of MinGW rounds twice in some cases. A wrong value must not
// pass as recorded, so nothing is computed with such a runtime.
bool fuses_exactly()
{
    // 1 + 2^-52. Its square and 2^-53 have a sum just above the middle of two
    // numbers. The compiler must not compute it.
    volatile double factor = 1.0000000000000002220446049250313;
    volatile double addend = 0.00000000000000011102230246251565;
    return from_double(std::fma(factor, factor, addend)) == 0x3ff0000000000003;
}

double fuse(double x, double y, double z)
{
    static const bool is_exact = fuses_exactly();
    if (!is_exact)
        fail_unsupported("recording with fused multiplications on this system");
    return std::fma(x, y, z);
}

uint32_t single(Op op, uint32_t x, uint32_t y)
{
    float first, second;
    std::memcpy(&first, &x, sizeof first);
    std::memcpy(&second, &y, sizeof second);
    const float value = op == Op::add_singles   ? first + second
                        : op == Op::sub_singles ? first - second
                                                : first * second;
    uint32_t bits;
    std::memcpy(&bits, &value, sizeof bits);
    return std::isnan(value) ? uint32_t(0x7fc0) << 16 : bits;
}

uint64_t swap_bytes(uint64_t value)
{
    uint64_t swapped = 0;
    for (unsigned index = 0; index < 8; ++index)
        swapped = swapped << 8 | (value >> (8 * index) & 0xff);
    return swapped;
}

constexpr uint64_t x86_carry = 1, x86_overflow = 1 << 11, x86_status = 0x8d5;
constexpr uint64_t arm_status = 0xf0000000;

uint64_t carry_of(FlagLayout layout, uint64_t flags)
{
    return layout == FlagLayout::x86 ? flags & 1 : layout == FlagLayout::arm ? flags >> 29 & 1 : 0;
}

uint64_t borrow_of(FlagLayout layout, uint64_t flags)
{
    return layout == FlagLayout::arm ? ~flags >> 29 & 1 : carry_of(layout, flags);
}

// The low nibble of the x86 `Jcc` opcodes, or the condition field of Arm.
bool condition_holds(FlagLayout layout, uint64_t flags, unsigned code)
{
    const auto bit = [flags](unsigned index) { return bool(flags >> index & 1); };
    bool value = false;
    if (layout == FlagLayout::x86)
    {
        const bool carry = bit(0), parity = bit(2), zero = bit(6), sign = bit(7);
        const bool overflow = bit(11);
        const bool values[] = {overflow,
                               carry,
                               zero,
                               carry || zero,
                               sign,
                               parity,
                               sign != overflow,
                               zero || sign != overflow};
        value = values[code >> 1 & 7];
    }
    else if (layout == FlagLayout::arm)
    {
        if ((code & 14) == 14)
            return true;
        const bool overflow = bit(28), carry = bit(29), zero = bit(30), negative = bit(31);
        const bool values[] = {zero,
                               carry,
                               negative,
                               overflow,
                               carry && !zero,
                               negative == overflow,
                               negative == overflow && !zero};
        value = values[code >> 1 & 7];
    }
    else
        return false;
    return value != bool(code & 1);
}

uint64_t x86_flags(uint64_t old, uint64_t result, unsigned bits, bool carry, bool half,
                   bool overflow)
{
    const bool parity = !(simd::popcount32(uint8_t(result)) & 1);
    return (old & ~x86_status) | uint64_t(carry) | uint64_t(parity) << 2 | uint64_t(half) << 4 |
           uint64_t(!result) << 6 | (result >> (bits - 1) & 1) << 7 | uint64_t(overflow) << 11;
}

uint64_t shift_flags(Op op, uint64_t x, uint64_t amount, uint64_t old, unsigned bits)
{
    const uint64_t mask = low_mask(bits);
    const unsigned count = unsigned(amount & (bits == 64 ? 63 : 31));
    if (!count)
        return old;
    const auto top = [bits](uint64_t value) { return bool(value >> (bits - 1) & 1); };
    if (op == Op::flags_shift_left)
    {
        const uint64_t result = x << count & mask;
        const bool carry = count <= bits && (x >> (bits - count) & 1);
        return x86_flags(old, result, bits, carry, false, count == 1 && top(result) != carry);
    }
    if (op == Op::flags_shift_right)
    {
        const bool carry = x >> (count - 1) & 1;
        return x86_flags(old, x >> count, bits, carry, false, count == 1 && top(x));
    }
    if (op == Op::flags_shift_right_signed)
    {
        const uint64_t wide = sign_extend(x, bits);
        const bool carry = shift_signed(wide, count - 1) & 1;
        return x86_flags(old, shift_signed(wide, count) & mask, bits, carry, false, false);
    }
    const bool to_left = op == Op::flags_rotate_left;
    const unsigned left = to_left ? count % bits : (bits - count % bits) % bits;
    const uint64_t result = left ? (x << left | x >> (bits - left)) & mask : x;
    const bool carry = to_left ? result & 1 : top(result);
    const bool overflow = top(result) != (to_left ? carry : bool(result >> (bits - 2) & 1));
    old = (old & ~x86_carry) | uint64_t(carry);
    return count == 1 ? (old & ~x86_overflow) | uint64_t(overflow) << 11 : old;
}

// The flags after `op`, with the bits that it does not change from `old`.
uint64_t flags_after(Op op, uint64_t x, uint64_t y, uint64_t old, Width width, FlagLayout layout)
{
    const unsigned bits = width_bits(width);
    const uint64_t mask = low_mask(bits);
    x &= mask, y &= mask;
    const auto top = [bits](uint64_t value) { return bool(value >> (bits - 1) & 1); };
    uint64_t result = 0;
    bool carry = false, overflow = false;
    switch (op)
    {
    case Op::flags_add:
    case Op::flags_increment:
    case Op::flags_add_carry:
    {
        const uint64_t extra = op == Op::flags_add_carry ? carry_of(layout, old) : 0;
        result = (x + y + extra) & mask;
        carry = result < x || (extra && result == x);
        overflow = top((x ^ result) & (y ^ result));
        break;
    }
    case Op::flags_sub:
    case Op::flags_decrement:
    case Op::flags_sub_borrow:
    {
        const uint64_t extra = op == Op::flags_sub_borrow ? borrow_of(layout, old) : 0;
        result = (x - y - extra) & mask;
        const bool borrowed = x < y || (extra && x == y);
        carry = borrowed != (layout == FlagLayout::arm);
        overflow = top((x ^ y) & (x ^ result));
        break;
    }
    case Op::flags_shift_left:
    case Op::flags_shift_right:
    case Op::flags_shift_right_signed:
    case Op::flags_rotate_left:
    case Op::flags_rotate_right:
        return shift_flags(op, x, y, old, bits);
    case Op::flags_mul:
    {
        const uint64_t first = sign_extend(x, bits), second = sign_extend(y, bits);
        Wide product = multiply(first, second);
        product.high -= (first >> 63 ? second : 0) + (second >> 63 ? first : 0);
        // The product fits when it is the extension of its own low bits.
        const uint64_t low = sign_extend(product.low, bits);
        const bool lost = low != product.low || product.high != (low >> 63 ? ~uint64_t(0) : 0);
        return (old & ~(x86_carry | x86_overflow)) | (lost ? x86_carry | x86_overflow : 0);
    }
    default:
        result = x & y;
        break;
    }
    if (layout == FlagLayout::arm)
        return (old & ~arm_status) | uint64_t(overflow) << 28 | uint64_t(carry) << 29 |
               uint64_t(!result) << 30 | uint64_t(top(result)) << 31;
    const bool half = op != Op::flags_and && ((x ^ y ^ result) >> 4 & 1);
    if (op == Op::flags_increment || op == Op::flags_decrement)
        carry = old & x86_carry;
    return x86_flags(old, result, bits, carry, half, overflow);
}
} // namespace

bool Rule::reads_below(size_t limit) const
{
    const uint8_t used = shape(op);
    return (!(used & has_x) || x < limit) && (!(used & has_y) || y == immediate || y < limit) &&
           (!(used & has_z) || z < limit);
}

uint16_t RuleReader::operand() { return uint16_t(operands_.below(immediate, "operand of a rule")); }

Rule RuleReader::next()
{
    const uint8_t code = ops_.u8();
    if ((code & ~immediate_y) >= op_count)
        fail_unsupported("rule operation");
    Rule rule;
    rule.op = Op(code & ~immediate_y);
    const uint8_t used = shape(rule.op);
    const bool constant_y = code & immediate_y;
    if (constant_y && !(used & has_y))
        fail_invalid("constant operand of a rule");
    bool modified = false;
    if ((used & has_x) || rule.op == Op::condition)
    {
        const uint8_t modifiers = ops_.u8();
        if ((modifiers & 7) > uint8_t(Width::w32_signed))
            fail_invalid("width of a rule");
        rule.width = Width(modifiers & 7);
        rule.extend_x = Extend(modifiers >> 3 & 7);
        modified = modifiers & modified_y;
        if ((modifiers & 0x40) || (modified && (!(used & has_y) || constant_y)))
            fail_invalid("modifiers of a rule");
    }
    if (used & has_x)
        rule.x = operand();
    if (constant_y)
        rule.y = immediate;
    else if (used & has_y)
        rule.y = operand();
    if (modified)
    {
        const uint8_t extension = ops_.u8();
        if (extension > uint8_t(Extend::high8))
            fail_invalid("extension of a rule");
        rule.extend_y = Extend(extension);
        const uint8_t shifted = ops_.u8();
        rule.shift_kind = shifted >> 6;
        rule.shift_amount = shifted & 63;
    }
    if (used & has_z)
        rule.z = operand();
    if ((used & has_constant) || constant_y)
        rule.constant = uint64_t(constants_.signed_varint());
    return rule;
}

void RuleReader::finish() const
{
    ops_.finish();
    operands_.finish();
    constants_.finish();
}

uint64_t evaluate(const Rule &rule, const uint64_t *operands, uint64_t old, uint64_t flags,
                  FlagLayout layout)
{
    const Op op = rule.op;
    const uint64_t constant = rule.constant;
    if (op == Op::constant)
        return constant;
    const uint8_t used = shape(op);
    const Width width = rule.width;
    const bool narrow = width == Width::w32 || width == Width::w32_signed;
    const uint64_t x = used & has_x ? extend(operands[rule.x], rule.extend_x) : 0;
    uint64_t y = 0, addend = 0;
    if ((used & has_y) && rule.y == immediate)
        y = constant;
    else if (used & has_y)
    {
        y = shift(extend(operands[rule.y], rule.extend_y), rule.shift_kind, rule.shift_amount,
                  narrow);
        addend = constant;
    }
    const uint64_t z = used & has_z ? operands[rule.z] : 0;
    const unsigned amount = unsigned(y & (width == Width::w64 ? 63 : 31));
    const auto holds = [&] { return condition_holds(layout, flags, constant & 15); };
    uint64_t value = 0;
    switch (op)
    {
    case Op::stored:
    case Op::memory:
    case Op::constant:
        break;
    case Op::add:
        value = x + y + addend;
        break;
    case Op::sub:
        value = x - y + addend;
        break;
    case Op::sub_reverse:
        value = y - x;
        break;
    case Op::bit_and:
        value = x & y;
        break;
    case Op::bit_or:
        value = x | y;
        break;
    case Op::bit_xor:
        value = x ^ y;
        break;
    case Op::and_not:
        value = x & ~y;
        break;
    case Op::mul:
        value = x * y;
        break;
    case Op::mul_high:
        value = narrow ? uint64_t(uint32_t(x)) * uint32_t(y) >> 32 : multiply(x, y).high;
        break;
    case Op::mul_high_signed:
        if (narrow)
            value = shift_signed(sign_extend(x, 32) * sign_extend(y, 32), 32);
        else
            value = multiply(x, y).high - (x >> 63 ? y : 0) - (y >> 63 ? x : 0);
        break;
    case Op::mul_add:
        value = z + x * y;
        break;
    case Op::mul_sub:
        value = z - x * y;
        break;
    case Op::shift_left:
        value = x << amount;
        break;
    case Op::shift_right:
        value = x >> amount;
        break;
    case Op::shift_right_signed:
        value = shift_signed(x, amount);
        break;
    case Op::rotate_left:
        value = narrow ? rotate_right32(x, 32 - amount) : rotate_right64(x, 64 - amount);
        break;
    case Op::rotate_right:
        value = narrow ? rotate_right32(x, amount) : rotate_right64(x, amount);
        break;
    case Op::divide:
    case Op::divide_signed:
    case Op::remainder:
    case Op::remainder_signed:
        value = divide(op, x, y, z, constant & 1, width);
        break;
    case Op::field:
    case Op::field_signed:
    case Op::field_insert:
        value = move_field(op, x, old, constant, width);
        break;
    case Op::extract:
        if (narrow)
            value = (x << 32 | uint32_t(y)) >> (constant & 31);
        else
            value = constant & 63 ? y >> (constant & 63) | x << (64 - (constant & 63)) : y;
        break;
    case Op::select:
        value = holds() ? x : y;
        break;
    case Op::select_increment:
        value = holds() ? x : y + 1;
        break;
    case Op::condition:
        value = holds();
        break;
    case Op::add_carry:
        value = x + y + carry_of(layout, flags);
        break;
    case Op::sub_borrow:
        value = x - y - borrow_of(layout, flags);
        break;
    case Op::swap_bytes:
        value = narrow ? swap_bytes(x) >> 32 : swap_bytes(x);
        break;
    case Op::trailing_zeros:
        value = uint64_t(narrow ? simd::ctz32(uint32_t(x)) : simd::ctz64(x));
        break;
    case Op::leading_zeros:
        value = uint64_t(narrow ? simd::clz32(uint32_t(x)) : simd::clz64(x));
        break;
    case Op::less:
        value = (x ^ uint64_t(1) << 63) < (y ^ uint64_t(1) << 63);
        break;
    case Op::below:
        value = x < y;
        break;
    case Op::halves:
        value = uint32_t(x >> (32 * (constant & 1))) |
                uint64_t(uint32_t(y >> (32 * (constant >> 1 & 1)))) << 32;
        break;
    case Op::add_halves:
        value = uint32_t(x + y) | ((x >> 32) + (y >> 32)) << 32;
        break;
    case Op::add_double:
        value = from_double(to_double(x) + to_double(y));
        break;
    case Op::sub_double:
        value = from_double(to_double(x) - to_double(y));
        break;
    case Op::mul_double:
        value = from_double(to_double(x) * to_double(y));
        break;
    case Op::div_double:
        value = from_double(to_double(x) / to_double(y));
        break;
    case Op::fused_double:
        value = from_double(fuse(to_double(x ^ (constant & 1) << 63), to_double(y),
                                 to_double(z ^ (constant >> 1 & 1) << 63)));
        break;
    case Op::add_singles:
    case Op::sub_singles:
    case Op::mul_singles:
        value = single(op, uint32_t(x), uint32_t(y)) |
                uint64_t(single(op, uint32_t(x >> 32), uint32_t(y >> 32))) << 32;
        break;
    case Op::flags_increment:
    case Op::flags_decrement:
        return flags_after(op, x, 1, old, width, layout);
    case Op::flags_conditional:
        if (!holds())
            return (old & ~arm_status) | (constant >> 4 & 15) << 28;
        return flags_after(constant >> 8 & 1 ? Op::flags_sub : Op::flags_add, x,
                           constant >> 9 & 1 ? constant >> 16 & 31 : y, old, width, layout);
    default:
        return flags_after(op, x, y, old, width, layout);
    }
    return merge(value, old, width);
}
} // namespace chernobog::trace::rxt
