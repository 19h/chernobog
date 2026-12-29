#pragma once
#include "trace/bytes.hpp"

// Rules that compute a recorded value from values that are already known. They
// restore observations; they are not the semantics of an instruction and must
// not be used as such.
namespace chernobog::trace::rxt
{
enum class Op : uint8_t
{
    stored,
    memory,
    constant,
    add,
    sub,
    sub_reverse,
    bit_and,
    bit_or,
    bit_xor,
    and_not,
    mul,
    mul_high,
    mul_high_signed,
    mul_add,
    mul_sub,
    shift_left,
    shift_right,
    shift_right_signed,
    rotate_left,
    field,
    field_signed,
    field_insert,
    extract,
    select,
    select_increment,
    condition,
    add_carry,
    sub_borrow,
    swap_bytes,
    trailing_zeros,
    leading_zeros,
    less,
    below,
    halves,
    add_halves,
    add_double,
    sub_double,
    mul_double,
    div_double,
    fused_double,
    add_singles,
    sub_singles,
    mul_singles,
    flags_add,
    flags_sub,
    flags_and,
    flags_increment,
    flags_decrement,
    flags_add_carry,
    flags_sub_borrow,
    flags_shift_left,
    flags_shift_right,
    flags_shift_right_signed,
    flags_rotate_left,
    flags_rotate_right,
    flags_mul,
    flags_conditional,
    rotate_right,
    divide,
    divide_signed,
    remainder,
    remainder_signed
};
constexpr unsigned op_count = 62;

enum class Width : uint8_t
{
    w64,
    w32,
    w16,
    w8,
    w8_high,
    w32_signed
};

enum class Extend : uint8_t
{
    none,
    zero32,
    sign32,
    zero16,
    sign16,
    zero8,
    sign8,
    high8
};

// Where the status flags of the recorded architecture are.
enum class FlagLayout : uint8_t
{
    none,
    x86,
    arm
};

// The operand number that stands for the constant of the rule.
constexpr uint16_t immediate = 0xffff;

struct Rule
{
    Op op = Op::stored;
    Width width = Width::w64;
    Extend extend_x = Extend::none, extend_y = Extend::none;
    // Of `y`: 0 left, 1 right, 2 right with sign, 3 rotate right.
    uint8_t shift_kind = 0, shift_amount = 0;
    // Cells before the instruction, followed by its earlier values.
    uint16_t x = 0, y = 0, z = 0;
    uint64_t constant = 0;

    // Whether every operand is below `limit`.
    bool reads_below(size_t limit) const;
};

// Reads rules from the three streams of a code page.
class RuleReader
{
  public:
    RuleReader(Bytes ops, Bytes operands, Bytes constants)
        : ops_(ops), operands_(operands), constants_(constants)
    {
    }
    Rule next();
    void finish() const;

  private:
    uint16_t operand();

    Cursor ops_, operands_, constants_;
};

// The value of a rule other than `stored` and `memory`.
//
// `operands` holds the cells before the instruction and the values that it has
// produced so far. `old` is the previous value of the target and `flags` that
// of the flags cell.
uint64_t evaluate(const Rule &rule, const uint64_t *operands, uint64_t old, uint64_t flags,
                  FlagLayout layout);
} // namespace chernobog::trace::rxt
