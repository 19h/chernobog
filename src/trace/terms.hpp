#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace chernobog::trace
{
// Arithmetic with numbers of up to 64 bits, whose results wrap around.
struct Term
{
    enum class Op : uint8_t
    {
        number,
        // One of the values that the term is calculated from.
        input,
        add,
        subtract,
        multiply,
        // Without signs. Nothing is the result of a division by zero.
        divide,
        bit_and,
        bit_or,
        bit_xor,
        bit_not,
        negate,
        zero_extend,
        sign_extend,
        // The lowest or the highest bits of a larger number.
        low,
        high,
        // By any number of bits.
        shift_left,
        shift_right,
        shift_right_signed,
        // These have the results 1 and 0.
        equal,
        unequal,
        below,
        less
    };
    // More of them are refused, so that a term cannot take long.
    static constexpr size_t most_terms = 1024, most_depth = 64;

    Op op = Op::number;
    // Of the result, from 1 to 64.
    uint8_t bits = 64;
    // The number, or which of the inputs.
    uint64_t value = 0;
    // One or two for the operations.
    std::vector<Term> of;
};
const char *name_of(Term::Op op);
std::optional<Term::Op> find_operation(const std::string &name);
size_t count_operands(Term::Op op);

// Throws std::invalid_argument when something does not fit, such as the bits of an
// operand, or when there are not so many inputs.
void check_term(const Term &term, size_t inputs);
// The term must have been checked. Of the inputs, only the wanted bits are used.
std::optional<uint64_t> calculate(const Term &term, const std::vector<uint64_t> &inputs);
// As C has it, with names for the inputs.
std::string to_text(const Term &term, const std::vector<std::string> &names);
} // namespace chernobog::trace
