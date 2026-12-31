#include "terms.hpp"
#include "value_text.hpp"
#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
using Op = Term::Op;

struct Operation
{
    const char *name;
    size_t operands;
    // How people write it. Null when it is a function.
    const char *symbol;
};
// In the order of `Term::Op`.
constexpr Operation operations[] = {
    {"number", 0, nullptr},
    {"input", 0, nullptr},
    {"add", 2, "+"},
    {"subtract", 2, "-"},
    {"multiply", 2, "*"},
    {"divide", 2, "/"},
    {"and", 2, "&"},
    {"or", 2, "|"},
    {"xor", 2, "^"},
    {"not", 1, "~"},
    {"negate", 1, "-"},
    {"zero-extend", 1, nullptr},
    {"sign-extend", 1, nullptr},
    {"low", 1, nullptr},
    {"high", 1, nullptr},
    {"shift-left", 2, "<<"},
    {"shift-right", 2, ">>"},
    {"shift-right-signed", 2, nullptr},
    {"equal", 2, "=="},
    {"unequal", 2, "!="},
    {"below", 2, "<"},
    {"less", 2, nullptr},
};
static_assert(std::size(operations) == size_t(Op::less) + 1);

const Operation &operation_of(Op op) { return operations[size_t(op)]; }

uint64_t mask_of(unsigned bits) { return ~uint64_t(0) >> (64 - bits); }

int64_t with_sign(uint64_t number, unsigned bits)
{
    const unsigned unused = 64 - bits;
    return int64_t(number << unused) >> unused;
}

bool is_comparison(Op op) { return op >= Op::equal; }
bool is_shift(Op op)
{
    return op == Op::shift_left || op == Op::shift_right || op == Op::shift_right_signed;
}

void check(const Term &term, size_t inputs, size_t depth, size_t &count)
{
    const auto need = [&](bool is_right, const char *what)
    {
        if (!is_right)
            throw std::invalid_argument(std::string("a term with \"") + name_of(term.op) + "\" " +
                                        what);
    };
    need(++count <= Term::most_terms && depth <= Term::most_depth, "is too large");
    need(term.bits >= 1 && term.bits <= 64, "must have 1 to 64 bits");
    need(term.of.size() == operation_of(term.op).operands, "has the wrong number of operands");
    need(term.op != Op::number || !(term.value & ~mask_of(term.bits)),
         "has a number that does not fit its bits");
    need(term.op != Op::input || term.value < inputs, "names an input that does not exist");
    for (const Term &operand : term.of)
        check(operand, inputs, depth + 1, count);
    if (term.of.empty())
        return;
    const unsigned bits = term.of.front().bits;
    switch (term.op)
    {
    case Op::zero_extend:
    case Op::sign_extend:
        need(bits <= term.bits, "has fewer bits than its operand");
        return;
    case Op::low:
    case Op::high:
        need(bits >= term.bits, "has more bits than its operand");
        return;
    default:
        need(is_comparison(term.op) || bits == term.bits, "has other bits than its operand");
        need(term.of.size() < 2 || is_shift(term.op) || term.of.back().bits == bits,
             "has operands with different bits");
    }
}

std::string write(const Term &term, const std::vector<std::string> &names, bool is_inner)
{
    if (term.op == Op::number)
        return term.value < 10 ? std::to_string(term.value) : hexadecimal(term.value);
    if (term.op == Op::input)
        return names[size_t(term.value)];
    const Operation &operation = operation_of(term.op);
    if (!operation.symbol)
    {
        std::string text = operation.name;
        std::replace(text.begin(), text.end(), '-', '_');
        // The bits of the result do not follow from the operand.
        if (term.of.size() == 1)
            text += std::to_string(term.bits);
        text += '(';
        for (const Term &operand : term.of)
            text += (&operand == &term.of.front() ? "" : ", ") + write(operand, names, false);
        return text + ')';
    }
    if (term.of.size() == 1)
        return operation.symbol + write(term.of.front(), names, true);
    const std::string text = write(term.of.front(), names, true) + ' ' + operation.symbol + ' ' +
                             write(term.of.back(), names, true);
    return is_inner ? '(' + text + ')' : text;
}
} // namespace

const char *name_of(Term::Op op) { return operation_of(op).name; }

std::optional<Term::Op> find_operation(const std::string &name)
{
    for (size_t at = 0; at < std::size(operations); ++at)
        if (name == operations[at].name)
            return Op(at);
    return std::nullopt;
}

size_t count_operands(Term::Op op) { return operation_of(op).operands; }

void check_term(const Term &term, size_t inputs)
{
    size_t count = 0;
    check(term, inputs, 0, count);
}

std::optional<uint64_t> calculate(const Term &term, const std::vector<uint64_t> &inputs)
{
    const uint64_t mask = mask_of(term.bits);
    if (term.op == Op::number)
        return term.value;
    if (term.op == Op::input)
        return inputs[size_t(term.value)] & mask;
    const std::optional<uint64_t> left = calculate(term.of.front(), inputs);
    const std::optional<uint64_t> right =
        term.of.size() > 1 ? calculate(term.of.back(), inputs) : left;
    if (!left || !right)
        return std::nullopt;
    const uint64_t a = *left, b = *right;
    const unsigned bits = term.of.front().bits;
    switch (term.op)
    {
    case Op::add:
        return (a + b) & mask;
    case Op::subtract:
        return (a - b) & mask;
    case Op::multiply:
        return (a * b) & mask;
    case Op::divide:
        return b ? std::optional<uint64_t>(a / b) : std::nullopt;
    case Op::bit_and:
        return a & b;
    case Op::bit_or:
        return a | b;
    case Op::bit_xor:
        return a ^ b;
    case Op::bit_not:
        return ~a & mask;
    case Op::negate:
        return (0 - a) & mask;
    case Op::sign_extend:
        return uint64_t(with_sign(a, bits)) & mask;
    case Op::low:
        return a & mask;
    case Op::high:
        return a >> (bits - term.bits);
    case Op::shift_left:
        return b < bits ? (a << b) & mask : 0;
    case Op::shift_right:
        return b < bits ? a >> b : 0;
    case Op::shift_right_signed:
        return uint64_t(with_sign(a, bits) >> std::min<uint64_t>(b, 63)) & mask;
    case Op::equal:
        return a == b;
    case Op::unequal:
        return a != b;
    case Op::below:
        return a < b;
    case Op::less:
        return with_sign(a, bits) < with_sign(b, bits);
    default:
        return a;
    }
}

std::string to_text(const Term &term, const std::vector<std::string> &names)
{
    return write(term, names, false);
}
} // namespace chernobog::trace
