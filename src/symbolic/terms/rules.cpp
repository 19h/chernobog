#include "rules.hpp"
#include <algorithm>
#include <array>
#include <set>

namespace chernobog::symbolic
{
namespace
{
// Rules that go into the operands of a term stop at this depth, so that no thread needs a large
// stack.
constexpr uint32_t most_depth = 400;

bool is_number(Term term) { return term->op == Op::number; }
bool is_short(Term term) { return term->bits != 0 && term->bits <= 64; }
bool is_bitwise(Op op) { return op == Op::bit_and || op == Op::bit_or || op == Op::bit_xor; }

// The smallest and the largest value, as far as the known bits tell. Only for up to 64 bits.
uint64_t least_of(Term term) { return term->ones; }
uint64_t most_of(Term term) { return ~term->zeros & mask_of(term->bits); }

uint64_t sign_of(Term term) { return uint64_t(1) << (term->bits - 1); }

// Whether the number has only the bits from 0 to `count - 1`, and all of them.
std::optional<uint32_t> find_low_mask(const Number &value)
{
    const uint32_t count = value.count_ones();
    if (count == 0 || value.count_leading_zeros() + count != value.bits())
        return std::nullopt;
    return count;
}

// The only bit that is set.
std::optional<uint32_t> find_power(const Number &value)
{
    if (value.count_ones() != 1)
        return std::nullopt;
    return value.count_trailing_zeros();
}

// How many bits a number needs, with or without a sign.
uint32_t count_used(const Number &value)
{
    return std::max(1u, value.bits() - value.count_leading_zeros());
}
uint32_t count_used_signed(const Number &value)
{
    const Number positive = value.is_negative() ? bit_not(value) : value;
    return positive.bits() - positive.count_leading_zeros() + 1;
}

// For any operation.

Term fold_numbers(Terms &t, Term n)
{
    std::vector<Number> of;
    for (Term operand : n->of)
    {
        if (!is_number(operand))
            return nullptr;
        of.push_back(t.number_of(operand));
    }
    return t.number(calculate_term(n->op, n->bits, n->value, of));
}

Term use_known_bits(Terms &t, Term n)
{
    if (!is_short(n) || (n->zeros | n->ones) != mask_of(n->bits))
        return nullptr;
    return t.number(n->bits, n->ones);
}

// f(c ? 1 : 2, 3) is c ? f(1, 3) : f(2, 3).
Term calculate_both_choices(Terms &t, Term n)
{
    Term condition = nullptr;
    std::vector<Term> yes, no;
    for (Term operand : n->of)
    {
        if (is_number(operand))
        {
            yes.push_back(operand);
            no.push_back(operand);
            continue;
        }
        const bool is_extended =
            (operand->op == Op::zero_extend || operand->op == Op::sign_extend) &&
            operand->of[0]->bits == 1;
        if (operand->op == Op::choose && is_number(operand->of[1]) && is_number(operand->of[2]))
        {
            yes.push_back(operand->of[1]);
            no.push_back(operand->of[2]);
        }
        else if (is_extended)
        {
            yes.push_back(t.number(operand->op == Op::zero_extend ? Number(operand->bits, 1)
                                                                  : Number::ones(operand->bits)));
            no.push_back(t.number(Number(operand->bits)));
        }
        else
            return nullptr;
        if (condition && condition != operand->of[0])
            return nullptr;
        condition = operand->of[0];
    }
    if (!condition)
        return nullptr;
    return t.choose(condition, t.make(n->op, n->bits, yes, n->value),
                    t.make(n->op, n->bits, no, n->value));
}

// Sums.

// Everything with one bit is a truth value.
Term calculate_truth(Terms &t, Term n)
{
    if (n->bits != 1)
        return nullptr;
    switch (n->op)
    {
    case Op::negate:
        return n->of[0];
    case Op::add:
    case Op::subtract:
        return t.make(Op::bit_xor, 1, n->of);
    case Op::multiply:
    case Op::divide:
    case Op::divide_signed:
        return t.make(Op::bit_and, 1, n->of);
    case Op::remainder:
    case Op::remainder_signed:
        return t.bit_and(n->of[0], t.bit_not(n->of[1]));
    case Op::shift_left:
    case Op::shift_right:
        return t.bit_and(n->of[0], t.is_zero(n->of[1]));
    case Op::shift_right_signed:
    case Op::ones:
        return n->of[0];
    case Op::leading_zeros:
    case Op::trailing_zeros:
        return t.bit_not(n->of[0]);
    default:
        return nullptr;
    }
}

Term add_up(Terms &t, Term n)
{
    Sum sum(n->bits);
    sum.add(t, n);
    return sum.build(t);
}

// Sorts the factors, with one number at the end.
Term sort_factors(Terms &t, Term n)
{
    Number constant(n->bits, 1);
    std::vector<Term> factors;
    for (Term operand : n->of)
    {
        const std::vector<Term> parts =
            operand->op == Op::multiply ? operand->of : std::vector<Term>{operand};
        for (Term part : parts)
            if (is_number(part))
                constant = multiply(constant, t.number_of(part));
            else
                factors.push_back(part);
    }
    if (constant.is_zero() || factors.empty())
        return t.number(constant);
    std::sort(factors.begin(), factors.end(), IsOlder());
    if (constant != Number(n->bits, 1))
        factors.push_back(t.number(constant));
    if (factors.size() == 1)
        return factors[0];
    return factors == n->of ? nullptr : t.make(Op::multiply, n->bits, factors);
}

// Where the bits of a term can be that are not always 0.
struct Span
{
    uint32_t first = 0, end = 0;
    Term term = nullptr;
};

// The operands in their order, when no two of them can have the same bit.
std::vector<Span> find_spans(Term n)
{
    std::vector<Span> spans;
    if (!is_short(n))
        return {};
    for (Term operand : n->of)
    {
        const Number bits(64, most_of(operand));
        if (bits.is_zero())
            return {};
        spans.push_back({bits.count_trailing_zeros(), 64 - bits.count_leading_zeros(), operand});
    }
    std::sort(spans.begin(), spans.end(),
              [](const Span &a, const Span &b) { return a.first < b.first; });
    for (size_t at = 1; at < spans.size(); ++at)
        if (spans[at].first < spans[at - 1].end)
            return {};
    return spans;
}

Term join_spans(Terms &t, Term n, const std::vector<Span> &spans)
{
    std::vector<Term> parts;
    uint32_t end = n->bits;
    for (size_t at = spans.size(); at-- != 0;)
    {
        const uint32_t from = at == 0 ? 0 : spans[at].first;
        parts.push_back(t.extract(spans[at].term, from, end - from));
        end = from;
    }
    return t.make(Op::join, n->bits, parts);
}

// (a << 8) + b is a:b when b has 8 bits.
Term join_summands(Terms &t, Term n)
{
    const std::vector<Span> spans = find_spans(n);
    if (spans.size() < 2 || is_number(n->of.back()))
        return nullptr;
    for (size_t at = 1; at < spans.size(); ++at)
        if (spans[at].first != spans[at - 1].end)
            return nullptr;
    return join_spans(t, n, spans);
}

// Bitwise operations.

// Sorts the operands, with one number at the end. Equal ones, and those with the opposite, go.
Term sort_bitwise(Terms &t, Term n)
{
    const Op op = n->op;
    Number constant = op == Op::bit_and ? Number::ones(n->bits) : Number(n->bits);
    std::set<Term, IsOlder> kept;
    std::vector<Term> open(n->of);
    while (!open.empty())
    {
        const Term operand = open.back();
        open.pop_back();
        if (operand->op == op)
            open.insert(open.end(), operand->of.begin(), operand->of.end());
        else if (is_number(operand))
        {
            const Number value = t.number_of(operand);
            constant = op == Op::bit_and  ? bit_and(constant, value)
                       : op == Op::bit_or ? bit_or(constant, value)
                                          : bit_xor(constant, value);
        }
        else if (op == Op::bit_xor && operand->op == Op::bit_not)
        {
            constant = bit_not(constant);
            open.push_back(operand->of[0]);
        }
        else if (!kept.insert(operand).second && op == Op::bit_xor)
            kept.erase(operand);
    }
    const Number nothing = op == Op::bit_and ? Number(n->bits) : Number::ones(n->bits);
    if (op != Op::bit_xor)
    {
        if (constant == nothing)
            return t.number(nothing);
        for (Term operand : kept)
        {
            const bool can_be_opposite =
                operand->op == Op::bit_not || operand->op == Op::add || operand->op == Op::multiply;
            if (can_be_opposite && kept.count(t.bit_not(operand)))
                return t.number(nothing);
        }
    }
    std::vector<Term> of(kept.begin(), kept.end());
    if (of.empty())
        return t.number(constant);
    const auto build = [&] { return of.size() == 1 ? of[0] : t.make(op, n->bits, of); };
    if (op == Op::bit_xor && constant.is_ones())
        return t.bit_not(build());
    if (op == Op::bit_and ? !constant.is_ones() : !constant.is_zero())
        of.push_back(t.number(constant));
    return of == n->of ? nullptr : build();
}

// a & (a | b) is a, and a & (~a | b) is a & b. The same with & and | exchanged.
Term absorb(Terms &t, Term n)
{
    const Op other = n->op == Op::bit_and ? Op::bit_or : Op::bit_and;
    if (n->of.size() > 16)
        return nullptr;
    for (Term outer : n->of)
    {
        if (outer->op != other)
            continue;
        std::vector<Term> left;
        bool is_covered = false;
        for (Term inner : outer->of)
        {
            const auto has = [&](Term term)
            { return std::find(n->of.begin(), n->of.end(), term) != n->of.end(); };
            is_covered |= has(inner);
            const bool is_opposite = !is_number(inner) && has(t.bit_not(inner));
            if (!is_opposite)
                left.push_back(inner);
        }
        if (!is_covered && left.size() == outer->of.size())
            continue;
        std::vector<Term> of;
        for (Term operand : n->of)
            if (operand != outer)
                of.push_back(operand);
        if (!is_covered)
        {
            if (left.empty())
                return t.number(other == Op::bit_or ? Number(n->bits) : Number::ones(n->bits));
            of.push_back(left.size() == 1 ? left[0] : t.make(other, n->bits, left));
        }
        return of.size() == 1 ? of[0] : t.make(n->op, n->bits, of);
    }
    return nullptr;
}

// Splits off the number at the end.
std::pair<Term, Number> split_mask(Terms &t, Term n)
{
    std::vector<Term> of(n->of);
    const Number mask = t.number_of(of.back());
    of.pop_back();
    return {of.size() == 1 ? of[0] : t.make(n->op, n->bits, of), mask};
}

// x & 0xff are the lowest 8 bits of x.
Term cut_by_mask(Terms &t, Term n)
{
    if (!is_number(n->of.back()))
        return nullptr;
    const auto [rest, mask] = split_mask(t, n);
    if (const std::optional<uint32_t> count = find_low_mask(mask))
        return t.resize(t.extract(rest, 0, *count), n->bits);
    return nullptr;
}

// A mask that only removes bits with a known value.
Term remove_known_mask(Terms &t, Term n)
{
    if (!is_number(n->of.back()) || !is_short(n))
        return nullptr;
    const auto [rest, number] = split_mask(t, n);
    const uint64_t removed = ~number.low() & mask_of(n->bits);
    if ((removed & ~(rest->zeros | rest->ones)) == 0)
        return t.add(rest, uint64_t(0) - (rest->ones & removed));
    // Bits that are 0 anyway are not in a mask.
    if (const uint64_t needed = number.low() & ~rest->zeros; needed != number.low())
        return t.bit_and(rest, t.number(n->bits, needed));
    return nullptr;
}

// The operation with fewer bits, when the others are always 0.
Term narrow_bitwise(Terms &t, Term n)
{
    uint32_t bits = n->op == Op::bit_and ? n->bits : 0;
    for (Term operand : n->of)
    {
        uint32_t own = n->bits;
        if (operand->op == Op::zero_extend)
            own = operand->of[0]->bits;
        else if (is_number(operand))
            own = count_used(t.number_of(operand));
        if (n->op != Op::bit_and)
            bits = std::max(bits, own);
        else if (operand->op == Op::zero_extend)
            bits = std::min(bits, own);
    }
    if (bits >= n->bits)
        return nullptr;
    std::vector<Term> of;
    for (Term operand : n->of)
        of.push_back(t.resize(operand, bits));
    return t.resize(t.make(n->op, bits, of), n->bits);
}

// -c & x is c ? x : 0.
Term choose_by_mask(Terms &t, Term n)
{
    for (size_t at = 0; at < n->of.size(); ++at)
    {
        const Term mask = n->of[at];
        if (mask->op != Op::sign_extend || mask->of[0]->bits != 1)
            continue;
        std::vector<Term> of(n->of);
        of.erase(of.begin() + long(at));
        return t.choose(mask->of[0], of.size() == 1 ? of[0] : t.make(n->op, n->bits, of),
                        t.number(Number(n->bits)));
    }
    return nullptr;
}

// Operands without a common bit can be joined or added.
Term add_apart(Terms &t, Term n)
{
    const std::vector<Span> spans = find_spans(n);
    if (spans.size() < 2)
        return nullptr;
    return is_number(n->of.back()) ? t.make(Op::add, n->bits, n->of) : join_spans(t, n, spans);
}

// Truth values.

// "x < 5", or its opposite.
struct Condition
{
    Op op = Op::number;
    bool is_opposite = false;
    Term x = nullptr;
    Number number;

    bool operator()(const Number &value) const
    {
        const bool holds = op == Op::equal   ? value == number
                           : op == Op::below ? is_below(value, number)
                                             : is_less(value, number);
        return holds != is_opposite;
    }
};

std::optional<Condition> find_condition(Terms &t, Term term)
{
    Condition found;
    if (term->op == Op::bit_not)
    {
        found.is_opposite = true;
        term = term->of[0];
    }
    if ((term->op != Op::equal && term->op != Op::below && term->op != Op::less) ||
        !is_number(term->of[1]))
        return std::nullopt;
    found.op = term->op;
    found.x = term->of[0];
    found.number = t.number_of(term->of[1]);
    return found;
}

// What "a or b" is when both compare the same term with numbers.
Term join_with_numbers(Terms &t, Term a, Term b)
{
    const std::optional<Condition> first = find_condition(t, a), second = find_condition(t, b);
    if (!first || !second || first->x != second->x)
        return nullptr;
    if (first->op == Op::equal)
    {
        // One number, which the other one has or has not.
        if (!first->is_opposite)
            return (*second)(first->number) ? b : nullptr;
        // All numbers but one.
        return (*second)(first->number) ? t.truth(true) : a;
    }
    if (first->op != second->op)
        return nullptr;
    const bool is_smaller = first->op == Op::below ? is_below(first->number, second->number)
                                                   : is_less(first->number, second->number);
    if (first->is_opposite == second->is_opposite)
        return is_smaller == first->is_opposite ? a : b;
    // x < 7 or not x < 5 is always true.
    const bool has_all = first->number == second->number || is_smaller == first->is_opposite;
    return has_all ? t.truth(true) : nullptr;
}

// What "a or b" is when both compare the same two terms.
Term join_with_equal(Terms &t, Term equal, Term other)
{
    if (equal->op != Op::equal)
        return nullptr;
    const Term x = equal->of[0], y = equal->of[1];
    if (is_number(y))
    {
        // x == 5 or x < 5 is x < 6.
        const Number limit = t.number_of(y), next = add(limit, Number(y->bits, 1));
        if (!next.is_zero() && other == t.below(x, y))
            return t.below(x, t.number(next));
        const bool is_largest = limit == bit_not(shift_left(Number(y->bits, 1), y->bits - 1));
        if (!is_largest && other == t.less(x, y))
            return t.less(x, t.number(next));
        // x == 5 or 5 < x is not x < 5.
        if (other == t.below(y, x))
            return t.bit_not(t.below(x, y));
        if (other == t.less(y, x))
            return t.bit_not(t.less(x, y));
        return nullptr;
    }
    for (const Op op : {Op::below, Op::less})
        for (const auto &[left, right] : {std::pair(x, y), std::pair(y, x)})
            if (other == t.make(op, 1, {left, right}))
                return t.bit_not(t.make(op, 1, {right, left}));
    return nullptr;
}

Term join_two_conditions(Terms &t, Term a, Term b)
{
    if (const Term found = join_with_equal(t, a, b))
        return found;
    if (const Term found = join_with_equal(t, b, a))
        return found;
    // x < y or y < x is x != y.
    if ((a->op == Op::below || a->op == Op::less) && a->op == b->op && a->of[0] == b->of[1] &&
        a->of[1] == b->of[0])
        return t.bit_not(t.equal(a->of[0], a->of[1]));
    if (const Term found = join_with_numbers(t, a, b))
        return found;
    return join_with_numbers(t, b, a);
}

// Two comparisons become one.
Term join_conditions(Terms &t, Term n)
{
    if (n->bits != 1 || n->of.size() > 16)
        return nullptr;
    const bool is_and = n->op == Op::bit_and;
    for (size_t first = 0; first < n->of.size(); ++first)
        for (size_t second = first + 1; second < n->of.size(); ++second)
        {
            // a and b is not (not a or not b).
            const auto take = [&](size_t at) { return is_and ? t.bit_not(n->of[at]) : n->of[at]; };
            Term found = join_two_conditions(t, take(first), take(second));
            if (!found)
                continue;
            std::vector<Term> of{is_and ? t.bit_not(found) : found};
            for (size_t at = 0; at < n->of.size(); ++at)
                if (at != first && at != second)
                    of.push_back(n->of[at]);
            return of.size() == 1 ? of[0] : t.make(n->op, 1, of);
        }
    return nullptr;
}

Term remove_double_not(Terms &, Term n)
{
    return n->of[0]->op == Op::bit_not ? n->of[0]->of[0] : nullptr;
}

// ~(~a & b) is a | ~b, when at least half of the operands have a "not".
Term move_not_inside(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op != Op::bit_and && a->op != Op::bit_or)
        return nullptr;
    const size_t count = size_t(std::count_if(a->of.begin(), a->of.end(),
                                              [](Term each) { return each->op == Op::bit_not; }));
    if (count * 2 < a->of.size())
        return nullptr;
    std::vector<Term> of;
    for (Term operand : a->of)
        of.push_back(t.bit_not(operand));
    return t.make(a->op == Op::bit_and ? Op::bit_or : Op::bit_and, n->bits, of);
}

// Shifts.

// A distance has a value, and its number of bits does not matter.
Term shorten_distance(Terms &t, Term n)
{
    if (n->of[1]->op != Op::zero_extend)
        return nullptr;
    return t.make(n->op, n->bits, {n->of[0], n->of[1]->of[0]});
}

Term shift_by_number(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (is_number(a) && t.number_of(a).is_zero())
        return a;
    if (!is_number(n->of[1]))
        return nullptr;
    const uint64_t distance = to_distance(t.number_of(n->of[1]));
    if (n->op == Op::shift_left)
        return t.multiply(a, t.number(shift_left(Number(n->bits, 1), distance)));
    if (n->op == Op::shift_right)
        return distance >= n->bits
                   ? t.number(Number(n->bits))
                   : t.resize(t.extract(a, uint32_t(distance), n->bits - uint32_t(distance)),
                              n->bits);
    const uint32_t from = uint32_t(std::min<uint64_t>(distance, n->bits - 1));
    return t.resize_signed(t.extract(a, from, n->bits - from), n->bits);
}

// Divisions.

Term divide_by_power(Terms &t, Term n)
{
    if (!is_number(n->of[1]))
        return nullptr;
    const std::optional<uint32_t> power = find_power(t.number_of(n->of[1]));
    if (!power)
        return nullptr;
    const Term a = n->of[0];
    if (n->op == Op::divide)
        return t.resize(t.extract(a, *power, n->bits - *power), n->bits);
    if (n->op == Op::remainder)
        return *power == 0 ? t.number(Number(n->bits)) : t.resize(t.extract(a, 0, *power), n->bits);
    // With a sign, only 1 is as simple. The other power is negative with one bit less.
    if (*power != 0 || n->bits == 1)
        return nullptr;
    return n->op == Op::divide_signed ? a : t.number(Number(n->bits));
}

// The number of bits that both operands of a division need, or all of them.
uint32_t find_division_bits(Terms &t, Term n, Op extension)
{
    uint32_t bits = 0;
    for (Term operand : n->of)
        if (operand->op == extension)
            bits = std::max<uint32_t>(bits, operand->of[0]->bits);
        else if (is_number(operand))
            bits = std::max(bits, extension == Op::zero_extend
                                      ? count_used(t.number_of(operand))
                                      : count_used_signed(t.number_of(operand)));
        else
            return n->bits;
    return bits;
}

// The division with fewer bits. That of the lowest number by -1 does not fit, so a quotient
// with a sign is left to `cut_division`.
Term narrow_division(Terms &t, Term n)
{
    const bool has_sign = n->op == Op::remainder_signed;
    const uint32_t bits = find_division_bits(t, n, has_sign ? Op::sign_extend : Op::zero_extend);
    if (bits >= n->bits)
        return nullptr;
    const Term result =
        t.make(n->op, bits, {t.extract(n->of[0], 0, bits), t.extract(n->of[1], 0, bits)});
    return has_sign ? t.resize_signed(result, n->bits) : t.resize(result, n->bits);
}

// Extensions.

Term extend_twice(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op == Op::zero_extend || a->op == n->op)
        return t.make(a->op, n->bits, {a->of[0]});
    return nullptr;
}

// The sign is known to be 0.
Term extend_without_sign(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (!is_short(a) || !(a->zeros & sign_of(a)))
        return nullptr;
    return t.resize(a, n->bits);
}

// The bits above were 0 before they were cut off.
Term undo_cut(Terms &t, Term n)
{
    const Term cut = n->of[0];
    if (cut->op != Op::extract || cut->value != 0)
        return nullptr;
    const Term a = cut->of[0];
    if (!is_short(a) || (most_of(a) & ~mask_of(cut->bits)))
        return nullptr;
    return t.resize(a, n->bits);
}

// Parts.

Term extract_all(Terms &, Term n) { return n->bits == n->of[0]->bits ? n->of[0] : nullptr; }

Term extract_from_part(Terms &t, Term n)
{
    const Term a = n->of[0];
    const uint32_t from = uint32_t(n->value);
    if (a->op == Op::extract)
        return t.extract(a->of[0], from + uint32_t(a->value), n->bits);
    if (a->op != Op::join)
        return nullptr;
    std::vector<Term> parts;
    uint32_t end = a->bits;
    for (Term part : a->of)
    {
        const uint32_t start = end - part->bits;
        const uint32_t first = std::max(start, from), last = std::min(end, from + n->bits);
        if (first < last)
            parts.push_back(t.extract(part, first - start, last - first));
        end = start;
    }
    return parts.size() == 1 ? parts[0] : t.make(Op::join, n->bits, parts);
}

Term extract_from_extension(Terms &t, Term n)
{
    const Term extended = n->of[0];
    if (extended->op != Op::zero_extend && extended->op != Op::sign_extend)
        return nullptr;
    const Term a = extended->of[0];
    const uint32_t from = uint32_t(n->value);
    if (from + n->bits <= a->bits)
        return t.extract(a, from, n->bits);
    if (extended->op == Op::zero_extend)
        return from >= a->bits ? t.number(Number(n->bits))
                               : t.resize(t.extract(a, from, a->bits - from), n->bits);
    const uint32_t first = std::min(from, a->bits - 1u);
    return t.resize_signed(t.extract(a, first, a->bits - first), n->bits);
}

// Whether this is the highest bit alone, which is a comparison with zero.
bool is_highest_bit(Term n) { return n->bits == 1 && n->value + 1 == n->of[0]->bits; }

Term extract_inside(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->depth > most_depth)
        return nullptr;
    const bool is_any = is_bitwise(a->op) || a->op == Op::bit_not;
    const bool is_low = n->value == 0 && (a->op == Op::add || a->op == Op::multiply);
    if (a->op == Op::choose)
        return t.choose(a->of[0], t.extract(a->of[1], uint32_t(n->value), n->bits),
                        t.extract(a->of[2], uint32_t(n->value), n->bits));
    if (!is_low && !(is_any && !is_highest_bit(n)))
        return nullptr;
    std::vector<Term> of;
    for (Term operand : a->of)
        of.push_back(t.extract(operand, uint32_t(n->value), n->bits));
    return t.make(a->op, n->bits, of);
}

// Bits of x << 4 are bits of x, or zeros.
Term extract_from_multiple(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op != Op::multiply || a->of.size() != 2 || !is_number(a->of[1]))
        return nullptr;
    const std::optional<uint32_t> power = find_power(t.number_of(a->of[1]));
    const uint32_t from = uint32_t(n->value);
    if (!power)
        return nullptr;
    if (from >= *power)
        return t.extract(a->of[0], from - *power, n->bits);
    if (from + n->bits <= *power)
        return t.number(Number(n->bits));
    return t.multiply(t.extract(a->of[0], 0, n->bits),
                      t.number(shift_left(Number(n->bits, 1), *power - from)));
}

// Upper bits of a sum when all summands but one have only zeros below them, so that nothing is
// carried.
Term extract_from_sum(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op != Op::add || !is_short(a) || n->value == 0 || a->depth > most_depth)
        return nullptr;
    const uint64_t below = mask_of(uint32_t(n->value));
    size_t count = 0;
    std::vector<Term> of;
    for (Term operand : a->of)
    {
        count += (operand->zeros & below) != below;
        of.push_back(operand);
    }
    if (count > 1)
        return nullptr;
    for (Term &operand : of)
        operand = t.extract(operand, uint32_t(n->value), n->bits);
    return t.make(Op::add, n->bits, of);
}

Term extract_from_load(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op != Op::load || n->value % 8 != 0 || n->bits % 8 != 0)
        return nullptr;
    return t.load(a->of[0], t.add(a->of[1], n->value / 8), n->bits);
}

// The low bits of a quotient with a sign, when the operands fit in fewer bits.
Term cut_division(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (a->op != Op::divide_signed || n->value != 0)
        return nullptr;
    const uint32_t bits = find_division_bits(t, a, Op::sign_extend);
    if (bits >= a->bits || bits < n->bits)
        return nullptr;
    return t.extract(
        t.make(a->op, bits, {t.extract(a->of[0], 0, bits), t.extract(a->of[1], 0, bits)}), 0,
        n->bits);
}

Term extract_sign(Terms &t, Term n)
{
    return is_highest_bit(n) ? t.is_negative(n->of[0]) : nullptr;
}

// Joined parts.

// The simpler term for two parts that belong together, or nothing.
Term join_two(Terms &t, Term high, Term low, uint32_t depth = 0)
{
    const uint32_t bits = high->bits + low->bits;
    if (is_number(high) && is_number(low))
        return t.number(join(t.number_of(high), t.number_of(low)));
    // The next bits of the same term.
    if (high->op == Op::extract && high->value >= low->bits &&
        t.extract(high->of[0], uint32_t(high->value) - low->bits, low->bits) == low)
        return t.extract(high->of[0], uint32_t(high->value) - low->bits, bits);
    if (high->op == Op::less && is_number(high->of[1]) && t.number_of(high->of[1]).is_zero() &&
        high->of[0]->bits > low->bits &&
        t.extract(high->of[0], high->of[0]->bits - 1 - low->bits, low->bits) == low)
        return t.extract(high->of[0], high->of[0]->bits - 1 - low->bits, bits);
    // Only copies of the sign.
    if (high->op == Op::sign_extend ? high->of[0] == t.is_negative(low)
                                    : high->bits == 1 && high == t.is_negative(low))
        return t.resize_signed(low, bits);
    // The next bytes in memory.
    if (high->op == Op::load && low->op == Op::load && high->of[0] == low->of[0] &&
        find_power(Number(32, bits / 8)) && high->of[1] == t.add(low->of[1], low->bits / 8))
        return t.load(low->of[0], low->of[1], bits);
    if (high->op != low->op || depth > 4)
        return nullptr;
    if (high->op == Op::choose && high->of[0] == low->of[0])
        return t.choose(high->of[0], t.join(high->of[1], low->of[1]),
                        t.join(high->of[2], low->of[2]));
    if (high->op == Op::bit_not)
    {
        const Term inside = join_two(t, high->of[0], low->of[0], depth + 1);
        return inside ? t.bit_not(inside) : nullptr;
    }
    if (!is_bitwise(high->op) || high->of.size() != low->of.size() || high->of.size() > 8)
        return nullptr;
    // Each operand needs its partner.
    std::vector<Term> of, open(low->of);
    for (Term first : high->of)
    {
        Term found = nullptr;
        for (auto second = open.begin(); second != open.end() && !found; ++second)
            if ((found = join_two(t, first, *second, depth + 1)))
            {
                open.erase(second);
                break;
            }
        if (!found)
            return nullptr;
        of.push_back(found);
    }
    return t.make(high->op, bits, of);
}

Term join_parts(Terms &t, Term n)
{
    std::vector<Term> parts;
    for (Term operand : n->of)
        if (operand->op == Op::join)
            parts.insert(parts.end(), operand->of.begin(), operand->of.end());
        else
            parts.push_back(operand);
    bool is_changed = parts.size() != n->of.size();
    for (size_t at = 1; at < parts.size();)
    {
        const Term joined = join_two(t, parts[at - 1], parts[at]);
        if (!joined)
        {
            ++at;
            continue;
        }
        is_changed = true;
        parts[at - 1] = joined;
        parts.erase(parts.begin() + long(at));
        // The new part can fit to the one before it.
        at = at > 1 ? at - 1 : at;
    }
    if (parts.size() == 1)
        return parts[0];
    // Zeros at the top.
    if (is_number(parts[0]) && t.number_of(parts[0]).is_zero())
    {
        const uint32_t bits = n->bits - parts[0]->bits;
        parts.erase(parts.begin());
        return t.resize(parts.size() == 1 ? parts[0] : t.make(Op::join, bits, parts), n->bits);
    }
    if (parts[0]->op == Op::zero_extend)
    {
        const uint32_t zeros = parts[0]->bits - parts[0]->of[0]->bits;
        parts[0] = parts[0]->of[0];
        return t.resize(t.make(Op::join, n->bits - zeros, parts), n->bits);
    }
    // Zeros at the end.
    if (is_number(parts.back()) && t.number_of(parts.back()).is_zero())
    {
        const uint32_t power = parts.back()->bits;
        parts.pop_back();
        const Term rest = parts.size() == 1 ? parts[0] : t.make(Op::join, n->bits - power, parts);
        return t.multiply(t.resize(rest, n->bits), t.number(shift_left(Number(n->bits, 1), power)));
    }
    return is_changed ? t.make(Op::join, n->bits, parts) : nullptr;
}

// Comparisons.

Term compare_same(Terms &t, Term n)
{
    return n->of[0] == n->of[1] ? t.truth(n->op == Op::equal) : nullptr;
}

Term compare_known_bits(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (!is_short(a))
        return nullptr;
    if (n->op == Op::equal)
        return (a->ones & b->zeros) || (a->zeros & b->ones) ? t.truth(false) : nullptr;
    uint64_t least_a = least_of(a), most_a = most_of(a);
    uint64_t least_b = least_of(b), most_b = most_of(b);
    if (n->op == Op::less)
    {
        // The highest bit counts the other way round. Then the order is that without a sign.
        const uint64_t sign = sign_of(a);
        const auto turn = [&](Term term, uint64_t &least, uint64_t &most)
        {
            if (term->ones & sign)
                least &= ~sign, most &= ~sign;
            else if (term->zeros & sign)
                least |= sign, most |= sign;
            // Otherwise, both are possible.
            else
                least &= ~sign, most |= sign;
        };
        turn(a, least_a, most_a);
        turn(b, least_b, most_b);
    }
    if (most_a < least_b)
        return t.truth(true);
    if (least_a >= most_b)
        return t.truth(false);
    return nullptr;
}

// Both have the same extension, or one of them is a number that fits.
Term compare_narrow(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    for (const Op extension : {Op::zero_extend, Op::sign_extend})
    {
        // -1 is less than 0, but not with one bit less.
        if (n->op == Op::less && extension == Op::zero_extend)
            continue;
        const bool is_first = a->op == extension, is_second = b->op == extension;
        if (!is_first && !is_second)
            continue;
        const uint32_t bits =
            std::max(is_first ? a->of[0]->bits : 0u, is_second ? b->of[0]->bits : 0u);
        const auto fits = [&](Term term)
        {
            if (term->op == extension)
                return true;
            if (!is_number(term))
                return false;
            const Number value = t.number_of(term);
            return (extension == Op::zero_extend ? count_used(value) : count_used_signed(value)) <=
                   bits;
        };
        if (fits(a) && fits(b))
            return t.make(n->op, 1, {t.extract(a, 0, bits), t.extract(b, 0, bits)});
        // A number that no extension can have.
        if (n->op == Op::equal && (is_number(a) || is_number(b)))
            return t.truth(false);
    }
    return nullptr;
}

// The sum without a number is on the left.
Term solve_equal(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (a->bits == 1)
        return t.bit_not(t.bit_xor(a, b));
    Sum sum(a->bits);
    sum.add(t, a);
    sum.add(t, b, Number::ones(a->bits));
    for (auto at = sum.factors.begin(); at != sum.factors.end();)
        at = at->second.is_zero() ? sum.factors.erase(at) : std::next(at);
    if (sum.factors.empty())
        return t.truth(sum.constant.is_zero());
    const Number constant = negate(sum.constant);
    if (sum.factors.size() == 1)
    {
        // factor * x == constant
        const auto &[x, factor] = *sum.factors.begin();
        const uint32_t power = factor.count_trailing_zeros();
        if (constant.count_trailing_zeros() < power)
            return t.truth(false);
        const uint32_t bits = a->bits - power;
        const Number odd = extract(factor, power, bits);
        // Newton's method doubles the right bits of the inverse with each step.
        Number inverse = odd;
        for (uint32_t right = 3; right < bits; right *= 2)
            inverse = multiply(inverse, subtract(Number(bits, 2), multiply(odd, inverse)));
        const Term value = t.number(multiply(extract(constant, power, bits), inverse));
        return t.make(Op::equal, 1, {t.extract(x, 0, bits), value});
    }
    // Terms go to the side where their factor has no minus. The first one is on the left.
    const bool turn = sum.factors.begin()->second.is_negative();
    Sum left(a->bits), right(a->bits);
    for (const auto &[term, factor] : sum.factors)
    {
        const Number own = turn ? negate(factor) : factor;
        if (own.is_negative())
            right.factors.emplace(term, negate(own));
        else
            left.factors.emplace(term, own);
    }
    right.constant = turn ? negate(constant) : constant;
    if (!right.factors.empty() && right.constant.is_negative())
    {
        left.constant = negate(right.constant);
        right.constant = Number(a->bits);
    }
    return t.make(Op::equal, 1, {left.build(t), right.build(t)});
}

// a ^ b == 0 is a == b, and a | b == 0 needs both to be zero.
Term split_equal(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (!is_number(b))
        return nullptr;
    const Number value = t.number_of(b);
    if (a->op == Op::bit_xor && is_number(a->of.back()))
    {
        const auto [rest, number] = split_mask(t, a);
        return t.equal(rest, t.number(bit_xor(number, value)));
    }
    if (a->op == Op::bit_xor && value.is_zero())
    {
        std::vector<Term> rest(a->of.begin() + 1, a->of.end());
        return t.equal(a->of[0], rest.size() == 1 ? rest[0] : t.make(Op::bit_xor, a->bits, rest));
    }
    if (a->op == Op::bit_or && value.is_zero())
    {
        std::vector<Term> all;
        for (Term operand : a->of)
            all.push_back(t.is_zero(operand));
        return t.make(Op::bit_and, 1, all);
    }
    return nullptr;
}

// One bit is asked for.
Term test_one_bit(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (!is_number(b) || a->op != Op::bit_and || !is_number(a->of.back()))
        return nullptr;
    const Number value = t.number_of(b);
    const auto [rest, mask] = split_mask(t, a);
    const std::optional<uint32_t> power = find_power(mask);
    if (!power)
        return bit_and(value, bit_not(mask)).is_zero() ? nullptr : t.truth(false);
    const Term bit = t.extract(rest, *power, 1);
    return value.is_zero() ? t.bit_not(bit) : value == mask ? bit : t.truth(false);
}

// Numbers are on the right, so 5 < x becomes not x < 6.
Term move_number_right(Terms &t, Term n)
{
    if (!is_number(n->of[0]))
        return nullptr;
    const Number value = t.number_of(n->of[0]);
    const Number most = n->op == Op::below
                            ? Number::ones(value.bits())
                            : bit_not(shift_left(Number(value.bits(), 1), value.bits() - 1));
    if (value == most)
        return t.truth(false);
    return t.bit_not(t.make(n->op, 1, {n->of[1], t.number(add(value, Number(value.bits(), 1)))}));
}

// Comparisons with the numbers at the ends.
Term compare_with_end(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (a->bits == 1)
        return n->op == Op::below ? t.bit_and(t.bit_not(a), b) : t.bit_and(a, t.bit_not(b));
    if (!is_number(b))
        return nullptr;
    const Number value = t.number_of(b);
    const Number least = n->op == Op::below ? Number(value.bits())
                                            : shift_left(Number(value.bits(), 1), value.bits() - 1);
    if (value == least)
        return t.truth(false);
    if (value == add(least, Number(value.bits(), 1)))
        return t.equal(a, t.number(least));
    // Everything but the highest number is below it.
    if (value == bit_not(least))
        return t.bit_not(t.equal(a, b));
    return nullptr;
}

// The sign is one bit.
Term find_sign(Terms &t, Term n)
{
    const Term a = n->of[0];
    if (!is_number(n->of[1]) || !t.number_of(n->of[1]).is_zero())
        return nullptr;
    switch (a->op)
    {
    case Op::extract:
        return t.extract(a->of[0], uint32_t(a->value) + a->bits - 1, 1);
    case Op::join:
    case Op::sign_extend:
        return t.is_negative(a->of[0]);
    case Op::zero_extend:
        return t.truth(false);
    case Op::bit_not:
        return t.bit_not(t.is_negative(a->of[0]));
    case Op::choose:
        return t.choose(a->of[0], t.is_negative(a->of[1]), t.is_negative(a->of[2]));
    default:
        return nullptr;
    }
}

// With equal signs, the order is that of numbers without one.
Term compare_without_sign(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (!is_short(a))
        return nullptr;
    const uint64_t sign = sign_of(a);
    if ((a->zeros & b->zeros & sign) || (a->ones & b->ones & sign))
        return t.below(a, b);
    return nullptr;
}

// ~a < ~b is b < a.
Term compare_opposites(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (a->op == Op::bit_not && b->op == Op::bit_not)
        return t.make(n->op, 1, {b->of[0], a->of[0]});
    if (a->op == Op::bit_not && is_number(b))
        return t.make(n->op, 1, {t.number(bit_not(t.number_of(b))), a->of[0]});
    return nullptr;
}

// Whether x + 5 wraps around is a question about x.
Term find_carry(Terms &t, Term n)
{
    const Term a = n->of[0], b = n->of[1];
    if (a->op != Op::add && b->op != Op::add)
        return nullptr;
    const std::optional<Number> distance = find_difference(t, a, b);
    if (!distance || distance->is_zero())
        return nullptr;
    // b + distance < b, or a < a + -distance. The shorter term is compared with a number.
    if (b->op != Op::add || (a->op == Op::add && a->of.size() > b->of.size()))
        return t.bit_not(t.below(b, t.number(negate(*distance))));
    return t.below(a, t.number(*distance));
}

// Choices.

Term choose_simple(Terms &t, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    if (is_number(condition))
        return t.number_of(condition).is_zero() ? no : yes;
    if (yes == no)
        return yes;
    if (condition->op == Op::bit_not)
        return t.choose(condition->of[0], no, yes);
    return nullptr;
}

Term choose_truth(Terms &t, Term n)
{
    if (n->bits != 1)
        return nullptr;
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    const auto is = [&](Term term, bool value)
    { return is_number(term) && t.number_of(term).is_zero() != value; };
    if (is(yes, true) || yes == condition)
        return t.bit_or(condition, no);
    if (is(no, false) || no == condition)
        return t.bit_and(condition, yes);
    if (is(yes, false))
        return t.bit_and(t.bit_not(condition), no);
    if (is(no, true))
        return t.bit_or(t.bit_not(condition), yes);
    if (yes == t.bit_not(no))
        return t.bit_xor(condition, no);
    return nullptr;
}

// c ? 1 : 0 is c with more bits, and c ? -1 : 0 are copies of it.
Term choose_extension(Terms &t, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    if (n->bits < 2 || !is_number(yes) || !is_number(no))
        return nullptr;
    const Number a = t.number_of(yes), b = t.number_of(no), one(n->bits, 1);
    if (b.is_zero() && (a == one || a.is_ones()))
        return t.make(a == one ? Op::zero_extend : Op::sign_extend, n->bits, {condition});
    if (a.is_zero() && (b == one || b.is_ones()))
        return t.make(b == one ? Op::zero_extend : Op::sign_extend, n->bits,
                      {t.bit_not(condition)});
    return nullptr;
}

// x == y ? x : y is y.
Term choose_equal(Terms &, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    if (condition->op != Op::equal)
        return nullptr;
    const Term a = condition->of[0], b = condition->of[1];
    return (yes == a && no == b) || (yes == b && no == a) ? no : nullptr;
}

// A choice inside of another one.
Term choose_once(Terms &t, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    if (yes->op == Op::choose && yes->of[0] == condition)
        return t.choose(condition, yes->of[1], no);
    if (no->op == Op::choose && no->of[0] == condition)
        return t.choose(condition, yes, no->of[2]);
    if (yes->op == Op::choose && yes->of[2] == no)
        return t.choose(t.bit_and(condition, yes->of[0]), yes->of[1], no);
    if (yes->op == Op::choose && yes->of[1] == no)
        return t.choose(t.bit_and(condition, t.bit_not(yes->of[0])), yes->of[2], no);
    if (no->op == Op::choose && no->of[1] == yes)
        return t.choose(t.bit_or(condition, no->of[0]), yes, no->of[2]);
    if (no->op == Op::choose && no->of[2] == yes)
        return t.choose(t.bit_or(condition, t.bit_not(no->of[0])), yes, no->of[1]);
    return nullptr;
}

// Both have the same extension.
Term choose_narrow(Terms &t, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    for (const Op extension : {Op::zero_extend, Op::sign_extend})
    {
        if (yes->op != extension && no->op != extension)
            continue;
        uint32_t bits = 0;
        for (Term each : {yes, no})
            if (each->op == extension)
                bits = std::max<uint32_t>(bits, each->of[0]->bits);
            else if (is_number(each))
                bits = std::max(bits, extension == Op::zero_extend
                                          ? count_used(t.number_of(each))
                                          : count_used_signed(t.number_of(each)));
            else
                bits = n->bits;
        if (bits < n->bits)
            return t.make(extension, n->bits,
                          {t.choose(condition, t.extract(yes, 0, bits), t.extract(no, 0, bits))});
    }
    return nullptr;
}

// c ? x + 4 : x is x + (c ? 4 : 0).
Term choose_summand(Terms &t, Term n)
{
    const Term condition = n->of[0], yes = n->of[1], no = n->of[2];
    if (n->bits < 2 || (yes->op != Op::add && no->op != Op::add))
        return nullptr;
    Sum first(n->bits), second(n->bits), common(n->bits);
    first.add(t, yes);
    second.add(t, no);
    for (const auto &[term, factor] : first.factors)
        if (const auto found = second.factors.find(term);
            found != second.factors.end() && found->second == factor)
            common.factors.emplace(term, factor);
    if (common.factors.empty())
        return nullptr;
    for (const auto &[term, factor] : common.factors)
    {
        first.factors.erase(term);
        second.factors.erase(term);
    }
    return t.add(common.build(t), t.choose(condition, first.build(t), second.build(t)));
}

// Counts of bits.

Term cut_parity(Terms &t, Term n)
{
    return n->of[0]->bits > 8 ? t.make(Op::parity, 1, {t.extract(n->of[0], 0, 8)}) : nullptr;
}

// Addresses.

Term add_to_program(Terms &t, Term n) { return n->value ? add_up(t, n) : nullptr; }
} // namespace

void Sum::add(Terms &terms, Term term, const Number &factor)
{
    const auto add_all = [&](Number second)
    {
        add(terms, term->of[0], factor);
        for (size_t at = 1; at < term->of.size(); ++at)
            add(terms, term->of[at], second);
    };
    switch (term->op)
    {
    case Op::number:
        constant = symbolic::add(constant, multiply(terms.number_of(term), factor));
        return;
    case Op::add:
        add_all(factor);
        return;
    case Op::subtract:
        add_all(symbolic::negate(factor));
        return;
    case Op::negate:
        add(terms, term->of[0], symbolic::negate(factor));
        return;
    case Op::bit_not:
        // -x - 1
        add(terms, term->of[0], symbolic::negate(factor));
        constant = subtract(constant, factor);
        return;
    case Op::address:
        if (term->value == 0)
            break;
        add(terms, terms.address(term->bits, 0), factor);
        constant = symbolic::add(constant, multiply(Number(term->bits, term->value), factor));
        return;
    case Op::multiply:
        if (is_number(term->of.back()))
        {
            const Number own = multiply(terms.number_of(term->of.back()), factor);
            if (term->of.size() == 2)
                add(terms, term->of[0], own);
            else
                add(terms,
                    terms.make(Op::multiply, term->bits,
                               std::vector<Term>(term->of.begin(), term->of.end() - 1)),
                    own);
            return;
        }
        break;
    default:
        break;
    }
    const auto [found, is_new] = factors.try_emplace(term, factor);
    if (!is_new)
        found->second = symbolic::add(found->second, factor);
}

Term Sum::build(Terms &terms) const
{
    std::vector<Term> of;
    const Number one(bits(), 1);
    Term only = nullptr;
    for (const auto &[term, factor] : factors)
    {
        if (factor.is_zero())
            continue;
        only = of.empty() && factor.is_ones() ? term : nullptr;
        if (factor == one)
        {
            of.push_back(term);
            continue;
        }
        std::vector<Term> product = term->op == Op::multiply ? term->of : std::vector<Term>{term};
        product.push_back(terms.number(factor));
        of.push_back(terms.make(Op::multiply, bits(), product));
    }
    if (of.empty())
        return terms.number(constant);
    // -x - 1
    if (only && constant.is_ones())
        return terms.bit_not(only);
    if (!constant.is_zero())
        of.push_back(terms.number(constant));
    return of.size() == 1 ? of[0] : terms.make(Op::add, bits(), of);
}

std::optional<Number> find_difference(Terms &terms, Term a, Term b)
{
    if (a == b)
        return Number(a->bits);
    if (a->bits != b->bits)
        return std::nullopt;
    Sum sum(a->bits);
    sum.add(terms, a);
    sum.add(terms, b, Number::ones(a->bits));
    for (const auto &[term, factor] : sum.factors)
        if (!factor.is_zero())
            return std::nullopt;
    return sum.constant;
}

const std::vector<Rule> &list_rules(Op op)
{
    static const auto rules = []
    {
        std::array<std::vector<Rule>, size_t(Op::memory) + 1> all;
        const auto put = [&](std::initializer_list<Op> ops, const Rule &rule)
        {
            for (Op each : ops)
                all[size_t(each)].push_back(rule);
        };
        // For everything that calculates.
        for (size_t at = size_t(Op::add); at <= size_t(Op::ones); ++at)
            put({Op(at)}, {"numbers", fold_numbers});
        put({Op::multiply, Op::divide, Op::remainder, Op::bit_and, Op::bit_or, Op::extract,
             Op::choose},
            {"known bits", use_known_bits});
        put({Op::add, Op::subtract, Op::negate, Op::multiply, Op::divide, Op::divide_signed,
             Op::remainder, Op::remainder_signed, Op::shift_left, Op::shift_right,
             Op::shift_right_signed, Op::leading_zeros, Op::trailing_zeros, Op::ones},
            {"truth values", calculate_truth});
        const auto sums = {Op::add, Op::subtract, Op::negate};
        const auto shifts = {Op::shift_left, Op::shift_right, Op::shift_right_signed};
        const auto divisions = {Op::divide, Op::divide_signed, Op::remainder, Op::remainder_signed};
        const auto bitwise = {Op::bit_and, Op::bit_or, Op::bit_xor};
        const auto comparisons = {Op::equal, Op::below, Op::less};

        put({Op::address}, {"address", add_to_program});
        put(sums, {"sum", add_up});
        put({Op::add}, {"sum of parts", join_summands});
        put({Op::multiply}, {"product", sort_factors});
        put({Op::multiply}, {"multiple of a sum", add_up});

        put(bitwise, {"bitwise", sort_bitwise});
        put({Op::bit_and, Op::bit_or}, {"absorption", absorb});
        put({Op::bit_and}, {"low mask", cut_by_mask});
        put({Op::bit_and}, {"known mask", remove_known_mask});
        put(bitwise, {"narrow bitwise", narrow_bitwise});
        put({Op::bit_and}, {"mask of a condition", choose_by_mask});
        put({Op::bit_or, Op::bit_xor}, {"bits apart", add_apart});
        put({Op::bit_and, Op::bit_or}, {"two conditions", join_conditions});
        put({Op::bit_not}, {"double not", remove_double_not});
        put({Op::bit_not}, {"not inside", move_not_inside});
        put({Op::bit_not}, {"not of a sum", add_up});

        put(shifts, {"distance", shorten_distance});
        put(shifts, {"shift by a number", shift_by_number});
        put(divisions, {"division by a power", divide_by_power});
        put({Op::divide, Op::remainder, Op::remainder_signed},
            {"narrow division", narrow_division});

        put({Op::zero_extend, Op::sign_extend}, {"double extension", extend_twice});
        put({Op::sign_extend}, {"extension without a sign", extend_without_sign});
        put({Op::zero_extend}, {"undone cut", undo_cut});

        put({Op::extract}, {"all bits", extract_all});
        put({Op::extract}, {"part of parts", extract_from_part});
        put({Op::extract}, {"part of an extension", extract_from_extension});
        put({Op::extract}, {"part of a multiple", extract_from_multiple});
        put({Op::extract}, {"part inside", extract_inside});
        put({Op::extract}, {"part of a sum", extract_from_sum});
        put({Op::extract}, {"part of memory", extract_from_load});
        put({Op::extract}, {"part of a division", cut_division});
        put({Op::extract}, {"sign bit", extract_sign});
        put({Op::join}, {"joined parts", join_parts});

        put(comparisons, {"same operands", compare_same});
        put(comparisons, {"compared bits", compare_known_bits});
        put({Op::below, Op::less}, {"number on the right", move_number_right});
        put(comparisons, {"narrow comparison", compare_narrow});
        put({Op::equal}, {"equal bit", test_one_bit});
        put({Op::equal}, {"equal parts", split_equal});
        put({Op::equal}, {"equation", solve_equal});
        put({Op::below, Op::less}, {"ends of the range", compare_with_end});
        put({Op::less}, {"sign", find_sign});
        put({Op::less}, {"comparison without a sign", compare_without_sign});
        put({Op::below, Op::less}, {"opposites", compare_opposites});
        put({Op::below}, {"carry", find_carry});

        put({Op::choose}, {"choice", choose_simple});
        put({Op::choose}, {"choice of truth values", choose_truth});
        put({Op::choose}, {"extended condition", choose_extension});
        put({Op::choose}, {"choice of equals", choose_equal});
        put({Op::choose}, {"double choice", choose_once});
        put({Op::choose}, {"narrow choice", choose_narrow});
        put({Op::choose}, {"common summand", choose_summand});

        put({Op::parity}, {"parity of a byte", cut_parity});

        // When nothing else fits.
        for (size_t at = size_t(Op::add); at <= size_t(Op::ones); ++at)
            if (const Op each = Op(at); each != Op::choose && each != Op::extract &&
                                        each != Op::subtract && each != Op::negate)
                put({each}, {"choice of numbers", calculate_both_choices});

        put({Op::load}, {"load", simplify_load});
        put({Op::store}, {"hidden store", remove_hidden_store});
        put({Op::store}, {"same value", simplify_store});
        return all;
    }();
    return rules[size_t(op)];
}
} // namespace chernobog::symbolic
