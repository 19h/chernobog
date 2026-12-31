#include "ranges.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// What the known bits tell.
Range range_of_bits(Term term)
{
    const uint64_t mask = mask_of(term->bits);
    const uint64_t least = term->ones & mask, most = ~term->zeros & mask;
    return {term->bits, least, most - least};
}

const Range &shorter(const Range &a, const Range &b) { return b.length < a.length ? b : a; }
} // namespace

bool Range::is_within(uint64_t first, uint64_t last) const
{
    if (first == 0 && last == mask_of(bits))
        return true;
    return first <= start && start <= last && length <= last - start;
}

Range add(const Range &a, const Range &b)
{
    const uint64_t mask = mask_of(a.bits);
    if (a.length >= mask - b.length)
        return Range::all(a.bits);
    return {a.bits, (a.start + b.start) & mask, a.length + b.length};
}

Range multiply(const Range &a, uint64_t factor)
{
    const uint64_t mask = mask_of(a.bits);
    factor &= mask;
    const uint64_t opposite = (0 - factor) & mask;
    const bool is_negative = opposite < factor;
    const uint64_t size = is_negative ? opposite : factor;
    if (size != 0 && (a.length > mask / size || a.length * size == mask))
        return Range::all(a.bits);
    // A negative factor turns the range around.
    const uint64_t first = is_negative ? a.last() : a.start;
    return {a.bits, (first * factor) & mask, a.length * size};
}

Range unite(const Range &a, const Range &b)
{
    const uint64_t mask = mask_of(a.bits);
    const auto from = [&](const Range &first, const Range &second)
    {
        const uint64_t distance = (second.start - first.start) & mask;
        if (first.is_all() || second.length >= mask - distance)
            return Range::all(first.bits);
        return Range{first.bits, first.start, std::max(first.length, distance + second.length)};
    };
    return shorter(from(a, b), from(b, a));
}

Range Ranges::range_of(const Sum &sum)
{
    const uint32_t bits = sum.bits();
    Range all = Range::one(bits, sum.constant.low());
    for (const auto &[term, factor] : sum.factors)
        if (!factor.is_zero())
            all = add(all, multiply(range_of(term), factor.low()));
    return all;
}

Range Ranges::range_of(Term term)
{
    if (const auto found = known_.find(term); found != known_.end())
        return found->second;
    // Operands first, so that long terms do not need a deep stack.
    std::vector<Term> open{term};
    while (!open.empty())
    {
        const Term next = open.back();
        const size_t before = open.size();
        if (known_.count(next) == 0)
            for (Term operand : next->of)
                if (operand->bits != 0 && operand->bits <= 64 && known_.count(operand) == 0)
                    open.push_back(operand);
        if (open.size() != before)
            continue;
        open.pop_back();
        if (known_.count(next) == 0)
        {
            const Range found = shorter(range_of_bits(next), find(next));
            known_.emplace(next, found);
        }
    }
    return known_.at(term);
}

Range Ranges::find(Term term)
{
    const uint32_t bits = term->bits;
    const auto operand = [&](size_t at) { return range_of(term->of[at]); };
    switch (term->op)
    {
    case Op::number:
        return Range::one(bits, term->value);
    case Op::add:
    {
        Range all = Range::one(bits, 0);
        for (size_t at = 0; at < term->of.size(); ++at)
            all = add(all, operand(at));
        return all;
    }
    case Op::multiply:
        if (term->of.size() == 2 && term->of[1]->op == Op::number)
            return multiply(operand(0), term->of[1]->value);
        break;
    case Op::zero_extend:
        if (const Range narrow = operand(0); !narrow.wraps())
            return {bits, narrow.start, narrow.length};
        break;
    case Op::sign_extend:
    {
        // Moved by the lowest number, the order is the one without a sign.
        const Range narrow = operand(0);
        const uint64_t lowest = uint64_t(1) << (narrow.bits - 1);
        const Range moved = add(narrow, Range::one(narrow.bits, lowest));
        if (moved.wraps())
            return {bits, (0 - lowest) & mask_of(bits), mask_of(narrow.bits)};
        return {bits, (moved.start - lowest) & mask_of(bits), moved.length};
    }
    case Op::extract:
        // The highest bits are zero.
        if (term->value == 0 && term->of[0]->bits <= 64)
            if (const Range whole = operand(0); whole.is_within(0, mask_of(bits)))
                return {bits, whole.start, whole.length};
        break;
    case Op::choose:
        return unite(operand(1), operand(2));
    case Op::divide:
        if (const Range left = operand(0); term->of[1]->op == Op::number && !left.wraps())
            if (const uint64_t by = term->of[1]->value; by != 0)
                return {bits, left.start / by, left.last() / by - left.start / by};
        break;
    case Op::remainder:
        if (const Range left = operand(0); term->of[1]->op == Op::number && !left.wraps())
            if (const uint64_t by = term->of[1]->value; by != 0)
                return left.last() < by ? left : Range{bits, 0, by - 1};
        break;
    default:
        break;
    }
    return Range::all(bits);
}
} // namespace chernobog::symbolic
