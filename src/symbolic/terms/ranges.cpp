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

// Whether the ranges of the operands tell something about that of a term.
bool uses_operands(Term term)
{
    switch (term->op)
    {
    case Op::add:
    case Op::zero_extend:
    case Op::sign_extend:
    case Op::bit_not:
    case Op::choose:
        return true;
    case Op::equal:
    case Op::below:
    case Op::less:
    case Op::leading_zeros:
    case Op::trailing_zeros:
        return term->of[0]->bits <= 64;
    case Op::bit_and:
    case Op::bit_or:
        return term->bits == 1;
    case Op::extract:
        return term->value == 0 && term->of[0]->bits <= 64;
    case Op::multiply:
    case Op::divide:
    case Op::remainder:
        return term->of.size() == 2 && term->of[1]->op == Op::number;
    default:
        return false;
    }
}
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

Range intersect(const Range &a, const Range &b)
{
    const uint64_t mask = mask_of(a.bits);
    if (a.is_all())
        return b;
    if (b.is_all())
        return a;
    // Counted from the start of `a`.
    const uint64_t from = (b.start - a.start) & mask;
    const bool wraps = b.length > mask - from;
    if (from <= a.length)
    {
        // With a piece at each end of `a`, both are kept, and what is between them.
        if (wraps && ((from + b.length) & mask) < from)
            return shorter(a, b);
        return {a.bits, b.start, wraps ? a.length - from : std::min(a.length - from, b.length)};
    }
    if (wraps)
        return {a.bits, a.start, std::min(a.length, (from + b.length) & mask)};
    // No number is in both, so the place is never reached.
    return shorter(a, b);
}

Ranges::Ranges(const std::vector<Term> &conditions, const Ranges *other, uint32_t place)
    : place_(place)
{
    if (other)
    {
        // Not what is known, because the new conditions can tell more.
        limits_ = other->limits_;
        excluded_ = other->excluded_;
    }
    // Those that compare two terms use what the others tell.
    for (int round = 0; round < 2; ++round)
    {
        for (Term condition : conditions)
        {
            size_t budget = most_parts_of_condition;
            learn(condition, true, budget);
        }
        known_.clear();
    }
}

void Ranges::learn_cases(const std::vector<Term> &conditions, bool holds, size_t &budget)
{
    // In the same order with every run, because it decides which limits are kept.
    std::map<Term, Range, IsOlder> common;
    for (size_t at = 0; at < conditions.size(); ++at)
    {
        if (budget == 0)
            return;
        Ranges one;
        one.learn(conditions[at], holds, budget);
        // Some of it is from before the condition was known.
        one.known_.clear();
        if (at == 0)
            common = {one.limits_.begin(), one.limits_.end()};
        else
            for (auto each = common.begin(); each != common.end();)
            {
                each->second = unite(each->second, one.range_of(each->first));
                each = each->second.is_all() ? common.erase(each) : std::next(each);
            }
        if (common.empty())
            return;
    }
    for (const auto &[term, range] : common)
        limit(term, range);
}

void Ranges::learn(Term condition, bool holds, size_t &budget)
{
    if (budget == 0)
        return;
    --budget;
    const auto operand = [&](size_t at) { return condition->of[at]; };
    const auto is_short = [&] { return operand(0)->bits <= 64; };
    limit(condition, Range::one(1, holds));
    switch (condition->op)
    {
    case Op::bit_not:
        learn(operand(0), !holds, budget);
        return;
    case Op::bit_and:
    case Op::bit_or:
        if (condition->bits != 1)
            return;
        if (holds == (condition->op == Op::bit_and))
            for (Term each : condition->of)
                learn(each, holds, budget);
        else
            // Compilers write one like this for a few numbers that follow each other, and
            // another one.
            learn_cases(condition->of, holds, budget);
        return;
    case Op::choose:
        if (condition->bits == 1)
            learn_cases({operand(1), operand(2)}, holds, budget);
        return;
    case Op::equal:
        if (!is_short())
            return;
        if (holds)
        {
            limit(operand(0), range_of(operand(1)));
            limit(operand(1), range_of(operand(0)));
        }
        else if (operand(1)->op == Op::number)
        {
            std::vector<uint64_t> &excluded = excluded_[operand(0)];
            const uint64_t value = operand(1)->value;
            if (std::find(excluded.begin(), excluded.end(), value) == excluded.end())
                excluded.push_back(value);
        }
        return;
    case Op::below:
    case Op::less:
    {
        if (!is_short())
            return;
        // With a sign, the lowest number is the one with nothing but the sign.
        const uint32_t bits = operand(0)->bits;
        const uint64_t mask = mask_of(bits);
        const uint64_t lowest = condition->op == Op::less ? uint64_t(1) << (bits - 1) : 0;
        const Range move = Range::one(bits, lowest);
        const Range left = add(range_of(operand(0)), move), right = add(range_of(operand(1)), move);
        const auto most = [&](const Range &range) { return range.wraps() ? mask : range.last(); };
        const auto least = [](const Range &range) { return range.wraps() ? 0 : range.start; };
        const auto limit_moved = [&](Term term, uint64_t first, uint64_t last)
        {
            if (first <= last)
                limit(term, Range{bits, (first + lowest) & mask, last - first});
        };
        if (holds)
        {
            if (most(right) != 0)
                limit_moved(operand(0), 0, most(right) - 1);
            if (least(left) != mask)
                limit_moved(operand(1), least(left) + 1, mask);
        }
        else
        {
            limit_moved(operand(0), least(right), mask);
            limit_moved(operand(1), 0, most(left));
        }
        return;
    }
    default:
        return;
    }
}

void Ranges::limit(Term term, const Range &range)
{
    if (range.is_all() || term->op == Op::number)
        return;
    const auto [found, is_new] = limits_.emplace(term, range);
    if (!is_new)
        found->second = intersect(found->second, range);
    // The same for what it is made of.
    if (term->op == Op::add && term->of.size() == 2 && term->of[1]->op == Op::number)
        limit(term->of[0], add(range, Range::one(range.bits, 0 - term->of[1]->value)));
    else if (term->op == Op::zero_extend)
    {
        const uint32_t bits = term->of[0]->bits;
        const Range narrow = intersect(range, {range.bits, 0, mask_of(bits)});
        if (narrow.is_within(0, mask_of(bits)) && narrow.length != mask_of(bits))
            limit(term->of[0], {bits, narrow.start, narrow.length});
    }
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
    const size_t most = std::max(most_known, known_.size() + most_new);
    // Operands first, so that long terms do not need a deep stack.
    std::vector<Term> open{term};
    while (!open.empty())
    {
        const Term next = open.back();
        const size_t before = open.size();
        const bool is_used = uses_operands(next);
        if (is_used && known_.count(next) == 0 && known_.size() < most)
            for (Term operand : next->of)
                if (known_.count(operand) == 0)
                    open.push_back(operand);
        if (open.size() != before)
            continue;
        open.pop_back();
        if (known_.count(next) == 0)
        {
            Range found = range_of_bits(next);
            const auto is_known = [&](Term operand) { return known_.count(operand) != 0; };
            if (next->op == Op::number ||
                (is_used && std::all_of(next->of.begin(), next->of.end(), is_known)))
                found = shorter(found, find(next));
            if (const auto limit = limits_.find(next); limit != limits_.end())
                found = intersect(found, limit->second);
            if (const auto excluded = excluded_.find(next); excluded != excluded_.end())
                for (uint64_t value : excluded->second)
                {
                    if (found.length == 0 || found.is_all())
                        break;
                    if (value == found.start)
                        found = {found.bits, (found.start + 1) & mask_of(found.bits),
                                 found.length - 1};
                    else if (value == found.last())
                        --found.length;
                }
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
    case Op::bit_not:
        return add(multiply(operand(0), ~uint64_t(0)), Range::one(bits, ~uint64_t(0)));
    case Op::bit_and:
    case Op::bit_or:
    {
        // Of conditions. One of them can decide, and otherwise all of them do.
        if (bits != 1)
            break;
        const uint64_t decides = term->op == Op::bit_and ? 0 : 1;
        bool is_open = false;
        for (size_t at = 0; at < term->of.size(); ++at)
        {
            const Range one = operand(at);
            if (one.length == 0 && one.start == decides)
                return one;
            is_open = is_open || one.length != 0;
        }
        return is_open ? Range::all(1) : Range::one(1, 1 - decides);
    }
    case Op::equal:
    {
        if (term->of[0]->bits > 64)
            break;
        const Range left = operand(0), right = operand(1);
        if (left.length == 0 && right.length == 0)
            return Range::one(1, left.start == right.start);
        // Neither one begins in the other one.
        if (!left.contains(right.start) && !right.contains(left.start))
            return Range::one(1, 0);
        break;
    }
    case Op::below:
    case Op::less:
    {
        if (term->of[0]->bits > 64)
            break;
        const uint32_t size = term->of[0]->bits;
        const Range move =
            Range::one(size, term->op == Op::less ? uint64_t(1) << (size - 1) : uint64_t(0));
        const Range left = add(operand(0), move), right = add(operand(1), move);
        if (left.wraps() || right.wraps())
            break;
        if (left.last() < right.start)
            return Range::one(1, 1);
        if (left.start >= right.last())
            return Range::one(1, 0);
        break;
    }
    case Op::choose:
        if (const Range condition = operand(0); condition.length == 0)
            return operand(condition.start != 0 ? 1 : 2);
        return unite(operand(1), operand(2));
    case Op::leading_zeros:
        // A larger number has fewer of them.
        if (const Range whole = operand(0); term->of[0]->bits <= 64 && !whole.wraps())
        {
            const auto count = [&](uint64_t value)
            { return uint64_t(Number(whole.bits, value).count_leading_zeros()); };
            return {bits, count(whole.last()), count(whole.start) - count(whole.last())};
        }
        break;
    case Op::trailing_zeros:
    {
        if (term->of[0]->bits > 64)
            break;
        const uint32_t size = term->of[0]->bits;
        const Number possible(size, ~term->of[0]->zeros & mask_of(size));
        const uint64_t least = possible.count_trailing_zeros();
        // Without a one, all bits count.
        const uint64_t most = operand(0).contains(0) || possible.is_zero()
                                  ? size
                                  : size - 1 - possible.count_leading_zeros();
        return {bits, least, most - least};
    }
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
