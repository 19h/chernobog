#include "shorten.hpp"
#include "symbolic/prove/question.hpp"
#include <algorithm>
#include <array>
#include <map>
#include <set>

// Conditions that compare one value with numbers. A condition holds for one range of values if
// it changes at two places only, and each place can be found by halves.
namespace chernobog::symbolic
{
namespace
{
// Parts of a condition that are looked at.
constexpr size_t most_open = 64;
constexpr size_t random_values = 32;

// Gives the one input its value.
class OneValue : public PartialEnvironment
{
  public:
    explicit OneValue(Term input) : bits_(input->bits) {}

    uint64_t value = 0;

    MaybeNumber find_input(const std::string &, uint32_t bits) override
    {
        return bits == bits_ ? MaybeNumber(Number(bits, value)) : MaybeNumber();
    }
    std::optional<uint8_t> find_byte(const std::string &, uint64_t) override { return {}; }
    MaybeNumber find_named(const std::string &, uint32_t, const std::vector<Number> &) override
    {
        return {};
    }
    uint64_t locate(uint64_t address) override { return address; }

  private:
    uint32_t bits_;
};

class Tester
{
  public:
    Tester(Terms &terms, Term condition, Term input)
        : condition_(condition), input_(input), values_(input), evaluation_(terms, values_)
    {
    }

    bool operator()(uint64_t value)
    {
        values_.value = value & mask_of(input_->bits);
        evaluation_.change(input_);
        return !evaluation_.value_of(condition_).is_zero();
    }

  private:
    Term condition_, input_;
    OneValue values_;
    Evaluation evaluation_;
};

// Numbers at which a condition can change, and some others.
std::vector<uint64_t> list_values(Term condition, uint32_t bits)
{
    const uint64_t mask = mask_of(bits), sign = uint64_t(1) << (bits - 1);
    std::set<uint64_t> values{0, 1, mask, sign, sign - 1};
    for (Term term : list_terms({condition}))
        if (term->op == Op::number && term->bits > 1 && term->bits <= 64)
            for (uint64_t each : {term->value, ~term->value, ~term->value + 1})
                values.insert({(each - 1) & mask, each & mask, (each + 1) & mask});
    uint64_t random = 0x9e3779b97f4a7c15;
    for (size_t at = 0; at < random_values; ++at)
    {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        values.insert(random & mask);
    }
    return {values.begin(), values.end()};
}

Limits limits_for_values()
{
    Limits limits;
    limits.steps = 300000;
    limits.milliseconds = 2000;
    return limits;
}
} // namespace

std::vector<DecidingPart> list_deciding_parts(Term condition)
{
    struct Use
    {
        // From the lowest one on.
        uint32_t bits = 0;
        // Something uses only bits in the middle. They are a better part then.
        bool is_middle = false;
    };
    // The newest one is never a part of another one that is still open.
    std::map<Term, Use, IsOlder> open{{condition, {condition->bits, false}}};
    std::vector<DecidingPart> found, last;
    for (size_t count = 0; count < most_open && !open.empty(); ++count)
    {
        const auto [term, used] = *open.rbegin();
        const uint32_t bits = std::min<uint32_t>((used.bits + 7) / 8 * 8, term->bits);
        if (open.size() == 1 && term != condition && term->bits >= 8 && term->bits <= 64)
            (used.is_middle ? last : found).push_back({term, bits});
        open.erase(term);
        if (term->op == Op::load || term->op == Op::named || term->of.empty() || term->bits > 64)
        {
            // Nothing is left that decides together with this one.
            break;
        }
        for (Term operand : term->of)
            if (operand->op != Op::number)
            {
                Use &use = open[operand];
                use.bits =
                    std::max(use.bits, term->op == Op::extract ? uint32_t(term->value) + term->bits
                                                               : uint32_t(operand->bits));
                use.is_middle |= term->op == Op::extract && term->value != 0;
            }
    }
    std::reverse(found.begin(), found.end());
    found.insert(found.end(), last.rbegin(), last.rend());
    return found;
}

std::optional<RangeGuess> guess_range(Terms &terms, Term condition, Term input)
{
    const uint32_t bits = input->bits;
    const uint64_t mask = mask_of(bits);
    Tester holds(terms, condition, input);
    const std::vector<uint64_t> values = list_values(condition, bits);
    // One value for which it holds, and one for which it does not.
    std::array<std::optional<uint64_t>, 2> example;
    for (uint64_t value : values)
        if (std::optional<uint64_t> &each = example[holds(value)]; !each)
            each = value;
    RangeGuess guess;
    for (bool which : {false, true})
    {
        if (example[which])
            continue;
        Question question(terms, limits_for_values());
        question.require(which ? condition : terms.bit_not(condition));
        const Answer answer = question.ask();
        if (answer == Answer::unknown)
            return {};
        if (answer == Answer::impossible)
        {
            guess.always = !which;
            return guess;
        }
        example[which] = question.solution().input(terms.name_of(input), bits).low();
        if (holds(*example[which]) != which)
            return {};
    }
    // From a value of one kind up to one of the other kind: the last one before a change.
    const auto find_last = [&](uint64_t from, uint64_t to)
    {
        const bool kind = holds(from);
        uint64_t near = 0, far = (to - from) & mask;
        while (far - near > 1)
        {
            const uint64_t middle = near + (far - near) / 2;
            (holds(from + middle) == kind ? near : far) = middle;
        }
        return (from + near) & mask;
    };
    const uint64_t last = find_last(*example[true], *example[false]);
    const uint64_t before = find_last(*example[false], *example[true]);
    guess.range = {bits, (before + 1) & mask, (last - before - 1) & mask};
    if (!std::all_of(values.begin(), values.end(),
                     [&](uint64_t value) { return holds(value) == guess.range.contains(value); }))
        return {};
    return guess;
}

Term make_condition(Terms &terms, Term value, const Range &range)
{
    const uint32_t bits = value->bits;
    const uint64_t mask = mask_of(bits), sign = uint64_t(1) << (bits - 1);
    const uint64_t first = range.start, last = range.last();
    const auto number = [&](uint64_t each) { return terms.number(bits, each & mask); };
    if (range.is_all())
        return terms.truth(true);
    if (range.length == 0)
        return terms.equal(value, number(first));
    // All but one.
    if (range.length == mask - 1)
        return terms.bit_not(terms.equal(value, number(last + 1)));
    if (first == 0)
        return terms.below(value, number(last + 1));
    if (last == mask)
        return terms.bit_not(terms.below(value, number(first)));
    if (first == sign)
        return terms.less(value, number(last + 1));
    if (last == sign - 1)
        return terms.bit_not(terms.less(value, number(first)));
    // Between two numbers, or outside of them. A range around 0 is one for numbers with a sign.
    const bool is_signed = range.wraps() && (first ^ sign) < (last ^ sign);
    const auto is_before = [&](uint64_t each)
    { return is_signed ? terms.less(value, number(each)) : terms.below(value, number(each)); };
    const Term is_late = terms.bit_not(is_before(first)), is_early = is_before(last + 1);
    return range.wraps() && !is_signed ? terms.bit_or(is_late, is_early)
                                       : terms.bit_and(is_late, is_early);
}
} // namespace chernobog::symbolic
