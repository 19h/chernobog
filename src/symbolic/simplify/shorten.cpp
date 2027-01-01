#include "shorten.hpp"
#include "symbolic/explore/cases.hpp"
#include "symbolic/prove/question.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Searches for one function. One for a sum can take as long as some questions. Most of those for
// conditions end before there is a question.
constexpr size_t most_sums = 200, most_conditions = 2000;
// A function without hidden sums can have many that look like one, such as those of a hash.
constexpr size_t most_failures = 4;
// Longer terms have too many parts for one search.
constexpr size_t most_operations = 100;
// A condition with fewer operations is a comparison already.
constexpr size_t least_in_condition = 2;
constexpr size_t most_deciding_parts = 4;

// Two of more operands are not tried.
constexpr size_t most_operands = 8;

Limits limits_for_guesses(unsigned patience)
{
    Limits limits;
    // Almost all proofs need fewer. Steps, unlike time, give the same text every time.
    limits.steps = 400000 * patience;
    return limits;
}

bool is_in_sums(Op op)
{
    return op == Op::add || op == Op::multiply || op == Op::bit_and || op == Op::bit_or ||
           op == Op::bit_xor || op == Op::bit_not;
}

// Somebody reads "a - b" as one operation, and does not see a change of the size.
bool is_silent(Term term)
{
    return term->op == Op::zero_extend || (term->op == Op::extract && term->value == 0) ||
           (term->op == Op::bit_not && term->bits == 1);
}
bool is_negation(Term term)
{
    return term->op == Op::multiply && term->of.size() == 2 && term->bits <= 64 &&
           term->of[1]->op == Op::number && term->of[1]->value == mask_of(term->bits);
}

// Adds what is missing. A state of memory costs nothing.
size_t calculate_cost(std::unordered_map<Term, size_t> &costs, Term root)
{
    std::vector<Term> open{root};
    while (!open.empty())
    {
        const Term term = open.back();
        const size_t count = open.size();
        for (Term operand : term->of)
            if (operand->bits != 0 && costs.count(operand) == 0)
                open.push_back(operand);
        if (open.size() != count)
            continue;
        open.pop_back();
        size_t cost =
            is_silent(term) || term->of.empty() ? 0 : std::max<size_t>(1, term->of.size() - 1);
        if (term->op == Op::choose || term->op == Op::load || term->op == Op::named)
            cost = 1;
        for (Term operand : term->of)
            if (operand->bits != 0)
                cost += costs.at(operand) - (term->op == Op::add && is_negation(operand) ? 1 : 0);
        costs[term] = std::min<size_t>(cost, 1000000);
    }
    return costs.at(root);
}
} // namespace

size_t Shortener::cost_of(Term term)
{
    std::unordered_map<Term, size_t> costs;
    return calculate_cost(costs, term);
}

size_t Shortener::find_cost(Term term)
{
    const auto found = costs_.find(term);
    return found != costs_.end() ? found->second : calculate_cost(costs_, term);
}

Term Shortener::operator()(Term term)
{
    if (term->bits == 0 || term->bits > 64 || term->of.empty())
        return term;
    if (const auto found = known_.find(term); found != known_.end())
        return found->second;
    const Term shorter = term->bits == 1 ? shorten_condition(term) : shorten_sum(term);
    known_[term] = shorter;
    // Nothing is searched twice, also when the result has the form of a new question.
    known_[shorter] = shorter;
    return shorter;
}

std::vector<Term> Shortener::make_inputs(const std::vector<Term> &parts)
{
    std::vector<Term> inputs;
    for (size_t at = 0; at < parts.size(); ++at)
        inputs.push_back(t_.input("part " + std::to_string(at), parts[at]->bits));
    return inputs;
}

bool Shortener::prove(Term before, Term after)
{
    if (distort)
        after = distort(after);
    const bool is_proved =
        ask_different(t_, before, after, limits_for_guesses(patience)) == Answer::impossible;
    ++(is_proved ? counts_.proved : counts_.unproved);
    return is_proved;
}

Term Shortener::shorten_sum(Term term)
{
    if (!is_in_sums(term->op))
        return term;
    if (const Term found = search_sum(term); found != term)
        return found;
    if (find_cost(term) > most_operations)
        return term;
    const Term changed = shorten_operands(term);
    return find_cost(changed) < find_cost(term) ? (*this)(changed) : term;
}

Term Shortener::shorten_operands(Term term)
{
    std::vector<Term> of;
    for (Term operand : term->of)
        of.push_back((*this)(operand));
    if (term->op == Op::add && of.size() > 2 && of.size() <= most_operands)
        for (size_t at = 0; at < of.size(); ++at)
            for (size_t other = at + 1; other < of.size();)
            {
                const Term both = t_.add(of[at], of[other]), found = search_sum(both);
                if (found == both)
                {
                    ++other;
                    continue;
                }
                of[at] = found;
                of.erase(of.begin() + ptrdiff_t(other));
                // The result can belong together with one that did not fit before.
                other = at + 1;
            }
    return of.size() < term->of.size() && of.size() == 1
               ? of[0]
               : t_.make(term->op, term->bits, std::move(of));
}

Term Shortener::search_sum(Term term)
{
    for (bool is_thorough : {false, true})
    {
        if (is_thorough && (counts_.sums >= most_sums || failures_ >= most_failures))
            break;
        const std::optional<SumGuess> guess = guess_sum(t_, term, is_thorough ? patience : 0);
        if (!guess)
            break;
        counts_.sums += is_thorough;
        if (guess->result && find_cost(guess->result) < find_cost(term))
        {
            const std::vector<Term> inputs = make_inputs(guess->sources);
            if (prove(Function(t_, term, guess->sources)(inputs),
                      Function(t_, guess->result, guess->sources)(inputs)))
            {
                failures_ = 0;
                return search_sum(guess->result);
            }
        }
        failures_ += is_thorough;
    }
    return term;
}

Term Shortener::shorten_condition(Term term)
{
    const size_t cost = find_cost(term);
    if (cost < least_in_condition || cost > most_operations)
        return term;
    std::vector<DecidingPart> parts = list_deciding_parts(term);
    if (parts.size() > most_deciding_parts)
        parts.erase(parts.begin() + most_deciding_parts, parts.end());
    for (const DecidingPart &each : parts)
    {
        // Nothing seems to use the bits above it, so the search takes them as zero. The proof is
        // about all of them.
        const std::vector<Term> inputs = make_inputs({t_.resize(each.of, each.bits), each.of});
        const Term input = inputs[0];
        Function condition(t_, term, {each.of});
        const Term before = condition({t_.resize(input, each.of->bits)});
        if (counts_.conditions >= most_conditions || cost_of(before) < least_in_condition)
            continue;
        ++counts_.conditions;
        const std::optional<RangeGuess> guess = guess_range(t_, before, input);
        if (!guess)
            continue;
        const auto make = [&](Term value)
        {
            return guess->always ? t_.truth(*guess->always)
                                 : make_condition(t_, value, guess->range);
        };
        if (cost_of(make(input)) < cost_of(before) &&
            prove(condition({inputs[1]}), make(t_.resize(inputs[1], each.bits))))
            return make(t_.resize(each.of, each.bits));
    }
    return term;
}
} // namespace chernobog::symbolic
