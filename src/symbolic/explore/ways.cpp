#include "ways.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Numbers for the inputs that are tried before Z3 gets a question.
constexpr uint32_t most_tries = 32;
// Longer questions are asked again instead of being remembered.
constexpr size_t most_known_terms = 3000;

uint64_t mix(uint64_t value)
{
    value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
    value = (value ^ value >> 27) * 0x94d049bb133111eb;
    return value ^ value >> 31;
}

// Inputs that are often next to a number of the question.
class Guess : public Environment
{
  public:
    using KnownBits = std::map<std::pair<std::string, uint32_t>, std::pair<uint64_t, uint64_t>>;

    Guess(const std::vector<uint64_t> &numbers, const KnownBits &known, uint64_t seed)
        : numbers_(numbers), known_(known), seed_(seed)
    {
    }

    Number input(const std::string &name, uint32_t bits) override
    {
        Number result = number(std::hash<std::string>{}(name) + bits, bits);
        if (const auto found = known_.find({name, bits}); found != known_.end())
            result.set_word(0, (result.low() & ~found->second.first) | found->second.second);
        return result;
    }
    uint8_t byte(const std::string &, uint64_t address) override
    {
        const uint64_t value = mix(address / 8 + seed_);
        return uint8_t(value % 2 == 0 ? value >> 8 : address % 8 == 0 ? pick(value) : 0);
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        uint64_t place = std::hash<std::string>{}(name);
        for (const Number &each : of)
            place = mix(place + each.low());
        return number(place, bits);
    }
    uint64_t locate(uint64_t address) override { return address + (seed_ % 2) * 0x10000; }

  private:
    uint64_t pick(uint64_t value) const
    {
        const uint64_t base = numbers_[size_t(value >> 32) % numbers_.size()];
        return base + (value >> 16) % 3 - 1;
    }
    Number number(uint64_t place, uint32_t bits) const
    {
        Number result(bits);
        const uint64_t value = mix(place + mix(seed_));
        result.set_word(0, value % 4 == 0 ? mix(value) : pick(value));
        for (uint32_t word = 1; word * 64 < bits; ++word)
            result.set_word(word, value % 4 == 0 ? mix(value + word) : 0);
        return result;
    }

    const std::vector<uint64_t> &numbers_;
    const KnownBits &known_;
    uint64_t seed_;
};

// What decides about a term: inputs and places in memory.
std::vector<Term> list_atoms(Term term)
{
    std::vector<Term> atoms, open{term};
    std::unordered_set<Term> seen;
    while (!open.empty())
    {
        const Term next = open.back();
        open.pop_back();
        if (!seen.insert(next).second)
            continue;
        if (next->op == Op::input || next->op == Op::load || next->op == Op::named)
            atoms.push_back(next);
        else
            open.insert(open.end(), next->of.begin(), next->of.end());
    }
    return atoms;
}

// Everything that a list of terms is made of. Terms of two models with equal text are equal.
std::string describe(const Terms &terms, const std::vector<Term> &all)
{
    std::unordered_map<Term, size_t> numbers;
    std::string text;
    for (Term term : all)
    {
        numbers.emplace(term, numbers.size());
        text += std::to_string(int(term->op)) + ' ' + std::to_string(term->bits);
        if (term->op == Op::number)
            text += ' ' + terms.number_of(term).to_text();
        else if (term->op == Op::input || term->op == Op::memory || term->op == Op::named)
            text += ' ' + terms.name_of(term);
        else
            text += ' ' + std::to_string(term->value);
        // Of an input, the bits that are known.
        if (term->op == Op::input)
            text += ' ' + std::to_string(term->zeros) + ' ' + std::to_string(term->ones);
        for (Term operand : term->of)
            text += ' ' + std::to_string(numbers.at(operand));
        text += '\n';
    }
    return text;
}

bool can_all_hold(const Terms &terms, const std::vector<Term> &conditions,
                  const std::vector<Term> &all)
{
    std::vector<uint64_t> numbers{0, 1};
    Guess::KnownBits known;
    for (Term term : all)
        if (term->op == Op::number)
            numbers.push_back(terms.number_of(term).low());
        else if (term->op == Op::input && (term->zeros | term->ones) != 0)
            known[{terms.name_of(term), term->bits}] = {term->zeros, term->ones};
    for (uint32_t attempt = 0; attempt < most_tries; ++attempt)
    {
        Guess guess(numbers, known, attempt);
        Evaluation evaluation(terms, guess);
        if (std::none_of(conditions.begin(), conditions.end(),
                         [&](Term condition) { return evaluation.value_of(condition).is_zero(); }))
            return true;
    }
    return false;
}
} // namespace

Ways::Ways(const WayOptions &options) : options_(options) {}

void Ways::ask(Model &model)
{
    answers_.clear();
    std::unordered_map<Term, std::vector<Term>> atoms;
    const auto atoms_of = [&](Term term) -> const std::vector<Term> &
    {
        const auto found = atoms.find(term);
        return found != atoms.end() ? found->second
                                    : atoms.emplace(term, list_atoms(term)).first->second;
    };
    const auto decide = [&](uint32_t number, Term condition, bool has_limit)
    {
        // Facts that share nothing with the condition, or with others that do, do not matter.
        std::vector<Term> facts, conditions{condition};
        for (uint32_t at = number; at != ModelNode::none; at = model.nodes[at].dominator)
            facts.insert(facts.end(), model.nodes[at].facts.begin(), model.nodes[at].facts.end());
        std::unordered_set<Term> used(atoms_of(condition).begin(), atoms_of(condition).end());
        for (bool goes_on = true; goes_on;)
        {
            goes_on = false;
            for (Term &fact : facts)
            {
                if (!fact)
                    continue;
                const std::vector<Term> &here = atoms_of(fact);
                if (std::none_of(here.begin(), here.end(),
                                 [&](Term each) { return used.count(each) != 0; }))
                    continue;
                used.insert(here.begin(), here.end());
                conditions.push_back(fact);
                fact = nullptr;
                goes_on = true;
            }
        }
        const std::vector<Term> all = list_terms(conditions);
        std::string text;
        if (all.size() <= most_known_terms)
        {
            text = describe(model.terms, all);
            for (Term each : conditions)
                text += std::to_string(std::lower_bound(all.begin(), all.end(), each, IsOlder()) -
                                       all.begin()) +
                        ' ';
            if (const auto found = known_.find(text); found != known_.end())
                return found->second;
        }
        Answer answer = Answer::possible;
        if (!can_all_hold(model.terms, conditions, all))
        {
            if (has_limit && used_ >= options_.most)
                return Answer::unknown;
            Question question(model.terms, options_.limits);
            for (Term each : conditions)
                question.require(each);
            answer = question.ask();
            ++asked_;
        }
        if (!text.empty())
            known_.emplace(std::move(text), answer);
        return answer;
    };
    for (uint32_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        if (!node.is_reached)
            continue;
        const auto add = [&](uint32_t way, Term condition, bool has_limit)
        {
            if (!condition || condition->op == Op::number)
                return;
            const Clock::time_point start = Clock::now();
            answers_[{number, way}] = decide(number, condition, has_limit);
            used_ += Clock::now() - start;
        };
        for (const ModelEdge &edge : node.edges)
            add(edge.way, edge.condition, true);
        // The model depends on these. They were proved before.
        for (const ModelEdge &edge : node.impossible)
            add(edge.way, edge.condition, false);
        add(Way::leaves, node.leave_condition, node.leave != ModelNode::Leave::no);
    }
}
} // namespace chernobog::symbolic
