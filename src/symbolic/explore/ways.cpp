#include "ways.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Longer questions are asked again instead of being remembered.
constexpr size_t most_known_terms = 3000;

// What decides about a term: inputs and places in memory. Nothing when the term is made of more
// than `most` others.
std::optional<std::vector<Term>> list_atoms(Term term, size_t most)
{
    std::vector<Term> atoms, open{term};
    std::unordered_set<Term> seen;
    while (!open.empty())
    {
        const Term next = open.back();
        open.pop_back();
        if (!seen.insert(next).second)
            continue;
        if (seen.size() > most)
            return std::nullopt;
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
} // namespace

Ways::Ways(const WayOptions &options) : options_(options) {}

void Ways::ask(Model &model)
{
    answers_.clear();
    const Deadline &deadline = model.terms.deadline;
    std::unordered_map<Term, std::optional<std::vector<Term>>> atoms;
    const auto atoms_of = [&](Term term) -> const std::optional<std::vector<Term>> &
    {
        const auto found = atoms.find(term);
        return found != atoms.end()
                   ? found->second
                   : atoms.emplace(term, list_atoms(term, options_.most_terms)).first->second;
    };
    // The facts with each atom, and the nodes that have them.
    std::unordered_map<Term, std::vector<std::pair<uint32_t, Term>>> facts;
    std::vector<bool> has_long_fact(model.nodes.size());
    for (uint32_t number = 0; number < model.nodes.size(); ++number)
        for (Term fact : model.nodes[number].facts)
            if (const std::optional<std::vector<Term>> &here = atoms_of(fact))
                for (Term atom : *here)
                    facts[atom].emplace_back(number, fact);
            else
                has_long_fact[number] = true;
    // Empty when they are too long.
    const auto list_conditions = [&](uint32_t number, Term condition) -> std::vector<Term>
    {
        std::unordered_set<uint32_t> nodes;
        for (uint32_t at = number; at != ModelNode::none; at = model.nodes[at].dominator)
        {
            if (has_long_fact[at])
                return {};
            nodes.insert(at);
        }
        if (!atoms_of(condition))
            return {};
        // Facts that share nothing with the condition, or with others that do, do not matter.
        std::vector<Term> conditions{condition}, open = *atoms_of(condition);
        std::unordered_set<Term> used(open.begin(), open.end()), known;
        while (!open.empty())
        {
            const auto found = facts.find(open.back());
            open.pop_back();
            if (found == facts.end())
                continue;
            for (const auto &[node, fact] : found->second)
            {
                if (nodes.count(node) == 0 || !known.insert(fact).second)
                    continue;
                conditions.push_back(fact);
                for (Term atom : *atoms_of(fact))
                    if (used.insert(atom).second)
                        open.push_back(atom);
                if (used.size() > options_.most_terms)
                    return {};
            }
        }
        std::sort(conditions.begin() + 1, conditions.end(), IsOlder());
        return conditions;
    };
    const auto decide = [&](uint32_t number, Term condition, bool has_limit)
    {
        const std::vector<Term> conditions = list_conditions(number, condition);
        const std::vector<Term> all = list_terms(conditions, options_.most_terms);
        // Nobody can read such a condition, and an answer takes too long.
        if (all.empty())
        {
            if (options_.explain)
                options_.explain("node " + std::to_string(number) +
                                 ": unknown after 0 s with many terms: too long");
            return Answer::unknown;
        }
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
        const Clock::time_point start = Clock::now();
        const auto explain = [&](const std::string &how)
        {
            if (options_.explain)
                options_.explain(
                    "node " + std::to_string(number) + ": " + name_of(answer) + " after " +
                    std::to_string(std::chrono::duration<double>(Clock::now() - start).count()) +
                    " s with " + std::to_string(conditions.size()) + " conditions of " +
                    std::to_string(all.size()) + " terms: " + how);
        };
        if (search_.find(model.terms, conditions, options_.most_searched))
            explain("found without Z3");
        else
        {
            if (has_limit && used_ >= options_.most)
            {
                answer = Answer::unknown;
                explain("no time is left");
                return answer;
            }
            Question question(model.terms, options_.limits);
            question.require(conditions);
            answer = question.ask();
            ++asked_;
            explain(question.reason().empty() ? "asked Z3" : question.reason());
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
            Answer &answer = answers_[{number, way}] = Answer::unknown;
            try
            {
                deadline.check();
                answer = decide(number, condition, has_limit);
            }
            catch (const OutOfTime &stop)
            {
                if (stop.is_cancelled)
                    throw;
            }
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
