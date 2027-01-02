#include "tidy.hpp"
#include "symbolic/explore/graph.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
using Kind = Outline::Variable::Kind;
using Statement = Outline::Statement;
using Way = Outline::Way;
using Given = Outline::Given;

Given *find_given(Way &way, Term to)
{
    const auto found = std::find_if(way.values.begin(), way.values.end(),
                                    [&](const Given &each) { return each.to == to; });
    return found == way.values.end() ? nullptr : &*found;
}

// Replaces variables in terms.
class Replacer
{
  public:
    Replacer(Terms &terms, std::unordered_map<Term, Term> by) : t_(terms), known_(std::move(by)) {}

    Term operator()(Term root)
    {
        if (!root || known_.empty())
            return root;
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            if (known_.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            const size_t count = open.size();
            std::vector<Term> of;
            for (Term operand : term->of)
                if (const auto found = known_.find(operand); found != known_.end())
                    of.push_back(found->second);
                else
                    open.push_back(operand);
            if (open.size() != count)
                continue;
            known_[term] =
                of == term->of ? term : t_.make(term->op, term->bits, std::move(of), term->value);
            open.pop_back();
        }
        return known_.at(root);
    }

  private:
    Terms &t_;
    std::unordered_map<Term, Term> known_;
};

// A set of variables, by their numbers.
class Variables
{
  public:
    bool has(size_t number) const
    {
        return number / 64 < words_.size() && (words_[number / 64] >> number % 64 & 1) != 0;
    }
    void insert(size_t number)
    {
        if (words_.size() <= number / 64)
            words_.resize(number / 64 + 1);
        words_[number / 64] |= uint64_t(1) << number % 64;
    }
    void insert(const Variables &others)
    {
        if (words_.size() < others.words_.size())
            words_.resize(others.words_.size());
        for (size_t at = 0; at < others.words_.size(); ++at)
            words_[at] |= others.words_[at];
    }
    void erase(size_t number)
    {
        if (number / 64 < words_.size())
            words_[number / 64] &= ~(uint64_t(1) << number % 64);
    }
    // Whether all of these are in the other set.
    bool is_in(const Variables &other) const
    {
        for (size_t at = 0; at < words_.size(); ++at)
            if ((words_[at] & ~(at < other.words_.size() ? other.words_[at] : 0)) != 0)
                return false;
        return true;
    }

  private:
    std::vector<uint64_t> words_;
};

class Tidier
{
  public:
    explicit Tidier(Outline &outline) : o_(outline), t_(*outline.terms) {}

    // Returns whether there was time for everything.
    bool run(const Deadline &deadline)
    {
        // A step that stops in the middle would leave an outline with another meaning.
        t_.deadline = deadline.without_end();
        find_order();
        // Hidden conditions also go on behind them. Nothing but the call leads to the start.
        for (const uint32_t node : order_)
            if (node != 0 && o_.passed.count(o_.nodes[node].block) != 0 &&
                o_.nodes[node].ways.size() == 1)
                copied_.insert(node);
        const bool has_all = make_shorter(deadline);
        clear_unused_nodes();
        correct_copied_ways();
        keep_used_variables();
        collect_sources(o_);
        return has_all;
    }

  private:
    bool make_shorter(const Deadline &deadline)
    {
        const auto is_late = [&]
        {
            // In this order. Otherwise it would look like the end of the time when somebody
            // cancels the work in between.
            const bool is_over = deadline.is_over();
            t_.deadline.check();
            return is_over;
        };
        for (size_t round = 0; round < most_rounds; ++round)
        {
            bool is_changed = false;
            for (const auto step :
                 {&Tidier::skip_nodes, &Tidier::join_conditions, &Tidier::join_ways})
            {
                if (is_late())
                    return false;
                if ((this->*step)())
                {
                    is_changed = true;
                    find_order();
                }
            }
            if (!is_changed)
                break;
        }
        do
            if (is_late())
                return false;
        while (join_equal_variables());
        for (const auto step :
             {&Tidier::remove_unused, &Tidier::join_copies, &Tidier::remove_unused,
              &Tidier::shorten_variables, &Tidier::move_values, &Tidier::remove_unused,
              &Tidier::move_conditions})
        {
            if (is_late())
                return false;
            (this->*step)();
        }
        return true;
    }

    // Everything that reads a term in a node, in the order of execution.
    template <typename Visit> static void for_each_term(Statement &statement, const Visit &visit)
    {
        visit(statement.address);
        visit(statement.value);
        visit(statement.target);
        for (Term &argument : statement.arguments)
            visit(argument);
        for (auto &[place, value] : statement.others)
            visit(value);
    }
    template <typename Visit> static void for_each_term(Way &way, const Visit &visit)
    {
        visit(way.condition);
        for (Given &each : way.values)
            visit(each.value);
        for (auto &[place, value] : way.results)
            visit(value);
        visit(way.jump);
    }
    template <typename Visit> void for_each_term(const Visit &visit)
    {
        for (uint32_t node : order_)
        {
            for (Statement &statement : o_.nodes[node].statements)
                for_each_term(statement, visit);
            for (Way &way : o_.nodes[node].ways)
                for_each_term(way, visit);
        }
    }
    // Every variable in the list of those that get a value, too.
    void replace_variables(const std::unordered_map<Term, Term> &by)
    {
        Replacer replace(t_, by);
        for_each_term([&](Term &term) { term = replace(term); });
        const auto find = [&](Term &term)
        {
            if (const auto found = by.find(term); found != by.end())
                term = found->second;
        };
        for (uint32_t node : order_)
        {
            for (Statement &statement : o_.nodes[node].statements)
                std::for_each(statement.to.begin(), statement.to.end(), find);
            for (Way &way : o_.nodes[node].ways)
                for (Given &each : way.values)
                    find(each.to);
        }
    }

    void find_order()
    {
        std::vector<std::vector<uint32_t>> next(o_.nodes.size());
        for (size_t node = 0; node < o_.nodes.size(); ++node)
            for (const Way &way : o_.nodes[node].ways)
                if (way.target != Way::outside)
                    next[node].push_back(way.target);
        graph_ = std::make_unique<Graph>(std::move(next));
        order_ = graph_->order();
        // How many ways lead to each node. Execution begins in the first one.
        ways_to_.assign(o_.nodes.size(), 0);
        ways_to_[0] = 1;
        for (uint32_t node : order_)
            for (const Way &way : o_.nodes[node].ways)
                if (way.target != Way::outside)
                    ++ways_to_[way.target];
        // The innermost loop of each node comes last, because its start does.
        depths_.assign(o_.nodes.size(), 0);
        exits_.assign(o_.nodes.size(), Graph::none);
        std::vector<uint32_t> places(o_.nodes.size(), 0), inside(o_.nodes.size(), Graph::none);
        for (size_t at = 0; at < order_.size(); ++at)
            places[order_[at]] = uint32_t(at);
        for (uint32_t head : order_)
        {
            if (!graph_->is_head(head))
                continue;
            std::vector<uint32_t> loop = graph_->list_loop(head);
            std::sort(loop.begin(), loop.end(),
                      [&](uint32_t a, uint32_t b) { return places[a] < places[b]; });
            for (uint32_t node : loop)
                inside[node] = head;
            // The loop reads best when it goes on behind it from its first line, or the last.
            uint32_t exit = Graph::none;
            for (uint32_t node : loop)
                for (const Way &way : o_.nodes[node].ways)
                    if (way.target != Way::outside && inside[way.target] != head &&
                        (exit == Graph::none || (node != head && !is_exit_of(head, exit))))
                        exit = way.target;
            for (uint32_t node : loop)
            {
                ++depths_[node];
                exits_[node] = exit;
            }
        }
    }
    bool is_exit_of(uint32_t node, uint32_t target) const
    {
        const std::vector<Way> &ways = o_.nodes[node].ways;
        return std::any_of(ways.begin(), ways.end(),
                           [&](const Way &way) { return way.target == target; });
    }
    // Whether a way leads to what comes behind the innermost loop.
    bool is_main_exit(uint32_t from, uint32_t to) const { return exits_[from] == to; }

    // Nodes.

    // Goes on at the end of a node that has no statements. Only one of both ways gives values to
    // variables. `of` stays, because execution can also take the second one after another way.
    void follow(Way &way, const Way &after)
    {
        if (!way.values.empty() && !after.values.empty())
            throw std::logic_error("two ways in a row give values to variables");
        std::unordered_map<Term, Term> by;
        for (const Given &each : way.values)
            by.emplace(each.to, each.value);
        Replacer replace(t_, std::move(by));
        for (const auto &[place, value] : after.results)
            way.results.emplace_back(place, replace(value));
        way.jump = replace(after.jump);
        way.result_count = after.result_count;
        way.has_more = after.has_more;
        // Something can still use the variables of the node between them, but not behind the end.
        way.values.insert(way.values.end(), after.values.begin(), after.values.end());
        if (after.target == Way::outside)
            way.values.clear();
        way.target = after.target;
    }

    bool skip_nodes()
    {
        bool is_changed = false;
        for (uint32_t node : order_)
            for (Way &way : o_.nodes[node].ways)
            {
                if (way.target == Way::outside || way.target == node || graph_->is_head(way.target))
                    continue;
                const Outline::Node &next = o_.nodes[way.target];
                if (!next.statements.empty() || next.ways.size() != 1 ||
                    next.ways[0].target == way.target)
                    continue;
                const Way after = next.ways[0];
                const bool is_end = after.target == Way::outside;
                // A short end can be there several times.
                if (is_end ? ways_to_[way.target] > most_copies || cost_of(after) > most_cost ||
                                 is_main_exit(node, way.target)
                           : !after.values.empty())
                    continue;
                copied_.insert(way.target);
                follow(way, after);
                is_changed = true;
            }
        return is_changed;
    }
    // Execution takes the only way out of some nodes also where the outline does not lead to them.
    // What is left of such a node stands for the ways that still do.
    void correct_copied_ways()
    {
        if (copied_.empty())
            return;
        std::map<uint32_t, std::vector<Ways::Way>> of;
        for (uint32_t node : order_)
            if (copied_.count(node) == 0)
                for (const Way &way : o_.nodes[node].ways)
                {
                    uint32_t target = way.target;
                    // One of them can lead to another one, and never back.
                    for (size_t left = copied_.size(); left != 0 && copied_.count(target) != 0;
                         --left)
                    {
                        std::vector<Ways::Way> &all = of[target];
                        all.insert(all.end(), way.of.begin(), way.of.end());
                        target = o_.nodes[target].ways.at(0).target;
                    }
                }
        for (auto &[node, all] : of)
            o_.nodes[node].ways[0].of = std::move(all);
    }
    static size_t cost_of(const Way &way)
    {
        size_t cost = 0;
        for (const auto &[place, value] : way.results)
            cost += list_terms({value}).size();
        return cost;
    }

    // Two ways of a node to the same place become one, when their values are the same or so
    // short that `a ? b : c` is easy to read.
    bool join_ways()
    {
        bool is_changed = false;
        for (uint32_t node : order_)
        {
            std::vector<Way> &ways = o_.nodes[node].ways;
            // With the nodes that only give values to variables.
            std::vector<Way> whole = ways;
            for (Way &way : whole)
                if (way.target != Way::outside && way.target != 0 && ways_to_[way.target] == 1 &&
                    way.values.empty())
                    if (const Outline::Node &next = o_.nodes[way.target];
                        next.statements.empty() && next.ways.size() == 1 &&
                        next.ways[0].target != Way::outside)
                        follow(way, Way(next.ways[0]));
            const auto join = [&]
            {
                for (size_t at = 1; at < whole.size(); ++at)
                    for (size_t before = 0; before < at; ++before)
                        if (join_way(whole[before], whole[at]))
                        {
                            ways[before] = std::move(whole[before]);
                            ways.erase(ways.begin() + ptrdiff_t(at));
                            whole.erase(whole.begin() + ptrdiff_t(at));
                            whole[before] = ways[before];
                            return true;
                        }
                return false;
            };
            while (join())
                is_changed = true;
            if (ways.size() == 1)
                ways[0].condition = nullptr;
        }
        return is_changed;
    }

    // Adds the second way to the first one, if that is possible.
    bool join_way(Way &way, const Way &other)
    {
        if (way.target != other.target || way.jump != other.jump ||
            way.values.size() != other.values.size() || way.results.size() != other.results.size())
            return false;
        size_t cost = 0;
        const auto choose = [&](Term a, Term b)
        {
            if (a == b)
                return a;
            const std::vector<Term> all = list_terms({a, b});
            const bool has_choice = std::any_of(all.begin(), all.end(),
                                                [](Term each) { return each->op == Op::choose; });
            // One choice is easy to read, and more of them are not.
            cost += cost != 0 || has_choice ? most_choice : all.size();
            return t_.choose(way.condition, a, b);
        };
        Way result = way;
        for (Given &each : result.values)
        {
            const auto found = std::find_if(other.values.begin(), other.values.end(),
                                            [&](const Given &same) { return same.to == each.to; });
            if (found == other.values.end())
                return false;
            each.value = choose(each.value, found->value);
            each.add_sources(*found);
        }
        for (size_t at = 0; at < result.results.size(); ++at)
        {
            if (!(result.results[at].first == other.results[at].first))
                return false;
            Term &value = result.results[at].second;
            value = choose(value, other.results[at].second);
        }
        if (cost != 0 && cost + list_terms({way.condition}).size() > most_choice)
            return false;
        result.condition = t_.bit_or(way.condition, other.condition);
        result.of.insert(result.of.end(), other.of.begin(), other.of.end());
        way = std::move(result);
        return true;
    }

    // `if (a) x; else if (b) x; else y;` becomes `if (a || b) x; else y;`.
    bool join_conditions()
    {
        bool is_changed = false;
        for (uint32_t node : order_)
        {
            std::vector<Way> &ways = o_.nodes[node].ways;
            for (size_t at = 0; at < ways.size(); ++at)
            {
                const uint32_t target = ways[at].target;
                // No other way gives values to the variables of the target.
                if (ways.size() < 2 || target == Way::outside || target == node || target == 0 ||
                    ways_to_[target] != 1 || !ways[at].values.empty())
                    continue;
                const Outline::Node &next = o_.nodes[target];
                if (!next.statements.empty() || next.ways.size() < 2)
                    continue;
                // At least one way has to come together with one of this node.
                std::vector<Way> after;
                bool has_partner = false;
                for (const Way &each : next.ways)
                {
                    Way way = ways[at];
                    way.condition = t_.bit_and(ways[at].condition, each.condition);
                    // Nothing else leads to it.
                    way.of = each.of;
                    follow(way, each);
                    after.push_back(std::move(way));
                    for (size_t other = 0; other < ways.size(); ++other)
                        has_partner =
                            has_partner || (other != at && is_same(ways[other], after.back()));
                }
                if (!has_partner)
                    continue;
                ways.erase(ways.begin() + ptrdiff_t(at));
                for (Way &each : after)
                {
                    const auto same = std::find_if(ways.begin(), ways.end(), [&](const Way &other)
                                                   { return is_same(other, each); });
                    if (same == ways.end())
                    {
                        ways.push_back(std::move(each));
                        continue;
                    }
                    same->condition = t_.bit_or(same->condition, each.condition);
                    same->of.insert(same->of.end(), each.of.begin(), each.of.end());
                    for (size_t number = 0; number < each.values.size(); ++number)
                        same->values[number].add_sources(each.values[number]);
                }
                ways_to_[target] = 0;
                if (ways.size() == 1)
                    ways[0].condition = nullptr;
                is_changed = true;
                break;
            }
        }
        return is_changed;
    }
    // Whether two ways differ only in their conditions.
    static bool is_same(const Way &a, const Way &b)
    {
        return a.target == b.target && a.jump == b.jump && a.values == b.values &&
               a.results == b.results;
    }

    // Variables.

    // In a node where ways meet, two variables can get the same value on each of them.
    bool join_equal_variables()
    {
        std::unordered_map<Term, Term> by;
        std::map<uint32_t, std::vector<Way *>> ways_to;
        for (uint32_t node : order_)
            for (Way &way : o_.nodes[node].ways)
                if (way.target != Way::outside)
                    ways_to[way.target].push_back(&way);
        for (const auto &[node, ways] : ways_to)
        {
            std::map<std::vector<Term>, Term> found;
            for (const Given &first : ways[0]->values)
            {
                const Term to = first.to;
                std::vector<Term> values;
                for (Way *way : ways)
                    if (const Given *const given = find_given(*way, to))
                        values.push_back(given->value);
                if (values.size() != ways.size())
                    continue;
                // The size belongs to it, because numbers of any size can be the same.
                const auto [same, is_new] = found.emplace(std::move(values), to);
                if (is_new || same->second->bits != to->bits)
                    continue;
                by[to] = same->second;
                for (Way *way : ways)
                    find_given(*way, same->second)->add_sources(*find_given(*way, to));
            }
        }
        if (by.empty())
            return false;
        for (uint32_t node : order_)
            for (Way &way : o_.nodes[node].ways)
                way.values.erase(std::remove_if(way.values.begin(), way.values.end(),
                                                [&](const Given &each)
                                                { return by.count(each.to) != 0; }),
                                 way.values.end());
        replace_variables(by);
        return true;
    }

    size_t number_of(Term variable)
    {
        return numbers_.emplace(variable, numbers_.size()).first->second;
    }

    // The variables in a term, memory as it was among them.
    struct Inputs
    {
        std::vector<Term> terms;
        std::vector<size_t> numbers;
    };
    const Inputs &find_inputs(Term term)
    {
        const auto found = inputs_.find(term);
        if (found != inputs_.end())
            return found->second;
        Inputs all;
        for (Term each : list_terms({term}))
            if ((each->op == Op::input && each != o_.stack) ||
                (each->op == Op::memory && each != o_.memory))
            {
                all.terms.push_back(each);
                all.numbers.push_back(number_of(each));
            }
        return inputs_.emplace(term, std::move(all)).first->second;
    }
    const std::vector<Term> &list_inputs(Term term) { return find_inputs(term).terms; }
    void add_inputs(Term term, Variables &to)
    {
        if (term && term != o_.memory)
            for (size_t number : find_inputs(term).numbers)
                to.insert(number);
    }

    // What is still used after a way.
    Variables find_live_after(const Way &way, const std::vector<Variables> &live)
    {
        return way.target == Way::outside ? Variables{} : live[way.target];
    }
    // Before a way is chosen. `visit` gets what is used after each way. What a variable gets is
    // only used when something uses the variable: one that only counts on for itself is not.
    template <typename Visit>
    Variables find_live_at_end(Outline::Node &node, const std::vector<Variables> &live,
                               const Visit &visit)
    {
        Variables all;
        for (Way &way : node.ways)
        {
            Variables after = find_live_after(way, live);
            visit(way, after);
            Variables used;
            for (const Given &each : way.values)
                if (after.has(number_of(each.to)))
                    add_inputs(each.value, used);
            for (const Given &each : way.values)
                after.erase(number_of(each.to));
            add_inputs(way.condition, after);
            for (const auto &[place, value] : way.results)
                add_inputs(value, after);
            add_inputs(way.jump, after);
            all.insert(used);
            all.insert(after);
        }
        return all;
    }

    // Whether it only gives values to variables, and nothing uses them. A call does more.
    bool is_unused(const Statement &statement, const Variables &after)
    {
        return (statement.kind == Statement::Kind::assign ||
                statement.kind == Statement::Kind::obtain) &&
               std::none_of(statement.to.begin(), statement.to.end(),
                            [&](Term to) { return after.has(number_of(to)); });
    }
    // The variables whose value something uses after the start of each node.
    std::vector<Variables> find_live()
    {
        std::vector<Variables> live(o_.nodes.size());
        for (bool is_changed = true; is_changed;)
        {
            is_changed = false;
            for (size_t at = order_.size(); at-- > 0;)
            {
                Outline::Node &node = o_.nodes[order_[at]];
                Variables now = find_live_at_end(node, live, [](Way &, const Variables &) {});
                for (size_t number = node.statements.size(); number-- > 0;)
                {
                    Statement &statement = node.statements[number];
                    if (is_unused(statement, now))
                        continue;
                    for (Term to : statement.to)
                        now.erase(number_of(to));
                    for_each_term(statement, [&](Term &term) { add_inputs(term, now); });
                }
                if (!now.is_in(live[order_[at]]))
                {
                    live[order_[at]] = std::move(now);
                    is_changed = true;
                }
            }
        }
        return live;
    }

    // Values that nothing uses. What a call gives back is left out, and the call stays.
    void remove_unused()
    {
        for (bool is_changed = true; is_changed;)
        {
            is_changed = false;
            const std::vector<Variables> live = find_live();
            for (uint32_t number : order_)
            {
                Outline::Node &node = o_.nodes[number];
                Variables now = find_live_at_end(
                    node, live,
                    [&](Way &way, const Variables &after)
                    {
                        const auto is_unused = [&](const Given &each)
                        { return !after.has(number_of(each.to)) || each.to == each.value; };
                        const auto end =
                            std::remove_if(way.values.begin(), way.values.end(), is_unused);
                        is_changed = is_changed || end != way.values.end();
                        way.values.erase(end, way.values.end());
                    });
                for (size_t at = node.statements.size(); at-- > 0;)
                {
                    Statement &statement = node.statements[at];
                    if (statement.kind == Statement::Kind::call)
                    {
                        for (size_t result = statement.to.size(); result-- > 0;)
                            if (!now.has(number_of(statement.to[result])))
                            {
                                statement.to.erase(statement.to.begin() + ptrdiff_t(result));
                                statement.sources.erase(statement.sources.begin() +
                                                        ptrdiff_t(result));
                                statement.places.erase(statement.places.begin() +
                                                       ptrdiff_t(result));
                            }
                    }
                    else if (is_unused(statement, now) ||
                             (statement.kind == Statement::Kind::assign &&
                              statement.value == statement.to[0]))
                    {
                        node.statements.erase(node.statements.begin() + ptrdiff_t(at));
                        is_changed = true;
                        continue;
                    }
                    for (Term to : statement.to)
                        now.erase(number_of(to));
                    for_each_term(statement, [&](Term &term) { add_inputs(term, now); });
                }
            }
        }
    }

    // Two variables can share a name when neither gets a value while the other one still has
    // one that is used. Being a copy of it does no harm.
    void join_copies()
    {
        std::unordered_map<Term, Kind> kinds;
        for (const Outline::Variable &each : o_.variables)
            kinds.emplace(each.term, each.kind);
        const auto can_change = [&](Term term)
        {
            const auto found = kinds.find(term);
            return term->op == Op::input && found != kinds.end() &&
                   found->second != Kind::parameter && found->second != Kind::rounds;
        };
        // For each variable, those that are still used when it gets a value, and the variables
        // that share its name. Then copies, with the depth of their loop.
        struct Name
        {
            Variables apart;
            std::vector<size_t> shared_by;
        };
        std::vector<Name> names;
        const auto name_of = [&](Term variable) -> Name &
        {
            const size_t number = number_of(variable);
            while (names.size() <= number)
                names.push_back({{}, {names.size()}});
            return names[number];
        };
        struct Copy
        {
            size_t depth = 0;
            Term to = nullptr, from = nullptr;
        };
        std::vector<Copy> copies;
        const std::vector<Variables> live = find_live();
        const auto give = [&](Term to, Term value, const Variables &after)
        {
            Variables &apart = name_of(to).apart;
            const auto found = numbers_.find(value);
            const bool is_copy = found != numbers_.end() && !apart.has(found->second);
            apart.insert(after);
            apart.erase(number_of(to));
            if (is_copy)
                apart.erase(found->second);
        };
        for (uint32_t number : order_)
        {
            Outline::Node &node = o_.nodes[number];
            const size_t depth = depths_[number];
            Variables now = find_live_at_end(node, live,
                                             [&](Way &way, const Variables &after)
                                             {
                                                 for (const Given &each : way.values)
                                                 {
                                                     give(each.to, each.value, after);
                                                     copies.push_back({depth, each.to, each.value});
                                                 }
                                             });
            for (size_t at = node.statements.size(); at-- > 0;)
            {
                Statement &statement = node.statements[at];
                for (Term to : statement.to)
                    give(to, statement.value, now);
                // All of them get a value at once.
                for (Term to : statement.to)
                    for (Term other : statement.to)
                        if (other != to)
                            name_of(to).apart.insert(number_of(other));
                for (Term to : statement.to)
                    now.erase(number_of(to));
                for_each_term(statement, [&](Term &term) { add_inputs(term, now); });
            }
        }
        std::stable_sort(copies.begin(), copies.end(),
                         [](const Copy &a, const Copy &b) { return a.depth > b.depth; });
        std::unordered_map<Term, Term> by;
        const auto find = [&](Term term)
        {
            for (auto found = by.find(term); found != by.end(); found = by.find(term))
                term = found->second;
            return term;
        };
        for (const Copy &copy : copies)
        {
            if (!can_change(copy.to) || !can_change(copy.from) || copy.to->bits != copy.from->bits)
                continue;
            const Term to = find(copy.to), from = find(copy.from);
            if (to == from)
                continue;
            name_of(to);
            const Name &old = name_of(from);
            Name &name = name_of(to);
            const auto is_apart = [](const Name &a, const Name &b)
            {
                return std::any_of(b.shared_by.begin(), b.shared_by.end(),
                                   [&](size_t number) { return a.apart.has(number); });
            };
            if (is_apart(name, old) || is_apart(old, name))
                continue;
            by[from] = to;
            name.apart.insert(old.apart);
            name.shared_by.insert(name.shared_by.end(), old.shared_by.begin(), old.shared_by.end());
        }
        if (by.empty())
            return;
        std::unordered_map<Term, Term> all;
        for (const auto &[from, to] : by)
            all.emplace(from, find(to));
        // Its bits are those of both, and the rules trust them.
        std::map<Term, std::pair<uint64_t, uint64_t>, IsOlder> bits;
        for (const auto &[from, to] : all)
        {
            auto &known = bits.emplace(to, std::pair(to->zeros, to->ones)).first->second;
            known.first &= from->zeros;
            known.second &= from->ones;
        }
        for (const auto &[to, known] : bits)
            if (known.first != to->zeros || known.second != to->ones)
            {
                const Term wide = make_like(to, to->bits, known.first, known.second);
                for (auto &[from, name] : all)
                    if (name == to)
                        name = wide;
                all.emplace(to, wide);
            }
        replace_variables(all);
    }

    // Another variable in the place of one.
    Term make_like(Term old, uint32_t bits, uint64_t zeros, uint64_t ones)
    {
        const auto found =
            std::find_if(o_.variables.begin(), o_.variables.end(),
                         [&](const Outline::Variable &each) { return each.term == old; });
        const std::string name = t_.name_of(old) + "'";
        const Term term = bits <= 64 ? t_.input(name, bits, zeros, ones) : t_.input(name, bits);
        if (found != o_.variables.end())
        {
            Outline::Variable variable = *found;
            variable.term = term;
            if (variable.place)
                variable.place->size = std::min(variable.place->size, (bits + 7) / 8);
            o_.variables.push_back(variable);
        }
        return term;
    }

    // How many of the lowest bits something uses.
    void shorten_variables()
    {
        std::unordered_map<Term, uint32_t> used;
        bool is_changed = true;
        const auto use = [&](Term root, uint32_t bits)
        {
            if (!root || bits == 0)
                return;
            std::unordered_map<Term, uint32_t> seen;
            std::vector<std::pair<Term, uint32_t>> open{{root, bits}};
            const auto add = [&](Term term, uint32_t count)
            {
                count = std::min<uint32_t>(count, term->bits);
                if (term->bits == 0 || count == 0)
                    return;
                uint32_t &known = seen[term];
                if (known >= count)
                    return;
                known = count;
                open.emplace_back(term, count);
            };
            while (!open.empty())
            {
                const auto [term, count] = open.back();
                open.pop_back();
                switch (term->op)
                {
                case Op::input:
                    if (uint32_t &all = used[term]; all < count)
                    {
                        all = count;
                        is_changed = true;
                    }
                    break;
                case Op::add:
                case Op::multiply:
                case Op::bit_and:
                case Op::bit_or:
                case Op::bit_xor:
                case Op::bit_not:
                case Op::zero_extend:
                    for (Term operand : term->of)
                        add(operand, count);
                    break;
                case Op::extract:
                    add(term->of[0], uint32_t(term->value) + count);
                    break;
                case Op::join:
                {
                    uint32_t left = count;
                    for (size_t at = term->of.size(); at-- > 0 && left != 0;)
                    {
                        const Term part = term->of[at];
                        add(part, left);
                        left -= std::min<uint32_t>(left, part->bits);
                    }
                    break;
                }
                case Op::choose:
                    add(term->of[0], 1);
                    add(term->of[1], count);
                    add(term->of[2], count);
                    break;
                default:
                    for (Term operand : term->of)
                        add(operand, operand->bits);
                    break;
                }
            }
        };
        const auto use_all = [&](Term &term)
        {
            if (term)
                use(term, term->bits);
        };
        while (is_changed)
        {
            is_changed = false;
            for (uint32_t number : order_)
            {
                Outline::Node &node = o_.nodes[number];
                for (Statement &statement : node.statements)
                    if (statement.kind == Statement::Kind::assign && statement.value->bits != 0)
                        use(statement.value, used[statement.to[0]]);
                    else
                        for_each_term(statement, use_all);
                for (Way &way : node.ways)
                {
                    use_all(way.condition);
                    use_all(way.jump);
                    for (auto &[place, value] : way.results)
                        use_all(value);
                    for (const Given &each : way.values)
                        use(each.value, used[each.to]);
                }
            }
        }
        std::unordered_map<Term, Term> by, names;
        for (const Outline::Variable &each : std::vector<Outline::Variable>(o_.variables))
        {
            const auto found = used.find(each.term);
            if (found == used.end() || found->second == 0 || each.term->op != Op::input)
                continue;
            uint32_t bits = 8;
            while (bits < found->second)
                bits *= 2;
            if (bits >= each.term->bits)
                continue;
            const uint64_t mask = mask_of(bits);
            const Term name =
                make_like(each.term, bits, each.term->zeros & mask, each.term->ones & mask);
            names.emplace(each.term, name);
            by.emplace(each.term, t_.resize(name, each.term->bits));
        }
        if (names.empty())
            return;
        Replacer replace(t_, by);
        for_each_term([&](Term &term) { term = replace(term); });
        const auto shorten = [&](Term &to, Term *value)
        {
            const auto found = names.find(to);
            if (found == names.end())
                return;
            to = found->second;
            if (value)
                *value = t_.resize(*value, to->bits);
        };
        for (uint32_t number : order_)
        {
            for (Statement &statement : o_.nodes[number].statements)
            {
                for (Term &to : statement.to)
                    shorten(to,
                            statement.kind == Statement::Kind::assign ? &statement.value : nullptr);
                for (size_t at = 0; at < statement.places.size(); ++at)
                    statement.places[at].size = statement.to[at]->bits / 8u;
            }
            for (Way &way : o_.nodes[number].ways)
                for (Given &each : way.values)
                    shorten(each.to, &each.value);
        }
    }

    // A value that only the next node uses goes where it is used, when one way leads there.
    void move_values()
    {
        const std::vector<Variables> live = find_live();
        for (uint32_t number : order_)
            for (Way &way : o_.nodes[number].ways)
            {
                if (way.target == Way::outside || way.target == 0 || ways_to_[way.target] != 1)
                    continue;
                Outline::Node &next = o_.nodes[way.target];
                // What gets another value on the way or in the node.
                Variables changed;
                bool has_effects = false;
                for (const Given &each : way.values)
                    changed.insert(number_of(each.to));
                for (const Statement &statement : next.statements)
                {
                    for (Term to : statement.to)
                        changed.insert(number_of(to));
                    has_effects = has_effects || statement.kind != Statement::Kind::assign;
                }
                std::unordered_map<Term, Term> by;
                for (const Given &given : way.values)
                {
                    const Term to = given.to, value = given.value;
                    const std::vector<Term> all = list_terms({value});
                    const bool has_load = std::any_of(all.begin(), all.end(), [](Term each)
                                                      { return each->op == Op::load; });
                    const std::vector<size_t> &inputs = find_inputs(value).numbers;
                    if (value->bits == 0 || (has_load && has_effects) ||
                        std::any_of(inputs.begin(), inputs.end(),
                                    [&](size_t each) { return changed.has(each); }) ||
                        std::any_of(next.statements.begin(), next.statements.end(),
                                    [&](const Statement &each)
                                    {
                                        return std::find(each.to.begin(), each.to.end(), to) !=
                                               each.to.end();
                                    }) ||
                        std::any_of(next.ways.begin(), next.ways.end(), [&](const Way &each)
                                    { return find_live_after(each, live).has(number_of(to)); }))
                        continue;
                    size_t users = 0;
                    const auto count = [&](Term &term)
                    {
                        if (term && term != o_.memory)
                            for (Term each : list_inputs(term))
                                users += each == to;
                    };
                    for (Statement &statement : next.statements)
                        for_each_term(statement, count);
                    for (Way &each : next.ways)
                        for_each_term(each, count);
                    if (users <= 1 || all.size() <= most_moved)
                        by.emplace(to, value);
                }
                if (by.empty())
                    continue;
                Replacer replace(t_, by);
                const auto move = [&](Term &term)
                {
                    if (term && term != o_.memory)
                        term = replace(term);
                };
                for (Statement &statement : next.statements)
                    for_each_term(statement, move);
                for (Way &each : next.ways)
                    for_each_term(each, move);
                way.values.erase(std::remove_if(way.values.begin(), way.values.end(),
                                                [&](const Given &each)
                                                { return by.count(each.to) != 0; }),
                                 way.values.end());
            }
    }

    // A loop that ends after its last line becomes `do … while`: variables get their values for
    // the next round before the condition, which is about these values then.
    void move_conditions()
    {
        std::vector<Variables> live = find_live();
        for (uint32_t head : order_)
        {
            if (!graph_->is_head(head) || graph_->is_ambiguous(head))
                continue;
            const std::vector<uint32_t> loop = graph_->list_loop(head);
            const std::set<uint32_t> inside(loop.begin(), loop.end());
            const auto leaves = [&](const Way &way)
            { return way.target != Way::outside && inside.count(way.target) == 0; };
            std::vector<uint32_t> last;
            for (uint32_t node : loop)
                for (const Way &way : o_.nodes[node].ways)
                    if (way.target == head)
                        last.push_back(node);
            if (last.size() != 1)
                continue;
            Outline::Node &node = o_.nodes[last[0]];
            const Outline::Node &first = o_.nodes[head];
            if (node.ways.size() != 2 ||
                (first.statements.empty() &&
                 (last[0] == head || std::any_of(first.ways.begin(), first.ways.end(), leaves))))
                continue;
            Way &back = node.ways[node.ways[0].target == head ? 0 : 1];
            Way &leave = node.ways[node.ways[0].target == head ? 1 : 0];
            if (!leaves(leave) || !leave.values.empty() ||
                std::any_of(back.values.begin(), back.values.end(), [&](const Given &each)
                            { return live[leave.target].has(number_of(each.to)); }))
                continue;
            // What is known about the bits of a variable is true in each round, and not for what
            // it has after the last one.
            std::unordered_map<Term, Term> wide;
            for (const Given &each : back.values)
            {
                const Term to = each.to, value = each.value;
                if (const uint64_t zeros = to->zeros & value->zeros, ones = to->ones & value->ones;
                    zeros != to->zeros || ones != to->ones)
                    wide.emplace(to, make_like(to, to->bits, zeros, ones));
            }
            if (!wide.empty())
            {
                replace_variables(wide);
                live = find_live();
            }
            std::vector<Given> values = back.values;
            if (!sort_values(values))
                continue;
            // What the condition says about the new values.
            std::unordered_map<Term, Term> by;
            for (const Given &each : values)
            {
                const Term to = each.to, value = each.value;
                if (value->op == Op::number || value->op == Op::input)
                    continue;
                by.emplace(value, to);
                // `i` is the new one less what was added.
                const Term added = t_.subtract(value, to);
                if (added->op == Op::number)
                    by[to] = t_.subtract(to, added);
            }
            const auto rewrite = [&](Term condition) -> Term
            {
                // With a mark for each new value, to see whether an old one is left.
                std::unordered_map<Term, Term> marked, names;
                for (const Given &each : values)
                {
                    const Term to = each.to;
                    const Term mark = to->bits <= 64 ? t_.input(t_.name_of(to) + "+", to->bits,
                                                                to->zeros, to->ones)
                                                     : t_.input(t_.name_of(to) + "+", to->bits);
                    marked.emplace(to, mark);
                    names.emplace(mark, to);
                }
                Replacer mark(t_, marked);
                std::unordered_map<Term, Term> by_marked;
                // In the same order with every run, because it makes new terms.
                for (const auto &[old, now] : std::map<Term, Term, IsOlder>(by.begin(), by.end()))
                    by_marked.emplace(old, mark(now));
                const Term result = Replacer(t_, by_marked)(condition);
                for (Term each : list_inputs(result))
                    if (marked.count(each) != 0)
                        return nullptr;
                return Replacer(t_, names)(result);
            };
            const Term stays = rewrite(back.condition), goes = rewrite(leave.condition);
            if (!stays || !goes)
                continue;
            for (Given &each : values)
            {
                Statement &statement = node.statements.emplace_back();
                statement.block = node.block;
                statement.to = {each.to};
                statement.sources = {std::move(each.sources)};
                statement.value = each.value;
            }
            back.values.clear();
            back.condition = stays;
            leave.condition = goes;
        }
    }

    // Puts values into an order in which each variable gets its new one after the last use of
    // the old one. Returns false when there is none.
    bool sort_values(std::vector<Given> &values)
    {
        std::vector<Given> sorted;
        while (!values.empty())
        {
            const auto next = std::find_if(
                values.begin(), values.end(),
                [&](const Given &each)
                {
                    return std::none_of(values.begin(), values.end(),
                                        [&](const Given &other)
                                        {
                                            const std::vector<Term> &all = list_inputs(other.value);
                                            return other.to != each.to &&
                                                   std::find(all.begin(), all.end(), each.to) !=
                                                       all.end();
                                        });
                });
            if (next == values.end())
                return false;
            sorted.push_back(*next);
            values.erase(next);
        }
        values = std::move(sorted);
        return true;
    }

    // Nodes to which no way leads any more. Their numbers stay.
    void clear_unused_nodes()
    {
        for (uint32_t node = 0; node < o_.nodes.size(); ++node)
            if (!graph_->is_reached(node))
            {
                o_.nodes[node].statements.clear();
                o_.nodes[node].ways.clear();
            }
    }

    // In the order of their first use.
    void keep_used_variables()
    {
        std::unordered_map<Term, Outline::Variable> all;
        for (Outline::Variable &each : o_.variables)
            all.emplace(each.term, std::move(each));
        o_.variables.clear();
        const auto keep = [&](Term term)
        {
            const auto found = all.find(term);
            if (found == all.end())
                return;
            o_.variables.push_back(std::move(found->second));
            all.erase(found);
        };
        const auto keep_all = [&](Term &term)
        {
            if (term && term != o_.memory)
                for (Term each : list_inputs(term))
                    keep(each);
        };
        for (uint32_t number : order_)
        {
            for (Statement &statement : o_.nodes[number].statements)
            {
                std::for_each(statement.to.begin(), statement.to.end(), keep);
                for_each_term(statement, keep_all);
            }
            for (Way &way : o_.nodes[number].ways)
            {
                for (const Given &each : way.values)
                    keep(each.to);
                for_each_term(way, keep_all);
            }
        }
    }

    static constexpr size_t most_rounds = 50, most_copies = 8, most_cost = 20, most_choice = 14,
                            most_moved = 3;

    Outline &o_;
    Terms &t_;
    std::unique_ptr<Graph> graph_;
    std::vector<uint32_t> order_;
    std::vector<size_t> ways_to_;
    // How many loops have each node, and the node behind the innermost of them, or nothing.
    std::vector<size_t> depths_;
    std::vector<uint32_t> exits_;
    // Nodes whose only way is also somewhere else, so that execution takes it without them.
    std::set<uint32_t> copied_;
    std::unordered_map<Term, size_t> numbers_;
    std::unordered_map<Term, Inputs> inputs_;
};
} // namespace

bool tidy(Outline &outline, const Deadline &deadline) { return Tidier(outline).run(deadline); }
} // namespace chernobog::symbolic
