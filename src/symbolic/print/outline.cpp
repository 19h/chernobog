#include "outline.hpp"
#include "symbolic/explore/graph.hpp"
#include "symbolic/simplify/shorten.hpp"
#include <algorithm>
#include <array>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <tuple>
#include <utility>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t none = Graph::none;

// Before an effect of a node, or at its end.
struct Point
{
    uint32_t node = 0, at = 0;

    bool operator==(const Point &other) const { return node == other.node && at == other.at; }
    bool operator<(const Point &other) const
    {
        return node != other.node ? node < other.node : at < other.at;
    }
};

// A term at a point.
struct Use
{
    Term term = nullptr;
    Point point;

    bool operator==(const Use &other) const { return term == other.term && point == other.point; }
};
struct HashUse
{
    size_t operator()(const Use &use) const
    {
        // Numbers that follow each other come to places that are far from each other.
        uint64_t hash =
            uint64_t(use.term->number) << 32 ^ uint64_t(use.point.node) << 16 ^ use.point.at;
        hash = (hash ^ hash >> 32) * 0x9e3779b97f4a7c15u;
        return size_t(hash ^ hash >> 32);
    }
};

// For addresses with sizes.
struct IsOlderPlace
{
    using Place = std::pair<Term, uint32_t>;
    bool operator()(const Place &a, const Place &b) const
    {
        return a.first != b.first ? a.first->number < b.first->number : a.second < b.second;
    }
};

Graph make_graph_of(const Model &model)
{
    std::vector<std::vector<uint32_t>> next(model.nodes.size());
    for (size_t node = 0; node < model.nodes.size(); ++node)
        if (model.nodes[node].is_reached)
            for (const ModelEdge &edge : model.nodes[node].edges)
                next[node].push_back(edge.target);
    return Graph(std::move(next), model.is_quick);
}

// Which conditions decide whether something is executed. Each way from one node to another counts
// as a place of its own.
class Deciders
{
  public:
    Deciders(const Model &model, const Graph &graph) : count_(uint32_t(model.nodes.size()))
    {
        // The first one is the end of the function.
        std::vector<std::vector<uint32_t>> back(1 + count_);
        ways_.resize(count_);
        for (uint32_t node : graph.order())
        {
            const ModelNode &from = model.nodes[node];
            for (uint32_t at = 0; at < from.edges.size(); ++at)
                add_way(back, node, 1 + from.edges[at].target, at);
            if (from.leave != ModelNode::Leave::no)
                add_way(back, node, 0, Ways::Way::leaves);
            if (ways_[node].empty())
                back[0].push_back(1 + node);
        }
        // Loops without an end have one somewhere for this.
        std::vector<bool> seen(back.size());
        const auto visit = [&](uint32_t start)
        {
            std::vector<uint32_t> open{start};
            seen[start] = true;
            while (!open.empty())
            {
                const uint32_t at = open.back();
                open.pop_back();
                for (uint32_t to : back[at])
                    if (!seen[to])
                    {
                        seen[to] = true;
                        open.push_back(to);
                    }
            }
        };
        visit(0);
        for (size_t at = graph.order().size(); at-- > 0;)
            if (const uint32_t node = graph.order()[at]; !seen[1 + node])
            {
                back[0].push_back(1 + node);
                endless_.push_back(node);
                visit(1 + node);
            }
        graph_ = std::make_unique<Graph>(std::move(back));
        deciders_.resize(graph_->size());
        for (uint32_t node : graph.order())
        {
            if (ways_[node].size() < 2)
                continue;
            const uint32_t end = graph_->dominator(1 + node);
            for (uint32_t at : ways_[node])
                for (; at != end && at != none; at = graph_->dominator(at))
                    if (deciders_[at].empty() || deciders_[at].back() != node)
                        deciders_[at].push_back(node);
        }
    }

    const std::vector<uint32_t> &of_node(uint32_t node) const { return deciders_[1 + node]; }
    // `at` is the place in `ModelNode::edges`, or `Ways::Way::leaves`.
    const std::vector<uint32_t> &of_way(uint32_t node, uint32_t at) const
    {
        for (uint32_t way : ways_[node])
            if (way_at_[way - 1 - count_].second == at)
                return deciders_[way];
        return deciders_[0];
    }
    // Whether every way from a node to the end goes through another one.
    bool always_follows(uint32_t node, uint32_t other) const
    {
        return graph_->dominates(1 + other, 1 + node);
    }
    // Where every way from a node comes to first: another node, or a way with its node.
    struct Next
    {
        uint32_t node = none;
        std::optional<uint32_t> way;
    };
    Next next(uint32_t node) const
    {
        const uint32_t found = graph_->dominator(1 + node);
        if (found == 0 || found == none)
            return {};
        if (found <= count_)
            return {found - 1, std::nullopt};
        const auto &[from, at] = way_at_[found - 1 - count_];
        return {from, at};
    }
    // Nodes from which execution never leaves the function.
    const std::vector<uint32_t> &endless() const { return endless_; }

  private:
    void add_way(std::vector<std::vector<uint32_t>> &back, uint32_t node, uint32_t to, uint32_t at)
    {
        const uint32_t way = uint32_t(back.size());
        back.push_back({1 + node});
        back[to].push_back(way);
        ways_[node].push_back(way);
        way_at_.emplace_back(node, at);
    }

    const uint32_t count_;
    // The numbers of the ways out of each node, and what they are.
    std::vector<std::vector<uint32_t>> ways_;
    std::vector<std::pair<uint32_t, uint32_t>> way_at_;
    std::unique_ptr<Graph> graph_;
    std::vector<std::vector<uint32_t>> deciders_;
    std::vector<uint32_t> endless_;
};

class Outliner
{
  public:
    Outliner(Model &model, const Signature &signature, const OutlineOptions &options)
        : model_(model), signature_(signature), options_(options), t_(model.terms),
          graph_(make_graph_of(model)), deciders_(model, graph_), shorten_(model.terms),
          given_on_ways_(model.nodes.size()), is_decided_(model.nodes.size()),
          needed_effects_(model.nodes.size()), ranges_(model.nodes.size())
    {
        shorten_.patience = options.patience;
        t_.deadline = options.deadline;
        result_.terms = std::make_unique<Terms>();
        result_.terms->deadline = options.deadline;
        result_.terms->fix_program(model.terms.is_program_fixed());
        result_.memory = result_.terms->memory("memory");
        result_.stack = result_.terms->input(t_.name_of(model.stack), model.stack->bits,
                                             model.stack->zeros, model.stack->ones);
    }

    Outline run()
    {
        find_ways();
        find_readings();
        find_sources();
        find_merged();
        find_shown_part_of_frame();
        find_saved();
        find_needs();
        share();
        write();
        collect_sources(result_);
        return std::move(result_);
    }

  private:
    // A variable of the outline, which has the value of a term of the model.
    struct Holder
    {
        Outline::Variable::Kind kind = Outline::Variable::Kind::held;
        Term term = nullptr;
        // From here on.
        Point point;
        // For `merged` and `rounds`: the place in `ModelNode::variables`, or where ways with
        // different values meet.
        uint32_t variable = none;
        std::optional<Place> place;
        // An address in the frame.
        Term slot = nullptr;
        uint32_t bits = 0;
        // On each way, the term has the value that is left of it there.
        bool is_narrowed = false;
        // For a result: the place in `ModelNode::readings`.
        uint32_t reading = none;
        // For one that holds what memory has: the address.
        Term address = nullptr;
        bool is_needed = false;
        Term variable_term = nullptr;
    };
    // How a term is written at a point.
    struct Form
    {
        enum class Kind : uint8_t
        {
            // A number, an address, or the stack pointer.
            plain,
            variable,
            load,
            operation,
            // As another term that has the same value.
            other
        };
        Kind kind = Kind::operation;
        // The variable. For a load, one that holds all of memory as it was at some time, or
        // nothing for the memory of now.
        uint32_t holder = none;
        // The address for a load, and the other term for `other`.
        Term term = nullptr;
    };

    Point start_of(uint32_t node) const { return {node, 0}; }
    Point end_of(uint32_t node) const
    {
        return {node, uint32_t(model_.nodes[node].effects.size())};
    }
    bool dominates(const Point &a, const Point &b) const
    {
        return a.node == b.node ? a.at <= b.at : graph_.dominates(a.node, b.node);
    }
    Term memory_at(const Point &point) const
    {
        const ModelNode &node = model_.nodes[point.node];
        return point.at == 0 ? node.start->memory : node.effects[point.at - 1].after;
    }
    Ranges &ranges_at(uint32_t node)
    {
        std::vector<uint32_t> open;
        for (uint32_t at = node; at != ModelNode::none && !ranges_[at];
             at = model_.nodes[at].dominator)
            open.push_back(at);
        while (!open.empty())
        {
            const uint32_t at = open.back(), dominator = model_.nodes[at].dominator;
            open.pop_back();
            ranges_[at] = std::make_unique<Ranges>(
                model_.nodes[at].facts,
                dominator == ModelNode::none ? &model_.regions.ranges() : ranges_[dominator].get(),
                at);
        }
        return *ranges_[node];
    }

    // What is known when execution takes a way: its place in `ModelNode::edges`.
    Ranges &ranges_on_way(uint32_t from, uint32_t at)
    {
        std::unique_ptr<Ranges> &found = ranges_on_ways_[{from, at}];
        if (!found)
        {
            const ModelEdge &edge = model_.nodes[from].edges[at];
            std::vector<Term> facts{edge.condition};
            if (edge.proved)
                facts.push_back(edge.proved);
            found = std::make_unique<Ranges>(facts, &ranges_at(from), from);
        }
        return *found;
    }

    // What is left of a term when execution takes a way: conditions in it can be decided then.
    Term narrow(Term root, uint32_t from, uint32_t at)
    {
        std::unordered_map<Term, Term> &known = narrowed_[{from, at}];
        if (const auto found = known.find(root); found != known.end())
            return found->second;
        if (!is_short(root))
            return root;
        Ranges &ranges = ranges_on_way(from, at);
        std::vector<Term> open{root};
        // Whether the term is known. Otherwise it comes next.
        const auto is_known = [&](Term term)
        {
            if (known.count(term) != 0)
                return true;
            open.push_back(term);
            return false;
        };
        while (!open.empty())
        {
            const Term term = open.back();
            if (known.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            Term result = nullptr;
            if (term->of.empty() || term->bits == 0)
                result = term;
            else if (term->bits == 1)
                if (const Range range = ranges.range_of(term); range.length == 0)
                    result = t_.truth(range.start != 0);
            if (!result && term->op == Op::choose)
            {
                if (!is_known(term->of[0]))
                    continue;
                if (const std::optional<Number> condition = t_.find_number(known.at(term->of[0])))
                {
                    const Term left = term->of[condition->is_zero() ? 2 : 1];
                    if (!is_known(left))
                        continue;
                    result = known.at(left);
                }
            }
            if (!result)
            {
                const size_t count = open.size();
                std::vector<Term> of;
                for (Term operand : term->of)
                    if (operand->bits == 0)
                        of.push_back(operand);
                    else if (is_known(operand))
                        of.push_back(known.at(operand));
                if (open.size() != count)
                    continue;
                result = of == term->of ? term
                                        : t_.make(term->op, term->bits, std::move(of), term->value);
            }
            known[term] = result;
            open.pop_back();
        }
        return known.at(root);
    }

    // How much a term adds to what the reader sees.
    static uint32_t weight_of(Term term)
    {
        const bool is_silent = term->op == Op::zero_extend ||
                               (term->op == Op::extract && term->value == 0) ||
                               (term->op == Op::bit_not && term->bits == 1);
        return is_silent ? 0 : 1;
    }
    // What the writing of a term costs, without variables that hold a part of it.
    uint32_t cost_of(Term root)
    {
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            if (costs_.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            const size_t count = open.size();
            uint64_t cost = weight_of(term);
            for (Term operand : term->of)
                if (operand->bits == 0)
                    continue;
                else if (const auto found = costs_.find(operand); found != costs_.end())
                    cost += found->second;
                else
                    open.push_back(operand);
            if (open.size() != count)
                continue;
            costs_[term] = uint32_t(std::min<uint64_t>(cost, 1000000));
            open.pop_back();
        }
        return costs_.at(root);
    }

    // What the model knows about values that have another form.

    void find_readings()
    {
        for (uint32_t node : graph_.order())
        {
            const std::vector<Reading> &readings = model_.nodes[node].readings;
            for (uint32_t at = 0; at < readings.size(); ++at)
            {
                const Reading &each = readings[at];
                if (!each.address)
                {
                    Holder holder;
                    holder.kind = Outline::Variable::Kind::result;
                    holder.term = each.value;
                    holder.point = {node, each.effects};
                    holder.reading = at;
                    add_holder(std::move(holder));
                    continue;
                }
                readings_[each.value].push_back({node, at});
                if (each.value->op == Op::load)
                    loaded_from_[each.value->of[0]].push_back({each.value, {node, each.effects}});
                loaded_at_[each.address].push_back({node, each.effects});
                if (each.is_constant)
                    constants_.emplace(each.address, each.value);
                const uint32_t size = each.value->bits / 8u;
                const std::optional<Location> found = model_.regions.locate(each.address, size);
                if (found && found->object == model_.stack && found->distance.length == 0 &&
                    found->is_inside)
                    slots_.emplace(int64_t(found->distance.start), size);
            }
        }
    }

    // Instructions that give a register, or a place in the frame, a value.

    struct Source
    {
        uint32_t node = 0, step = 0;
        // Nothing for a place in the frame.
        std::optional<Place> place;
        // A call returns it.
        bool is_result = false;
    };
    void find_sources()
    {
        for (uint32_t node : graph_.order())
            for (const Writing &each : model_.nodes[node].writings)
            {
                // Numbers are everywhere.
                if (each.value->op == Op::number)
                    continue;
                const Source source{node, each.step, each.place, false};
                sources_[each.value].push_back(source);
                if (each.value->op == Op::zero_extend)
                    sources_[each.value->of[0]].push_back(source);
            }
    }
    // The last one in a node for the register of a variable, or else for its place in the frame.
    std::optional<Source> find_last_source_in(uint32_t node, const Holder &holder) const
    {
        std::optional<Source> last;
        const ModelNode &here = model_.nodes[node];
        if (!holder.place)
        {
            for (const Effect &effect : here.effects)
                if (effect.kind == Effect::Kind::store && effect.address == holder.slot)
                    last = {node, effect.step, std::nullopt, false};
            return last;
        }
        for (const Writing &each : here.writings)
            if (each.place.overlaps(*holder.place))
                last = {node, each.step, each.place, false};
        for (const Effect &effect : here.effects)
            for (const auto &[changed, value] : effect.results)
                if (changed.overlaps(*holder.place) && (!last || last->step < effect.step))
                    last = {node, effect.step, changed, true};
        return last;
    }
    // The last one before the end of a node, as long as execution can only come from one.
    std::optional<Source> find_last_source(uint32_t node, const Holder &holder) const
    {
        for (uint32_t count = 0; count < most_nodes_back; ++count)
        {
            if (const std::optional<Source> last = find_last_source_in(node, holder))
                return last;
            const std::vector<std::pair<uint32_t, uint32_t>> &ways = list_ways_to(node);
            if (ways.empty() || std::any_of(ways.begin(), ways.end(), [&](const auto &each)
                                            { return each.first != ways[0].first; }))
                return std::nullopt;
            node = ways[0].first;
        }
        return std::nullopt;
    }
    // Whether somebody can see the value when the instruction is over. It can write the register
    // again in a later step.
    bool is_visible(const Source &source, const Mark &mark) const
    {
        if (!source.place)
            return true;
        const Block &block = model_.code->blocks[source.node];
        const bool is_last = &mark == &block.marks.back();
        const uint32_t end = is_last ? Step::none : (&mark)[1].first;
        const auto changes = [&](uint32_t step, const Place &place)
        { return step > source.step && step < end && place.overlaps(*source.place); };
        const ModelNode &here = model_.nodes[source.node];
        for (const Writing &each : here.writings)
            if (changes(each.step, each.place))
                return false;
        for (const Effect &effect : here.effects)
            for (const auto &[place, value] : effect.results)
                if (changes(effect.step, place))
                    return false;
        // It goes on in a block without an instruction of its own.
        return !is_last ||
               std::none_of(block.targets.begin(), block.targets.end(),
                            [&](const Block::Target &target)
                            {
                                const std::vector<Mark> &marks =
                                    model_.code->blocks[target.block].marks;
                                return target.block != source.node &&
                                       (marks.empty() || marks[0].address == mark.address);
                            });
    }
    void add_source(const Source &source, std::vector<Outline::Source> &to) const
    {
        const Mark *const mark = find_mark(model_.code->blocks[source.node], source.step);
        if (!mark || !is_visible(source, *mark))
            return;
        Outline::Source found{mark->address, source.place};
        if (source.is_result)
            found.returned = mark->address + mark->size;
        if (std::find(to.begin(), to.end(), found) == to.end())
            to.push_back(found);
    }
    // For a value that an expression or a call gives to a variable.
    std::vector<Outline::Source> list_sources(const Holder &holder) const
    {
        std::vector<Outline::Source> result;
        if (const auto found = sources_.find(holder.term); found != sources_.end())
            for (const Source &each : found->second)
                add_source(each, result);
        if (is_from_call(holder, holder.point))
        {
            const Effect &call = model_.nodes[holder.point.node].effects[holder.point.at - 1];
            for (const auto &[place, value] : call.results)
                if (value == holder.term)
                    add_source({holder.point.node, call.step, place, true}, result);
        }
        return result;
    }
    // Whether an instruction stores all of a value at the place of a variable. It can also store
    // one byte of it, and another instruction can change one later.
    bool stores(const Source &source, const Holder &holder, Term value)
    {
        for (const Effect &effect : model_.nodes[source.node].effects)
            if (effect.kind == Effect::Kind::store && effect.step == source.step &&
                effect.address == holder.slot && effect.value->bits >= value->bits &&
                t_.extract(effect.value, 0, value->bits) == value)
                return true;
        return false;
    }
    // For the value that a variable gets on a way from a node.
    std::vector<Outline::Source> list_sources_on_way(uint32_t number, uint32_t from, uint32_t at)
    {
        const Holder holder = holders_[number];
        std::vector<Outline::Source> result;
        // No register has a distance, only the whole address.
        const bool is_distance = holder.variable != none &&
                                 model_.nodes[holder.point.node].variables[holder.variable].kind ==
                                     Variable::Kind::distance;
        if (holder.kind == Outline::Variable::Kind::merged && !is_distance &&
            (holder.place || holder.slot))
            if (std::optional<Source> last = find_last_source(from, holder))
            {
                // The instruction can write a part of it, such as `al` of `eax`, or more.
                last->place = holder.place;
                if (holder.place || stores(*last, holder, find_value_on_way(holder, from, at)))
                    add_source(*last, result);
            }
        return result;
    }
    // The step in a node that calculates a value.
    uint32_t find_step(Term value, uint32_t node) const
    {
        if (const auto found = sources_.find(value); found != sources_.end())
            for (const Source &each : found->second)
                if (each.node == node)
                    return each.step;
        if (const auto found = readings_.find(value); found != readings_.end())
            for (const auto &[from, at] : found->second)
                if (from == node)
                    return model_.nodes[from].readings[at].step;
        return Step::none;
    }

    // Whether each way to its node gives the variable a value.
    static bool is_given_on_ways(const Holder &holder)
    {
        return holder.kind == Outline::Variable::Kind::merged ||
               holder.kind == Outline::Variable::Kind::rounds;
    }

    uint32_t add_holder(Holder holder)
    {
        const uint32_t number = uint32_t(holders_.size());
        holders_.push_back(std::move(holder));
        by_term_[holders_.back().term].push_back(number);
        if (is_given_on_ways(holders_.back()))
            given_on_ways_[holders_.back().point.node].push_back(number);
        return number;
    }

    // Registers and places in the frame that have different values on the ways to a node.
    void find_merged()
    {
        const std::vector<const Register *> registers = list_large_registers(*model_.code);
        size_t count = 0;
        for (uint32_t node : graph_.order())
        {
            t_.deadline.check();
            const ModelNode &here = model_.nodes[node];
            for (uint32_t at = 0; at < here.variables.size(); ++at)
            {
                const Variable &variable = here.variables[at];
                Holder holder;
                holder.kind = variable.kind == Variable::Kind::rounds
                                  ? Outline::Variable::Kind::rounds
                                  : Outline::Variable::Kind::merged;
                holder.term = variable.term;
                holder.point = start_of(node);
                holder.variable = at;
                holder.place = variable.address ? std::nullopt : variable.place;
                holder.slot = variable.address;
                add_holder(std::move(holder));
            }
            const std::vector<uint32_t> &before = graph_.before(node);
            if (before.size() < 2 || graph_.is_head(node) || graph_.is_ambiguous(node))
                continue;
            const auto add = [&](Term value, std::optional<Place> place, Term slot, uint32_t bits)
            {
                if (value->op == Op::number || value->op == Op::input ||
                    merged_.count(value) != 0 ||
                    std::all_of(before.begin(), before.end(),
                                [&](uint32_t from)
                                {
                                    const State &end = *model_.nodes[from].end;
                                    return place ? end.read(*place) == value
                                                 : model_.changes.has(end.memory, slot, value,
                                                                      ranges_at(from));
                                }))
                    return;
                Holder holder;
                holder.kind = Outline::Variable::Kind::merged;
                holder.term = value;
                holder.point = start_of(node);
                holder.place = place;
                holder.slot = slot;
                holder.bits = bits;
                merged_[value] = holder;
            };
            const State &first = *model_.nodes[before[0]].end;
            for (const Register *each : registers)
            {
                if (std::all_of(before.begin(), before.end(), [&](uint32_t from)
                                { return first.shares(each->place, *model_.nodes[from].end); }))
                    continue;
                for (uint32_t size = each->place.size; size != 0; size /= 2)
                    add(here.start->read({each->place.offset, size}),
                        Place{each->place.offset, size}, nullptr, size * 8);
            }
            if (std::all_of(before.begin(), before.end(), [&](uint32_t from)
                            { return model_.nodes[from].end->memory == first.memory; }))
                continue;
            for (const auto &[distance, size] : slots_)
            {
                if (++count > most_merged)
                    break;
                const Term address = t_.add(model_.stack, uint64_t(distance));
                add(load(here.start->memory, address, size * 8, node), std::nullopt, address,
                    size * 8);
            }
        }
    }

    Term load(Term memory, Term address, uint32_t bits, uint32_t node)
    {
        return model_.changes.load(memory, address, bits, ranges_at(node));
    }

    Term value_at_end(uint32_t node, const std::optional<Place> &place, Term slot, uint32_t bits)
    {
        const State &end = *model_.nodes[node].end;
        return place ? end.read(*place) : load(end.memory, slot, bits, node);
    }

    // Whether memory has a value at a point.
    bool has(const Point &point, Term address, Term value)
    {
        if (constants_.count({address, value}) != 0)
            return true;
        const auto place = std::tuple(value, address, point);
        if (const auto found = loads_.find(place); found != loads_.end())
            return found->second;
        const Term memory = memory_at(point);
        const bool has_it =
            (value->op == Op::load && value->of[0] == memory && value->of[1] == address) ||
            model_.changes.has(memory, address, value, ranges_at(point.node));
        return loads_[place] = has_it;
    }

    // How to write a term.

    // One of the variables that have the value of a term, or nothing.
    uint32_t find_holder(Term term, const Point &point) const
    {
        const auto found = by_term_.find(term);
        if (found != by_term_.end())
            for (uint32_t holder : found->second)
                if (dominates(holders_[holder].point, point))
                    return holder;
        return none;
    }

    Form form_of(Term term, const Point &point)
    {
        const Use use{term, point};
        if (const auto found = forms_.find(use); found != forms_.end())
            return found->second;
        const Form form = find_form(term, point);
        forms_.emplace(use, form);
        return form;
    }

    Form find_form(Term term, const Point &point)
    {
        if (term->op == Op::number || term->op == Op::address || term == model_.stack)
            return {Form::Kind::plain, none, nullptr};
        if (const uint32_t holder = find_holder(term, point); holder != none)
            return {Form::Kind::variable, holder, nullptr};
        if (term->op == Op::input)
            // When its place is not before this one, it is a part of a choice that nobody makes.
            return {Form::Kind::variable, add_or_find_input(term), nullptr};
        const bool is_load = term->op == Op::load;
        if (is_load && has(point, term->of[1], term))
        {
            if (!can_write(term->of[1], point, Need::inputs))
                if (const uint32_t holder = find_split(term, point, false); holder != none)
                    return {Form::Kind::variable, holder, nullptr};
            return {Form::Kind::load, none, term->of[1]};
        }
        // It has no other parts than the term itself, so it can be written wherever that can be.
        if (const Term shorter = shorten_(term); shorter != term)
            return {Form::Kind::other, none, shorter};
        const bool is_possible = !is_load && can_write(term, point, Need::all);
        // A choice that the way of execution has made already.
        if (term->op == Op::choose && term->bits != 1)
        {
            if (const auto found = merged_.find(term);
                found != merged_.end() && dominates(found->second.point, point))
                return {Form::Kind::variable, add_holder(found->second), nullptr};
            if (const uint32_t holder = find_split(term, point, is_possible); holder != none)
                return {Form::Kind::variable, holder, nullptr};
        }
        if (is_possible && cost_of(term) <= most_cost)
            return {};
        if (const auto found = merged_.find(term);
            found != merged_.end() && dominates(found->second.point, point))
            return {Form::Kind::variable, add_holder(found->second), nullptr};
        // What a step has loaded is often shorter than what the rules made of it.
        if (const auto found = readings_.find(term); found != readings_.end())
            for (const auto &[node, at] : found->second)
            {
                const Reading &reading = model_.nodes[node].readings[at];
                const Point there{node, reading.effects};
                const bool is_slot = model_.regions.locate(reading.address, 1).has_value();
                if (!dominates(there, point) || (!is_load && is_slot))
                    continue;
                if (has(point, reading.address, term))
                    return {Form::Kind::load, none, reading.address};
                if (has(there, reading.address, term))
                    return {Form::Kind::variable, hold(term, reading.address, there), nullptr};
            }
        if (is_load)
            if (const Term part = find_loaded_part(term, point))
                return {Form::Kind::other, none, part};
        // Each way to a node before this one has its own value, or the parts of it. For a load, that
        // can be memory or its address.
        if (term->op == Op::choose || (is_load && !(can_load_before(term, point) &&
                                                    can_write(term->of[1], point, Need::inputs))))
            if (const uint32_t holder = find_split(term, point, is_possible); holder != none)
                return {Form::Kind::variable, holder, nullptr};
        if (!is_load)
            return {};
        // Anywhere on the way from the start.
        for (Point at = point;;)
        {
            if (can_write(term, at, Need::early))
                return {Form::Kind::variable, hold(term, term->of[1], at), nullptr};
            if (at.at != 0)
                --at.at;
            else if (const uint32_t dominator = graph_.dominator(at.node); dominator != none)
                at = end_of(dominator);
            else
                break;
        }
        // All of memory as it was, or a part of a state that is nowhere as a whole.
        if (options_.has_older_memory || term->of[0]->op != Op::store)
            if (const std::optional<Point> origin = find_origin(term, point))
                return {Form::Kind::load, hold_memory(memory_at(*origin), *origin), term->of[1]};
        if (term->of[0]->op == Op::memory)
            return {Form::Kind::load, hold_memory(term->of[0], versions().at(term->of[0])[0]),
                    term->of[1]};
        return {Form::Kind::other, none, take_apart(term)};
    }

    // A load as a part of a larger value that a step before a point has loaded from there. The
    // rules would make the same load of it again.
    Term find_loaded_part(Term load, const Point &point)
    {
        const auto found = loaded_from_.find(load->of[0]);
        if (found == loaded_from_.end())
            return nullptr;
        for (const auto &[whole, there] : found->second)
        {
            if (whole->bits <= load->bits || whole->bits > 64 || !dominates(there, point))
                continue;
            const Term from = t_.subtract(load->of[1], whole->of[1]);
            if (from->op == Op::number && from->value <= (whole->bits - load->bits) / 8u)
                return t_.keep(Op::extract, load->bits, {whole}, from->value * 8);
        }
        return nullptr;
    }

    // A load from memory as it was before the last store or the last choice.
    Term take_apart(Term load)
    {
        const Term memory = load->of[0], address = load->of[1];
        if (memory->op == Op::choose)
            return t_.choose(memory->of[0], t_.load(memory->of[1], address, load->bits),
                             t_.load(memory->of[2], address, load->bits));
        if (memory->op != Op::store)
            throw std::logic_error("there is no place for a state of memory");
        // Byte by byte, because the places can overlap.
        const Term value = memory->of[2];
        Term all = nullptr;
        for (uint32_t at = 0; at < load->bits / 8u; ++at)
        {
            const Term place = t_.add(address, at), from = t_.subtract(place, memory->of[1]);
            Term byte = t_.load(memory->of[0], place, 8);
            for (uint32_t each = 0; each < value->bits / 8u; ++each)
                byte = t_.choose(t_.equal(from, t_.number(from->bits, each)),
                                 t_.extract(value, each * 8, 8), byte);
            all = all ? t_.join(byte, all) : byte;
        }
        return all;
    }

    // Whether execution can have been at one point before it comes to another one, without the
    // start of a new round between them.
    bool can_follow(const Point &first, const Point &then)
    {
        if (first.node == then.node)
            return first.at <= then.at;
        std::vector<bool> &reached = reached_[first.node];
        if (reached.empty())
        {
            reached.resize(model_.nodes.size());
            std::vector<uint32_t> open{first.node};
            while (!open.empty())
            {
                const uint32_t node = open.back();
                open.pop_back();
                for (uint32_t next : graph_.next(node))
                    if (!reached[next] && !graph_.goes_back(node, next))
                    {
                        reached[next] = true;
                        open.push_back(next);
                    }
            }
        }
        return reached[then.node];
    }
    // Whether something can get its value at `point` when execution comes to the end of a node
    // and goes on to another one: before that, or afterwards.
    bool can_get(const Point &point, uint32_t from, uint32_t to)
    {
        return can_follow(point, end_of(from)) || can_follow(start_of(to), point);
    }
    bool can_have_input(Term input, uint32_t from, uint32_t to)
    {
        return find_holder(input, end_of(from)) != none || model_.defined_in.count(input) == 0 ||
               can_get(holders_[add_or_find_input(input)].point, from, to);
    }
    bool can_get_any(const std::vector<Point> &points, uint32_t from, uint32_t to)
    {
        return std::any_of(points.begin(), points.end(),
                           [&](const Point &each) { return can_get(each, from, to); });
    }

    // A term with the same value when execution goes from one node to another one. What never
    // gets a value then can be any number, because it decides about nothing, and it becomes 0.
    Term settle(Term root, uint32_t from, uint32_t to)
    {
        const Point point = end_of(from);
        if (can_write(root, point, Need::inputs) || !is_short(root))
            return root;
        std::unordered_map<Term, Term> &known = settled_[{from, to}];
        if (const auto found = known.find(root); found != known.end())
            return found->second;
        std::vector<Term> open{root};
        size_t left = most_settled;
        while (!open.empty())
        {
            const Term term = open.back();
            if (known.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            if (left-- == 0)
                return root;
            if (term->op == Op::input && term != model_.stack && !can_have_input(term, from, to))
            {
                known[term] = t_.number(Number(term->bits));
                continue;
            }
            if (term->op == Op::load && !can_get_any(origins_of(term), from, to) &&
                !has(point, term->of[1], term) && find_holder(term, point) == none)
            {
                known[term] = t_.number(Number(term->bits));
                continue;
            }
            const size_t count = open.size();
            std::vector<Term> of;
            for (Term operand : term->of)
                if (operand->bits == 0)
                    of.push_back(operand);
                else if (const auto found = known.find(operand); found != known.end())
                    of.push_back(found->second);
                else
                    open.push_back(operand);
            if (open.size() != count)
                continue;
            known[term] =
                of == term->of ? term : t_.make(term->op, term->bits, std::move(of), term->value);
            open.pop_back();
        }
        return known.at(root);
    }

    // Whether memory has had the value before, on every way to a point.
    bool can_load_before(Term term, const Point &point)
    {
        return find_origin(term, point).has_value();
    }

    // A variable that gets what is left of a term on each way to a node.
    uint32_t find_split(Term term, const Point &point, bool is_possible)
    {
        const uint32_t node = find_meeting(term, point, is_possible);
        if (node == none)
            return none;
        Holder holder;
        holder.kind = Outline::Variable::Kind::merged;
        holder.term = term;
        holder.point = start_of(node);
        holder.is_narrowed = true;
        return add_holder(std::move(holder));
    }
    // The last node before a point where a term can be split.
    uint32_t find_meeting(Term term, const Point &point, bool is_possible)
    {
        uint32_t node = point.node;
        while (node != none && (graph_.before(node).size() < 2 || graph_.is_ambiguous(node) ||
                                !can_split(term, node, is_possible)))
            node = graph_.dominator(node);
        return node;
    }
    // Whether each way to a node has something to write, and something shorter when the term can
    // be written as a whole.
    bool can_split(Term term, uint32_t node, bool is_possible)
    {
        std::optional<bool> &result = splits_[is_possible][{term, start_of(node)}];
        if (result)
            return *result;
        result = false;
        std::vector<std::pair<uint32_t, uint32_t>> ways = list_ways_to(node);
        if (graph_.is_head(node))
        {
            // Everything in the term has its value before the loop then, so each round has the
            // same one. Only the ways into the loop differ.
            ways.erase(std::remove_if(ways.begin(), ways.end(),
                                      [&](const std::pair<uint32_t, uint32_t> &way)
                                      { return graph_.goes_back(way.first, node); }),
                       ways.end());
            if (ways.size() < 2 || is_possible)
                return false;
        }
        if ((is_possible && cost_of(term) > most_split) || ways.size() > most_ways ||
            split_depth_ == options_.most_splits)
            return false;
        ++split_depth_;
        // What memory has had on one of the ways to the end of a way is split there again.
        const Need need = term->op == Op::load ? Need::inputs : Need::all;
        result = std::all_of(ways.begin(), ways.end(),
                             [&](const std::pair<uint32_t, uint32_t> &way)
                             {
                                 const Point end = end_of(way.first);
                                 const Term left =
                                     settle(narrow(term, way.first, way.second), way.first, node);
                                 if (left == term)
                                     return !is_possible && can_write(term, end, need);
                                 return can_write(left, end, Need::inputs) &&
                                        (!is_possible || cost_of(left) < cost_of(term));
                             });
        --split_depth_;
        return *result;
    }
    bool is_short(Term term)
    {
        const auto [found, is_new] = short_.try_emplace(term, false);
        // One with a long part is long, too.
        if (is_new && std::none_of(term->of.begin(), term->of.end(),
                                   [&](Term operand)
                                   {
                                       const auto part = short_.find(operand);
                                       return part != short_.end() && !part->second;
                                   }))
            found->second = has_few_parts(term);
        return found->second;
    }
    bool has_few_parts(Term root)
    {
        ++counted_;
        size_t count = 0;
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (term->number >= counted_at_.size())
                counted_at_.resize(size_t(term->number) * 2 + 1);
            if (std::exchange(counted_at_[term->number], counted_) == counted_)
                continue;
            if (++count > most_narrowed)
                return false;
            open.insert(open.end(), term->of.begin(), term->of.end());
        }
        return true;
    }

    // Where each state of memory begins.
    const std::unordered_map<Term, std::vector<Point>> &versions()
    {
        if (!versions_.empty())
            return versions_;
        const auto add = [&](Term memory, const Point &point)
        {
            std::vector<Point> &points = versions_[memory];
            const bool is_first = points.empty();
            if (std::none_of(points.begin(), points.end(),
                             [&](const Point &each) { return dominates(each, point); }))
                points.push_back(point);
            return is_first;
        };
        // A loop, or a call, has a new memory with the values of variables on top of it. They
        // are in the memory below, too.
        const auto add_all = [&](Term memory, const Point &point)
        {
            while (add(memory, point) && memory->op == Op::store)
                memory = memory->of[0];
        };
        for (uint32_t node : graph_.order())
        {
            const ModelNode &here = model_.nodes[node];
            if (graph_.is_head(node) || graph_.is_ambiguous(node))
                add_all(here.start->memory, start_of(node));
            else
                add(here.start->memory, start_of(node));
            for (uint32_t at = 0; at < here.effects.size(); ++at)
                if (const Point after{node, at + 1}; here.effects[at].kind == Effect::Kind::call)
                    add_all(here.effects[at].after, after);
                else
                    add(here.effects[at].after, after);
        }
        find_parts();
        return versions_;
    }

    // The rules leave out a store that a later one covers. Then the states between them, without
    // that store, are parts of the new state although memory has never had them.
    //
    // All of memory has the value of a load from a part, too, as soon as the part is there. The
    // rules come to a part only when all stores after it are at other places. Where that is not
    // so, nothing depends on the load. The same holds for the part of a choice.
    void find_parts()
    {
        // The states that others consist of, as long as there are not too many.
        const auto list_parts = [](std::vector<Term> open)
        {
            std::unordered_set<Term> parts;
            while (!open.empty() && parts.size() < most_parts)
            {
                const Term memory = open.back();
                open.pop_back();
                if (memory->bits == 0 && parts.insert(memory).second)
                    open.insert(open.end(), memory->of.begin(), memory->of.end());
            }
            return parts;
        };
        const auto add =
            [&](const Point &point, std::vector<Term> open, const std::vector<Term> &before)
        {
            std::optional<std::unordered_set<Term>> known;
            while (!open.empty())
            {
                const Term part = open.back();
                open.pop_back();
                if (part->bits != 0 ||
                    std::find(before.begin(), before.end(), part) != before.end())
                    continue;
                std::vector<Point> &points = versions_[part];
                if (find_before(points, point))
                    continue;
                // It has its place already when it was a part before. One more does no harm.
                if (!known)
                    known = list_parts(before);
                if (known->count(part) != 0)
                    continue;
                points.push_back(point);
                open.insert(open.end(), part->of.begin(), part->of.end());
            }
        };
        for (uint32_t node : graph_.order())
        {
            std::vector<Term> before;
            for (uint32_t from : graph_.before(node))
                if (!graph_.goes_back(from, node))
                    before.push_back(model_.nodes[from].end->memory);
            const Term start = memory_at(start_of(node));
            add(start_of(node), start->of, before);
            // What a loop does not change is still there. When there are several ways into the
            // loop, no other point has that state.
            if (graph_.is_head(node) || graph_.is_ambiguous(node))
            {
                Term memory = start;
                while (memory->op == Op::store)
                    memory = memory->of[0];
                if (const Change *change = model_.changes.find(memory))
                    add(start_of(node), {change->before}, before);
            }
            for (uint32_t at = 0; at < model_.nodes[node].effects.size(); ++at)
                add({node, at + 1}, memory_at({node, at + 1})->of, {memory_at({node, at})});
        }
    }

    std::optional<Point> find_before(const std::vector<Point> &points, const Point &point) const
    {
        const auto found = std::find_if(points.begin(), points.end(),
                                        [&](const Point &each) { return dominates(each, point); });
        return found == points.end() ? std::nullopt : std::optional(*found);
    }
    // Where memory has had the value of a load, on every way to a point.
    std::optional<Point> find_origin(Term load, const Point &point)
    {
        return find_before(origins_of(load), point);
    }
    const std::vector<Point> &origins_of(Term load)
    {
        const auto found = versions().find(load->of[0]);
        if (found == versions().end() || found->second.empty())
            throw std::logic_error("there is no place for a state of memory");
        return found->second;
    }

    // A variable with all of memory as it is at a point.
    uint32_t hold_memory(Term memory, const Point &point)
    {
        if (const uint32_t found = find_holder(memory, point); found != none)
            return found;
        ++result_.older_memories;
        Holder holder;
        holder.term = memory;
        holder.point = point;
        return add_holder(std::move(holder));
    }

    uint32_t hold(Term term, Term address, const Point &point)
    {
        Holder holder;
        holder.term = term;
        holder.address = address;
        holder.point = point;
        return add_holder(std::move(holder));
    }

    // An input that nothing else has defined: a register at the start, or something that is
    // defined with its node.
    uint32_t add_input(Term term)
    {
        Holder holder;
        holder.term = term;
        const auto found = model_.defined_in.find(term);
        if (found == model_.defined_in.end())
        {
            holder.kind = Outline::Variable::Kind::parameter;
            holder.point = start_of(graph_.order()[0]);
            for (const Register *each : list_large_registers(*model_.code))
                if (model_.inputs.read(each->place) == term)
                    holder.place = each->place;
        }
        else
        {
            holder.kind = Outline::Variable::Kind::result;
            holder.point = start_of(found->second);
            const std::vector<Effect> &effects = model_.nodes[found->second].effects;
            for (uint32_t at = 0; at < effects.size(); ++at)
                for (const auto &[place, result] : effects[at].results)
                    if (result == term)
                    {
                        holder.point.at = at + 1;
                        holder.place = place;
                    }
        }
        return add_holder(std::move(holder));
    }

    enum class Need : uint8_t
    {
        // Inputs have a value. Memory can have changed since, and a part behind a condition
        // that does not hold is of no interest, unless it gets its value only later.
        inputs,
        // Everything has its value now.
        all,
        // The same when nothing has used the term there. Then it must not load what the
        // function loads only under a condition.
        early
    };

    enum class Value : uint8_t
    {
        // It is not there yet, or not any more.
        no,
        // Only on some of the ways to the point. On the others, nothing depends on it, so that a
        // condition can stand before it.
        sometimes,
        yes
    };

    // Whether a term has its value at a point.
    bool can_write(Term root, const Point &point, Need need)
    {
        const bool is_early = need == Need::early, has_old = need == Need::inputs;
        auto &known = possible_[size_t(need)];
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            if (known.count({term, point}) != 0)
            {
                open.pop_back();
                continue;
            }
            std::optional<Value> result;
            const size_t count = open.size();
            if (term->op == Op::number || term->op == Op::address || term == model_.stack ||
                find_holder(term, point) != none)
                result = Value::yes;
            else if (term->op == Op::input)
                result = model_.defined_in.count(term) == 0
                             ? Value::yes
                             : value_from({holders_[add_or_find_input(term)].point}, point);
            else if (term->op == Op::load && has_old)
            {
                Value found = Value::no;
                const bool has_memory =
                    has(point, term->of[1], term) || can_load_before(term, point);
                if (has_memory)
                {
                    const auto address = known.find({term->of[1], point});
                    if (address == known.end())
                    {
                        open.push_back(term->of[1]);
                        continue;
                    }
                    found = address->second;
                }
                if (found != Value::yes && find_meeting(term, point, false) != none)
                    found = Value::yes;
                else if (!has_memory)
                    found = value_from(origins_of(term), point);
                result = found;
            }
            else if (term->op == Op::load && !has_old &&
                     (!has(point, term->of[1], term) ||
                      (is_early && !is_loaded_anyway(term->of[1], point))))
                result = Value::no;
            else
            {
                std::vector<Value> of;
                for (Term operand : term->of)
                    if (operand->bits == 0)
                        continue;
                    else if (const auto found = known.find({operand, point}); found == known.end())
                        open.push_back(operand);
                    else
                        of.push_back(found->second);
                const Value least =
                    of.empty() ? Value::yes : *std::min_element(of.begin(), of.end());
                if (least == Value::no)
                    result = Value::no;
                else if (open.size() == count)
                    result = term->op == Op::choose && of[0] == Value::yes ? std::max(of[1], of[2])
                                                                           : least;
            }
            if (!result)
                continue;
            open.resize(count - 1);
            known[{term, point}] = result == Value::sometimes && !has_old ? Value::no : *result;
        }
        return known.at({root, point}) == Value::yes;
    }
    // Whether something has its value at a point when it gets that at one of some others.
    Value value_from(const std::vector<Point> &points, const Point &point)
    {
        const auto is_any = [&](const auto &test)
        { return std::any_of(points.begin(), points.end(), test); };
        if (is_any([&](const Point &each) { return dominates(each, point); }))
            return Value::yes;
        return is_any([&](const Point &each) { return can_follow(each, point); }) &&
                       !is_any([&](const Point &each) { return can_follow(point, each); })
                   ? Value::sometimes
                   : Value::no;
    }

    // Whether a load at a point cannot be the first one that fails: memory is there in any case,
    // or the function loads from there before, or later on every way.
    bool is_loaded_anyway(Term address, const Point &point)
    {
        if (model_.regions.locate(address, 1) || address->op == Op::address ||
            (address->op == Op::add && address->of.size() == 2 &&
             address->of[0]->op == Op::address && address->of[1]->op == Op::number))
            return true;
        const auto found = loaded_at_.find(address);
        return found != loaded_at_.end() &&
               std::any_of(found->second.begin(), found->second.end(),
                           [&](const Point &each)
                           {
                               return dominates(each, point) ||
                                      (each.node == point.node && point.at <= each.at) ||
                                      deciders_.always_follows(point.node, each.node);
                           });
    }
    uint32_t add_or_find_input(Term term)
    {
        const auto found = by_term_.find(term);
        return found != by_term_.end() ? found->second[0] : add_input(term);
    }

    // What is needed.

    // The lowest address in the frame that others can have, as the distance to its end.
    void find_shown_part_of_frame()
    {
        const auto show = [&](Term value)
        {
            if (!value || value->bits < model_.stack->bits || value->op == Op::number ||
                model_.regions.find_origins(value).count(model_.stack) == 0)
                return;
            const std::optional<Location> found = model_.regions.locate(value, 1);
            int64_t &from = result_.shown_from;
            from = std::min(from,
                            found && !found->distance.is_all() && int64_t(found->distance.start) < 0
                                ? int64_t(found->distance.start)
                                : std::numeric_limits<int64_t>::min());
        };
        for (uint32_t node : graph_.order())
            for (const Effect &effect : model_.nodes[node].effects)
                if (effect.kind == Effect::Kind::call)
                {
                    std::for_each(effect.arguments.begin(), effect.arguments.end(), show);
                    for (const auto *values : {&effect.more, &effect.others})
                        for (const auto &[place, value] : *values)
                            show(value);
                }
                else if (!is_own(effect))
                    show(effect.value);
    }

    std::optional<Location> find_slot(Term address, uint32_t size)
    {
        std::optional<Location> found = model_.regions.locate(address, size);
        if (found && found->object != model_.stack)
            found.reset();
        return found;
    }
    // Whether a store is to the frame.
    bool is_own(const Effect &effect)
    {
        const std::optional<Location> found = find_slot(effect.address, effect.value->bits / 8u);
        return found && found->is_inside;
    }

    // Whether another function can read what a store to the frame has left.
    bool is_shown(const Effect &effect)
    {
        if (result_.shown_from == std::numeric_limits<int64_t>::max())
            return false;
        const uint32_t size = effect.value->bits / 8u;
        const std::optional<Location> found = find_slot(effect.address, size);
        return !found || found->distance.is_all() ||
               (int64_t(found->distance.last()) + int64_t(size) > result_.shown_from &&
                result_.saved.count(int64_t(found->distance.start)) == 0);
    }

    // What a function keeps for its caller is of no interest to others. Nothing else can use
    // the place.
    void find_saved()
    {
        std::vector<std::pair<Range, uint32_t>> places;
        for (uint32_t node : graph_.order())
            for (const Effect &effect : model_.nodes[node].effects)
            {
                if (effect.kind != Effect::Kind::store || !is_own(effect))
                    continue;
                const uint32_t size = effect.value->bits / 8u;
                const Range distance = find_slot(effect.address, size)->distance;
                places.emplace_back(distance, size);
                for (const Place &place : signature_.saved)
                    if (distance.length == 0 && model_.inputs.read(place) == effect.value)
                        result_.saved.emplace(int64_t(distance.start), place);
            }
        for (auto at = result_.saved.begin(); at != result_.saved.end();)
        {
            size_t count = 0;
            for (const auto &[distance, size] : places)
                count += can_overlap(distance, size, Range::one(64, uint64_t(at->first)),
                                     at->second.size);
            at = count == 1 ? std::next(at) : result_.saved.erase(at);
        }
    }

    // Whether two places in the frame can have a byte in common.
    static bool can_overlap(const Range &a, uint32_t size_a, const Range &b, uint32_t size_b)
    {
        // One can begin where the other one ends, or later, or the other way round.
        const Range between = add(a, multiply(b, ~uint64_t(0)));
        return !between.is_within(size_b, (0 - uint64_t(size_a)) & mask_of(between.bits));
    }

    // Whether an expression can read what a store to the frame has left.
    bool is_read(const Effect &effect)
    {
        const uint32_t size = effect.value->bits / 8u;
        const std::optional<Location> own = find_slot(effect.address, size);
        // In another round of a loop, the store is at another place.
        const bool has_range = own && own->is_inside && !own->distance.is_all();
        const Term start = has_range ? t_.add(model_.stack, own->distance.start) : effect.address;
        const uint32_t reached = has_range ? uint32_t(own->distance.length) + size : size;
        return std::any_of(
            read_places_.begin(), read_places_.end(),
            [&](const std::pair<Term, uint32_t> &place)
            {
                const std::optional<Location> other = find_slot(place.first, place.second);
                if (!own || !other)
                    return !model_.regions.are_apart(place.first, place.second, start, reached);
                return can_overlap(own->distance, size, other->distance, place.second);
            });
    }

    void need(Term term, const Point &point)
    {
        if (term)
            open_.push_back({term, point});
    }
    void need_node(uint32_t node) { decide(deciders_.of_node(node)); }
    void decide(const std::vector<uint32_t> &nodes)
    {
        for (uint32_t node : nodes)
            if (!is_decided_[node])
            {
                is_decided_[node] = true;
                for (const ModelEdge &edge : model_.nodes[node].edges)
                    need(edge.condition, end_of(node));
                if (model_.nodes[node].leave != ModelNode::Leave::no)
                    need(model_.nodes[node].leave_condition, end_of(node));
                need_node(node);
            }
    }

    // Whether an address in the frame is in a value for sure, or on some ways. What an earlier
    // call has left in a register can be one, too, but it can be anything else.
    bool has_own_address(Term value)
    {
        const auto [known, is_new] = own_addresses_.emplace(value, false);
        if (!is_new)
            return known->second;
        std::unordered_set<Term> seen;
        std::vector<Term> open{value};
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (!seen.insert(term).second ||
                model_.regions.find_origins(term).count(model_.stack) == 0)
                continue;
            if (term == model_.stack)
                return own_addresses_[value] = true;
            if (term->op == Op::input)
            {
                if (const auto found = by_term_.find(term); found != by_term_.end())
                    for (uint32_t number : found->second)
                        if (const Holder &holder = holders_[number]; holder.variable != none)
                            for (const auto &[from, at] : list_ways_to(holder.point.node))
                                open.push_back(
                                    model_.nodes[from].edges[at].values.at(holder.variable));
            }
            else if (term->op != Op::load)
                open.insert(open.end(), term->of.begin(), term->of.end());
        }
        return false;
    }

    void need_effect(uint32_t node, uint32_t at)
    {
        if (!needed_effects_[node].insert(at).second)
            return;
        const Effect &effect = model_.nodes[node].effects[at];
        const Point point{node, at};
        need(effect.address, point);
        need(effect.value, point);
        need(effect.target, point);
        for (Term argument : effect.arguments)
            need(argument, point);
        for (size_t count = count_passed(effect.more); count-- != 0;)
            need(narrow_parameter(effect.more[count]), point);
        for (const auto &[place, value] : effect.others)
            if (has_own_address(value))
                need(value, point);
        need_node(node);
    }

    // The ways to a node, with their places in `ModelNode::edges`.
    const std::vector<std::pair<uint32_t, uint32_t>> &list_ways_to(uint32_t node) const
    {
        return ways_to_[node];
    }
    void find_ways()
    {
        ways_to_.resize(model_.nodes.size());
        for (uint32_t node : graph_.order())
            for (uint32_t at = 0; at < model_.nodes[node].edges.size(); ++at)
                ways_to_[model_.nodes[node].edges[at].target].emplace_back(node, at);
    }
    // What a variable gets. That stays the same when there are more variables later.
    Term value_on_way(uint32_t number, uint32_t from, uint32_t at)
    {
        const auto place = std::tuple(number, from, at);
        if (const auto found = values_on_ways_.find(place); found != values_on_ways_.end())
            return found->second;
        const Holder holder = holders_[number];
        Term value = find_value_on_way(holder, from, at);
        if (holder.kind != Outline::Variable::Kind::rounds && !keeps_value(holder, from))
            value = settle(narrow(value, from, at), from, holder.point.node);
        return values_on_ways_[place] = value;
    }
    // As the instructions have calculated it.
    Term find_value_on_way(const Holder &holder, uint32_t from, uint32_t at)
    {
        return holder.is_narrowed ? holder.term
               : holder.variable != none
                   ? model_.nodes[from].edges[at].values.at(holder.variable)
                   : value_at_end(from, holder.place, holder.slot, holder.bits);
    }
    // Whether a variable that a loop does not change comes to the next round of it.
    bool keeps_value(const Holder &holder, uint32_t from) const
    {
        return holder.is_narrowed && graph_.goes_back(from, holder.point.node);
    }

    void need_holder(uint32_t number)
    {
        if (holders_[number].is_needed)
            return;
        holders_[number].is_needed = true;
        // Others can be added meanwhile.
        const Holder holder = holders_[number];
        switch (holder.kind)
        {
        case Outline::Variable::Kind::parameter:
            break;
        case Outline::Variable::Kind::merged:
        case Outline::Variable::Kind::rounds:
            for (const auto &[from, at] : list_ways_to(holder.point.node))
            {
                if (!keeps_value(holder, from))
                    decide(deciders_.of_way(from, at));
                need(value_on_way(number, from, at), end_of(from));
            }
            break;
        case Outline::Variable::Kind::held:
            if (holder.address)
                read_places_.insert({holder.address, holder.term->bits / 8u});
            need(holder.address, holder.point);
            need_node(holder.point.node);
            break;
        case Outline::Variable::Kind::result:
            if (holder.reading != none)
                for (Term operand : model_.nodes[holder.point.node].readings[holder.reading].of)
                    need(operand, holder.point);
            need_node(holder.point.node);
            break;
        }
    }

    // What a term is made of when it is written at a point.
    std::vector<Term> parts_of(Term term, const Form &form) const
    {
        if (form.kind == Form::Kind::load || form.kind == Form::Kind::other)
            return {form.term};
        std::vector<Term> parts;
        if (form.kind == Form::Kind::operation)
            for (Term operand : term->of)
                if (operand->bits != 0)
                    parts.push_back(operand);
        return parts;
    }

    void work()
    {
        while (!open_.empty())
        {
            const Use use = open_.back();
            open_.pop_back();
            if (!seen_.insert(use).second)
                continue;
            t_.deadline.check();
            const Form form = form_of(use.term, use.point);
            if (form.holder != none)
                need_holder(form.holder);
            if (form.kind == Form::Kind::load)
                read_places_.insert({form.term, use.term->bits / 8u});
            for (Term part : parts_of(use.term, form))
                need(part, use.point);
        }
    }

    void find_needs()
    {
        for (uint32_t node : graph_.order())
        {
            t_.deadline.check();
            const ModelNode &here = model_.nodes[node];
            for (uint32_t at = 0; at < here.effects.size(); ++at)
                if (const Effect &effect = here.effects[at];
                    effect.kind == Effect::Kind::call || !is_own(effect) || is_shown(effect))
                    need_effect(node, at);
            if (here.leave != ModelNode::Leave::no)
            {
                for (const auto &[place, value] : list_results(here).values)
                    need(value, end_of(node));
                if (here.leave == ModelNode::Leave::jumps)
                    need(here.leave_target, end_of(node));
                decide(deciders_.of_way(node, Ways::Way::leaves));
            }
            else if (here.edges.empty())
                need_node(node);
            // A loop that does nothing can still go on without an end.
            if (graph_.is_head(node) && !has_limit(here))
            {
                const std::vector<uint32_t> loop = graph_.list_loop(node);
                for (uint32_t each : loop)
                {
                    const std::vector<ModelEdge> &edges = model_.nodes[each].edges;
                    if (std::any_of(edges.begin(), edges.end(),
                                    [&](const ModelEdge &edge)
                                    {
                                        return std::find(loop.begin(), loop.end(), edge.target) ==
                                               loop.end();
                                    }))
                        decide({each});
                }
                need_node(node);
            }
        }
        decide(deciders_.endless());
        find_more_needs();
    }

    void find_more_needs()
    {
        for (bool has_more = true; has_more;)
        {
            work();
            has_more = false;
            for (uint32_t node : graph_.order())
                for (uint32_t at = 0; at < model_.nodes[node].effects.size(); ++at)
                    if (const Effect &effect = model_.nodes[node].effects[at];
                        effect.kind == Effect::Kind::store &&
                        needed_effects_[node].count(at) == 0 && is_read(effect))
                    {
                        need_effect(node, at);
                        has_more = true;
                    }
        }
    }

    // Whether the number of rounds is limited.
    static bool has_limit(const ModelNode &node)
    {
        return std::any_of(
            node.variables.begin(), node.variables.end(), [](const Variable &each)
            { return each.kind == Variable::Kind::rounds && each.term->zeros != 0; });
    }

    // As in `Outline::Way`.
    struct Results
    {
        std::vector<std::pair<Place, Term>> values;
        size_t count = 0;
        bool has_more = false;
    };
    // What the caller gets when the function ends in a node, or the next function.
    Results list_results(const ModelNode &node)
    {
        Results results;
        const bool jumps = node.leave == ModelNode::Leave::jumps;
        for (const Place &place : jumps ? signature_.passed : signature_.results)
            results.values.emplace_back(place, node.end->read(place));
        results.count = jumps ? count_passed(results.values) : results.values.size();
        results.has_more = results.count < results.values.size();
        results.values.resize(results.count);
        for (auto &each : results.values)
            if (jumps)
                each.second = narrow_parameter(each);
        for (const Place &place : signature_.saved)
            if (const Term value = node.end->read(place); value != model_.start.read(place))
                results.values.emplace_back(place, value);
        return results;
    }

    // Arguments of a function without a type.

    // How many of them there are up to the last one that this function has given a value.
    size_t count_passed(const std::vector<std::pair<Place, Term>> &values)
    {
        size_t count = values.size();
        while (count != 0 && is_left(values[count - 1].first, values[count - 1].second))
            --count;
        return count;
    }

    // A parameter from the database that is still in its register is written as such, although
    // the register can have more bits. Nothing is missing from a number.
    Term narrow_parameter(const std::pair<Place, Term> &argument)
    {
        const auto &[place, value] = argument;
        if (value->op != Op::number && value == model_.start.read(place))
            for (const Signature::Parameter &each : signature_.parameters)
                if (!each.is_guess && each.place && each.place->offset == place.offset &&
                    each.place->size < place.size)
                    return t_.extract(value, 0, each.place->size * 8);
        return value;
    }

    // Whether a register still has what the caller or another function has left there. That
    // does not count for parameters from the database.
    bool is_left(Place place, Term value)
    {
        const auto [found, is_new] = is_left_.try_emplace({place.offset, value}, false);
        if (!is_new)
            return found->second;
        const auto is_given = [&](const Signature::Parameter &each)
        { return !each.is_guess && each.place && each.place->overlaps(place); };
        const Term at_start =
            std::any_of(signature_.parameters.begin(), signature_.parameters.end(), is_given)
                ? nullptr
                : model_.start.read(place);
        // The part of a larger place, or nothing when it is not there.
        const auto part_of = [&](const Place &from, Term all) -> Term
        {
            return from.contains(place)
                       ? t_.extract(all, (place.offset - from.offset) * 8, place.size * 8)
                       : nullptr;
        };
        std::vector<Term> open{value};
        std::set<Term, IsOlder> seen{value};
        const auto add = [&](Term term)
        {
            if (seen.insert(term).second)
                open.push_back(term);
        };
        while (!open.empty())
        {
            const Term next = open.back();
            open.pop_back();
            if (next == at_start)
                continue;
            if (seen.size() > most_left)
                return false;
            if (next->op == Op::choose)
            {
                add(next->of[1]);
                add(next->of[2]);
                continue;
            }
            const Term input = next->op == Op::extract ? next->of[0] : next;
            const auto defined = model_.defined_in.find(input);
            if (defined == model_.defined_in.end())
                return false;
            const ModelNode &node = model_.nodes[defined->second];
            const auto is_spoiled = [&](const Effect &effect)
            {
                return effect.kind == Effect::Kind::call &&
                       std::none_of(effect.call->results.begin(), effect.call->results.end(),
                                    [&](const Place &each) { return each.overlaps(place); }) &&
                       std::any_of(
                           effect.results.begin(), effect.results.end(), [&](const auto &each)
                           { return each.second == input && part_of(each.first, input) == next; });
            };
            if (std::any_of(node.effects.begin(), node.effects.end(), is_spoiled))
                continue;
            const auto variable =
                std::find_if(node.variables.begin(), node.variables.end(),
                             [&](const Variable &each) { return each.term == input; });
            if (variable == node.variables.end() || variable->kind != Variable::Kind::value ||
                !variable->place || variable->address || part_of(*variable->place, input) != next)
                return false;
            const size_t number = size_t(variable - node.variables.begin());
            for (const auto &[from, at] : list_ways_to(defined->second))
                add(part_of(*variable->place, model_.nodes[from].edges[at].values[number]));
        }
        return is_left_[{place.offset, value}] = true;
    }

    // Values that are used several times.

    // The last point that is before both.
    Point meet(const Point &a, const Point &b) const
    {
        if (a.node == b.node)
            return std::min(a, b);
        if (graph_.dominates(a.node, b.node))
            return a;
        if (graph_.dominates(b.node, a.node))
            return b;
        uint32_t at = graph_.dominator(a.node);
        while (!graph_.dominates(at, b.node))
            at = graph_.dominator(at);
        return end_of(at);
    }

    // Where a term is written, and for what.
    using Users = std::map<Point, std::set<const void *>>;

    void share()
    {
        for (bool has_more = true; has_more;)
        {
            for_each_root([&](Term term, const Point &point, const void *user)
                          { use(term, user, point); });
            has_more = !shared_.empty();
            // A part can get a new user after its turn.
            while (!shared_.empty())
                for (Term term : sort_shared())
                    if (shared_.erase(term) != 0)
                    {
                        t_.deadline.check();
                        share(term);
                    }
            // A variable that is needed now has values of its own.
            find_more_needs();
        }
    }
    void use(Term term, const void *user, const Point &point)
    {
        if (term && users_[term][point].insert(user).second)
        {
            left_[term][point].insert(user);
            shared_.insert(term);
        }
    }

    // The terms in `shared_` and all that they are made of, each one before its parts.
    std::vector<Term> sort_shared()
    {
        std::unordered_map<Term, std::vector<Term>> parts;
        std::unordered_set<Use, HashUse> seen;
        std::vector<Use> open;
        std::vector<Term> roots(shared_.begin(), shared_.end());
        std::sort(roots.begin(), roots.end(), IsOlder());
        for (Term term : roots)
            for (const auto &[point, user] : left_.at(term))
                open.push_back({term, point});
        while (!open.empty())
        {
            const Use use = open.back();
            open.pop_back();
            if (!seen.insert(use).second)
                continue;
            t_.deadline.check();
            std::vector<Term> &all = parts[use.term];
            for (Term part : parts_of(use.term, form_of(use.term, use.point)))
            {
                all.push_back(part);
                open.push_back({part, use.point});
            }
        }
        // The parts come first at the end of this.
        std::vector<Term> order;
        std::unordered_map<Term, size_t> next;
        std::vector<Term> path;
        for (Term root : roots)
        {
            if (next.emplace(root, 0).second)
                path.push_back(root);
            while (!path.empty())
            {
                const Term term = path.back();
                const std::vector<Term> &all = parts.at(term);
                size_t &at = next.at(term);
                if (at == all.size())
                {
                    order.push_back(term);
                    path.pop_back();
                }
                else if (const Term part = all[at++]; next.emplace(part, 0).second)
                    path.push_back(part);
            }
        }
        std::reverse(order.begin(), order.end());
        return order;
    }

    // Makes variables for a term, and uses its parts where it is still written.
    void share(Term term)
    {
        // Where it is a variable already, only that one is needed.
        Users users, &left = left_[term];
        uint32_t cost = cost_of(term);
        for (auto at = left.begin(); at != left.end();)
        {
            const Form form = form_of(term, at->first);
            if (form.holder != none)
                need_holder(form.holder);
            if (form.kind == Form::Kind::plain || form.kind == Form::Kind::variable)
            {
                at = left.erase(at);
                continue;
            }
            // A load that is taken apart is longer, and everything else is shorter.
            if (form.kind == Form::Kind::other)
                cost =
                    term->op == Op::load ? std::max(cost, cost_of(form.term)) : cost_of(form.term);
            users.insert(*at);
            ++at;
        }
        if (!users.empty() && cost >= (term->bits == 1 ? least_shared_condition : least_shared))
        {
            // One variable for all of them, or one for each that comes before others.
            Point all_before = users.begin()->first;
            for (const auto &[point, user] : users)
                all_before = meet(all_before, point);
            share_at(term, all_before, users);
            if (users.size() <= most_points)
                for (const auto &each : Users(users))
                    if (users.count(each.first) != 0 &&
                        std::none_of(users.begin(), users.end(),
                                     [&](const auto &other)
                                     {
                                         return !(other.first == each.first) &&
                                                dominates(other.first, each.first);
                                     }))
                        share_at(term, each.first, users);
            // Where it is written, it can always be a variable. That can load something too
            // early, so it is only for those that are too long otherwise.
            if (cost >= least_shared_anyway)
                for (const auto &[point, user] : Users(users))
                    if (user.size() >= 2 && users.count(point) != 0)
                        share_at(term, point, users, true);
        }
        for (const auto &[point, user] : users)
            for (Term part : parts_of(term, form_of(term, point)))
                use(part, term, point);
        left = std::move(users);
    }

    // Makes a variable for a term that is used several times after a point, and removes those
    // users.
    void share_at(Term term, const Point &point, Users &users, bool is_written_there = false)
    {
        size_t count = 0;
        for (const auto &[each, all] : users)
            if (dominates(point, each))
                count += all.size();
        if (count < 2 || (!is_written_there && !can_write(term, point, Need::early)))
            return;
        const Form form = form_of(term, point);
        if (form.kind == Form::Kind::variable)
            return;
        Holder holder;
        holder.term = term;
        holder.point = point;
        holder.is_needed = true;
        const uint32_t number = add_holder(std::move(holder));
        for (auto at = users.begin(); at != users.end();)
            if (dominates(point, at->first))
            {
                forms_[{term, at->first}] = {Form::Kind::variable, number, nullptr};
                at = users.erase(at);
            }
            else
                ++at;
        held_forms_[number] = form;
        for (Term part : parts_of(term, form))
            use(part, term, point);
    }

    // Everything that is written at some point, with something that tells who uses it.
    void for_each_root(const std::function<void(Term, const Point &, const void *user)> &visit)
    {
        for (uint32_t node : graph_.order())
        {
            const ModelNode &here = model_.nodes[node];
            for (uint32_t at : needed_effects_[node])
            {
                const Effect &effect = here.effects[at];
                const Point point{node, at};
                visit(effect.address, point, &effect);
                visit(effect.value, point, &effect);
                visit(effect.target, point, &effect);
                for (const Term &argument : effect.arguments)
                    visit(argument, point, &argument);
                for (size_t count = count_passed(effect.more); count-- != 0;)
                    visit(narrow_parameter(effect.more[count]), point, &effect.more[count]);
                for (const auto &other : effect.others)
                    if (has_own_address(other.second))
                        visit(other.second, point, &other);
            }
            if (is_decided_[node])
            {
                // Only the first of two opposite ones is written.
                const auto visit_condition = [&](Term condition)
                {
                    while (condition && condition->op == Op::bit_not)
                        condition = condition->of[0];
                    visit(condition, end_of(node), &here);
                };
                for (const ModelEdge &edge : here.edges)
                    visit_condition(edge.condition);
                visit_condition(here.leave_condition);
            }
            if (here.leave != ModelNode::Leave::no)
            {
                for (const auto &[place, value] : list_results(here).values)
                    visit(value, end_of(node), &here.leave);
                if (here.leave == ModelNode::Leave::jumps)
                    visit(here.leave_target, end_of(node), &here.leave);
            }
        }
        for (size_t number = 0; number < holders_.size(); ++number)
        {
            const Holder holder = holders_[number];
            if (!holder.is_needed)
                continue;
            if (is_given_on_ways(holder))
            {
                for (const auto &[from, at] : list_ways_to(holder.point.node))
                    visit(value_on_way(uint32_t(number), from, at), end_of(from),
                          &model_.nodes[from].edges[at]);
            }
            else if (holder.kind == Outline::Variable::Kind::held)
                visit(holder.address, holder.point, holder.term);
            else if (holder.reading != none)
                for (Term operand : model_.nodes[holder.point.node].readings[holder.reading].of)
                    visit(operand, holder.point, holder.term);
        }
    }

    // Everything together.

    Term variable(uint32_t number)
    {
        Holder &holder = holders_[number];
        if (!holder.is_needed)
            throw std::logic_error("a variable has no value, because nobody seems to need it");
        if (!holder.variable_term)
        {
            const Term term = holder.term;
            const bool is_parameter = holder.kind == Outline::Variable::Kind::parameter;
            holder.variable_term =
                term->bits == 0 ? result_.terms->memory("memory_" + std::to_string(number))
                : is_parameter && term->bits <= 64
                    ? result_.terms->input(t_.name_of(term), term->bits, term->zeros, term->ones)
                : is_parameter     ? result_.terms->input(t_.name_of(term), term->bits)
                : term->bits <= 64 ? result_.terms->input("v" + std::to_string(number), term->bits,
                                                          term->zeros, term->ones)
                                   : result_.terms->input("v" + std::to_string(number), term->bits);
            Outline::Variable variable;
            variable.term = holder.variable_term;
            variable.kind = holder.kind;
            variable.place = holder.place;
            if (is_parameter)
                variable.name = t_.name_of(term);
            if (holder.slot)
                if (const std::optional<Location> found = find_slot(holder.slot, 1))
                    variable.slot = int64_t(found->distance.start);
            result_.variables.push_back(variable);
        }
        return holder.variable_term;
    }

    Term write(Term root, const Point &point)
    {
        if (!root)
            return nullptr;
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            const Use use{term, point};
            if (written_.count(use) != 0)
            {
                open.pop_back();
                continue;
            }
            const Form form = form_of(term, point);
            if (form.kind == Form::Kind::variable)
            {
                written_[use] = variable(form.holder);
                open.pop_back();
                continue;
            }
            if (const Term result = write_form(term, form, point, open))
            {
                written_[use] = result;
                open.pop_back();
            }
        }
        return written_.at({root, point});
    }

    // Nothing when a part has to be written first. That is in `open` then.
    Term write_form(Term term, const Form &form, const Point &point, std::vector<Term> &open)
    {
        Terms &out = *result_.terms;
        if (term == model_.stack)
            return result_.stack;
        if (term->op == Op::number)
            return out.number(t_.number_of(term));
        if (term->op == Op::address)
            return out.address(term->bits, term->value);
        const size_t count = open.size();
        std::vector<Term> of;
        for (Term part : parts_of(term, form))
            if (const auto found = written_.find({part, point}); found != written_.end())
                of.push_back(found->second);
            else
                open.push_back(part);
        if (open.size() != count)
            return nullptr;
        if (form.kind == Form::Kind::other)
            return of[0];
        if (form.kind == Form::Kind::load)
            return out.load(form.holder != none ? variable(form.holder) : result_.memory, of[0],
                            term->bits);
        return term->op == Op::named ? out.named(t_.name_of(term), term->bits, std::move(of))
                                     : out.make(term->op, term->bits, std::move(of), term->value);
    }

    void write()
    {
        // The nodes in which each variable gets its value.
        for (uint32_t number = 0; number < holders_.size(); ++number)
            if (const Holder &holder = holders_[number];
                holder.is_needed && (holder.kind == Outline::Variable::Kind::held ||
                                     holder.kind == Outline::Variable::Kind::result))
                by_point_[holder.point].push_back(number);
        numbers_.assign(model_.nodes.size(), none);
        std::vector<uint32_t> open{graph_.order()[0]};
        const auto number_of = [&](uint32_t node)
        {
            if (numbers_[node] == none)
            {
                numbers_[node] = uint32_t(result_.nodes.size());
                result_.nodes.emplace_back().block = node;
                open.push_back(node);
            }
            return numbers_[node];
        };
        number_of(open.back());
        open.pop_back();
        for (size_t at = 0; at < open.size(); ++at)
        {
            const uint32_t node = open[at];
            t_.deadline.check();
            std::vector<Outline::Statement> statements = write_statements(node);
            std::vector<Outline::Way> ways = write_ways(node, number_of);
            Outline::Node &entry = result_.nodes[numbers_[node]];
            entry.statements = std::move(statements);
            entry.ways = std::move(ways);
        }
    }

    std::vector<Outline::Statement> write_statements(uint32_t node)
    {
        std::vector<Outline::Statement> statements;
        const ModelNode &here = model_.nodes[node];
        for (uint32_t at = 0; at <= here.effects.size(); ++at)
        {
            write_definitions({node, at}, statements);
            if (at == here.effects.size())
                break;
            const Effect &effect = here.effects[at];
            const Point point{node, at};
            if (needed_effects_[node].count(at) == 0)
            {
                ++result_.hidden_stores;
                continue;
            }
            Outline::Statement statement;
            statement.block = node;
            statement.step = effect.step;
            if (effect.kind == Effect::Kind::store)
            {
                statement.kind = Outline::Statement::Kind::store;
                statement.address = write(effect.address, point);
                statement.value = write(effect.value, point);
            }
            else
            {
                statement.kind = Outline::Statement::Kind::call;
                statement.call = effect.call;
                statement.name = effect.call->name;
                statement.target = write(effect.target, point);
                for (Term argument : effect.arguments)
                    statement.arguments.push_back(write(argument, point));
                const size_t passed = count_passed(effect.more);
                for (size_t number = 0; number < passed; ++number)
                    statement.arguments.push_back(
                        write(narrow_parameter(effect.more[number]), point));
                statement.has_more = passed < effect.more.size();
                for (const auto &[place, value] : effect.others)
                    if (has_own_address(value))
                        statement.others.emplace_back(place, write(value, point));
                for (const auto &[place, result] : effect.results)
                    if (const auto found = by_term_.find(result); found != by_term_.end())
                        for (uint32_t holder : found->second)
                            if (holders_[holder].is_needed)
                            {
                                statement.to.push_back(variable(holder));
                                statement.sources.push_back(list_sources(holders_[holder]));
                                statement.places.push_back(place);
                            }
            }
            statements.push_back(std::move(statement));
        }
        return statements;
    }

    // Variables that get their value at a point.
    void write_definitions(const Point &point, std::vector<Outline::Statement> &statements)
    {
        const auto found = by_point_.find(point);
        if (found == by_point_.end())
            return;
        // Each one comes after those that it uses. They were made earlier, or have a smaller
        // number.
        std::vector<uint32_t> numbers;
        for (uint32_t number : found->second)
            if (!is_from_call(holders_[number], point))
                numbers.push_back(number);
        const std::unordered_set<uint32_t> here(numbers.begin(), numbers.end());
        std::unordered_set<uint32_t> done;
        const std::function<void(uint32_t)> define = [&](uint32_t number)
        {
            if (!done.insert(number).second)
                return;
            const Holder holder = holders_[number];
            Outline::Statement statement;
            statement.block = point.node;
            const auto prepare = [&](Term term)
            {
                for (uint32_t other : list_used(term, point))
                    if (here.count(other) != 0)
                        define(other);
            };
            if (holder.kind == Outline::Variable::Kind::result)
            {
                statement.kind = Outline::Statement::Kind::obtain;
                statement.name = t_.name_of(holder.term);
                statement.name.resize(std::min(statement.name.size(), statement.name.rfind('@')));
                if (holder.reading != none)
                {
                    const Reading &reading = model_.nodes[point.node].readings[holder.reading];
                    statement.step = reading.step;
                    for (Term operand : reading.of)
                    {
                        prepare(operand);
                        statement.arguments.push_back(write(operand, point));
                    }
                }
            }
            else if (holder.term->bits == 0)
                statement.value = result_.memory;
            else if (holder.address)
            {
                statement.step = find_step(holder.term, point.node);
                prepare(holder.address);
                statement.value = result_.terms->load(result_.memory, write(holder.address, point),
                                                      holder.term->bits);
            }
            else
            {
                statement.step = find_step(holder.term, point.node);
                const Form &form = held_forms_.at(number);
                for (Term part : parts_of(holder.term, form))
                {
                    prepare(part);
                    write(part, point);
                }
                std::vector<Term> open;
                statement.value = write_form(holder.term, form, point, open);
            }
            statement.to = {variable(number)};
            statement.sources = {list_sources(holder)};
            statements.push_back(std::move(statement));
        };
        for (uint32_t number : numbers)
            define(number);
    }

    // Whether a call in the same node has the result.
    bool is_from_call(const Holder &holder, const Point &point) const
    {
        if (holder.kind != Outline::Variable::Kind::result || point.at == 0)
            return false;
        const Effect &effect = model_.nodes[point.node].effects[point.at - 1];
        return std::any_of(effect.results.begin(), effect.results.end(),
                           [&](const std::pair<Place, Term> &each)
                           { return each.second == holder.term; });
    }

    // The variables in a term when it is written at a point.
    std::vector<uint32_t> list_used(Term root, const Point &point)
    {
        std::vector<uint32_t> used;
        std::vector<Term> open{root};
        std::unordered_set<Term> seen;
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (!seen.insert(term).second)
                continue;
            const Form form = form_of(term, point);
            if (form.holder != none)
                used.push_back(form.holder);
            for (Term part : parts_of(term, form))
                open.push_back(part);
        }
        return used;
    }

    std::vector<Outline::Way> write_ways(uint32_t node,
                                         const std::function<uint32_t(uint32_t)> &number_of)
    {
        const ModelNode &here = model_.nodes[node];
        std::vector<Outline::Way> ways;
        const auto add_values = [&](Outline::Way &way, uint32_t from, uint32_t at)
        {
            // Others can be added meanwhile.
            const std::vector<uint32_t> &given =
                given_on_ways_[model_.nodes[from].edges[at].target];
            for (size_t each = 0; each < given.size(); ++each)
                if (const uint32_t number = given[each]; holders_[number].is_needed)
                {
                    const Term value = write(value_on_way(number, from, at), end_of(from));
                    way.values.push_back(
                        {variable(number), value, list_sources_on_way(number, from, at)});
                }
        };
        const size_t count = here.edges.size() + (here.leave != ModelNode::Leave::no);
        if (is_hidden(node))
        {
            // All ways come together there, and nothing is different until then.
            ++result_.hidden_conditions;
            pass(node);
            const Deciders::Next next = deciders_.next(node);
            Outline::Way way;
            if (!next.way)
            {
                for (const ModelEdge &edge : here.edges)
                    way.of.push_back({node, edge.way});
                if (here.leave != ModelNode::Leave::no)
                    way.of.push_back({node, Ways::Way::leaves});
                way.target = number_of(next.node);
            }
            // The others lead back to it.
            else if (*next.way != Ways::Way::leaves)
            {
                const ModelEdge &edge = model_.nodes[next.node].edges[*next.way];
                add_values(way, next.node, *next.way);
                way.of = {{next.node, edge.way}};
                way.target = number_of(edge.target);
            }
            else
            {
                way.of = {{next.node, Ways::Way::leaves}};
                leave(way, next.node);
            }
            if (next.way)
                result_.idle_loops.emplace(node, way.of[0]);
            ways.push_back(std::move(way));
            return ways;
        }
        for (uint32_t at = 0; at < here.edges.size(); ++at)
        {
            Outline::Way way;
            way.target = number_of(here.edges[at].target);
            way.of = {{node, here.edges[at].way}};
            if (count > 1)
                way.condition = write(here.edges[at].condition, end_of(node));
            add_values(way, node, at);
            ways.push_back(std::move(way));
        }
        if (here.leave != ModelNode::Leave::no)
        {
            Outline::Way way;
            way.of = {{node, Ways::Way::leaves}};
            if (count > 1)
                way.condition = write(here.leave_condition, end_of(node));
            leave(way, node);
            ways.push_back(std::move(way));
        }
        return ways;
    }

    bool is_hidden(uint32_t node) const
    {
        const ModelNode &here = model_.nodes[node];
        return !is_decided_[node] && here.edges.size() + (here.leave != ModelNode::Leave::no) > 1;
    }

    // Notes the blocks between a hidden condition and the place where its ways come together.
    // That can be the condition itself, for a loop that does nothing.
    void pass(uint32_t condition)
    {
        std::vector<uint32_t> open{condition};
        while (!open.empty())
        {
            const uint32_t from = open.back();
            open.pop_back();
            if (!has_passed_.insert(from).second)
                continue;
            const Deciders::Next end = deciders_.next(from);
            for (uint32_t at = 0; at < model_.nodes[from].edges.size(); ++at)
            {
                // The way out of such a loop.
                if (end.way && *end.way == at)
                    continue;
                std::set<uint32_t> seen;
                for (uint32_t node = model_.nodes[from].edges[at].target;
                     node != none && node != end.node && seen.insert(node).second;
                     node = find_next(node))
                {
                    result_.passed.insert(node);
                    // What is between it and its own end is the same each time.
                    if (is_hidden(node))
                        open.push_back(node);
                }
            }
        }
    }
    // The node to which the outline goes from one that does not decide, or `none` at the end.
    uint32_t find_next(uint32_t node) const
    {
        const std::vector<ModelEdge> &edges = model_.nodes[node].edges;
        if (!is_hidden(node))
            return edges.empty() ? none : edges[0].target;
        const Deciders::Next next = deciders_.next(node);
        if (!next.way)
            return next.node;
        return *next.way == Ways::Way::leaves ? none
                                              : model_.nodes[next.node].edges[*next.way].target;
    }

    void leave(Outline::Way &way, uint32_t node)
    {
        const ModelNode &here = model_.nodes[node];
        const Results results = list_results(here);
        for (const auto &[place, value] : results.values)
            way.results.emplace_back(place, write(value, end_of(node)));
        way.result_count = results.count;
        way.has_more = results.has_more;
        if (here.leave == ModelNode::Leave::jumps)
            way.jump = write(here.leave_target, end_of(node));
    }

    // Longer terms get another form when there is one.
    static constexpr uint32_t most_cost = 8;
    // Shorter ones are written again each time. Conditions are best read where they decide.
    static constexpr uint32_t least_shared = 5, least_shared_condition = 9,
                              least_shared_anyway = 12;
    // Longer terms that can be written as a whole are not split.
    static constexpr uint32_t most_split = 300;
    // Values that a register can have from elsewhere.
    static constexpr size_t most_left = 200;
    static constexpr size_t most_settled = 50000;
    static constexpr size_t most_merged = 20000, most_narrowed = 5000, most_ways = 64,
                            most_points = 200, most_parts = 500;

    Model &model_;
    const Signature &signature_;
    const OutlineOptions options_;
    Terms &t_;
    const Graph graph_;
    const Deciders deciders_;
    Shortener shorten_;
    Outline result_;

    std::vector<Holder> holders_;
    std::unordered_map<Term, std::vector<uint32_t>> by_term_;
    // For each node, those that ways to it give a value.
    std::vector<std::vector<uint32_t>> given_on_ways_;
    // Values that are different on the ways to a node. They become a variable on demand.
    std::unordered_map<Term, Holder> merged_;
    // The steps that have loaded a value: nodes, and places in `ModelNode::readings`.
    std::unordered_map<Term, std::vector<std::pair<uint32_t, uint32_t>>> readings_;
    // For states of memory, what steps have loaded from them.
    std::unordered_map<Term, std::vector<std::pair<Term, Point>>> loaded_from_;
    // By the value.
    std::unordered_map<Term, std::vector<Source>> sources_;
    static constexpr uint32_t most_nodes_back = 100;
    // What `has_own_address` has found.
    std::unordered_map<Term, bool> own_addresses_;
    // For each address.
    std::unordered_map<Term, std::vector<Point>> loaded_at_;
    // Places in the frame that something loads, with their sizes.
    std::set<std::pair<int64_t, uint32_t>> slots_;

    std::unordered_map<Term, uint32_t> costs_;
    std::map<std::tuple<Term, Term, Point>, bool> loads_;
    // Addresses in memory that never changes, with what is there.
    std::set<std::pair<Term, Term>> constants_;
    std::unordered_map<Term, std::vector<Point>> versions_;
    // The nodes to which execution can come from each one without an edge back.
    std::unordered_map<uint32_t, std::vector<bool>> reached_;
    // What `can_write` has found, for each `Need`.
    std::array<std::unordered_map<Use, Value, HashUse>, 3> possible_;
    // For ways: nodes, and places in `ModelNode::edges`.
    std::map<std::pair<uint32_t, uint32_t>, std::unordered_map<Term, Term>> narrowed_;
    std::map<std::pair<uint32_t, uint32_t>, std::unique_ptr<Ranges>> ranges_on_ways_;
    // For two nodes, what `settle` has found.
    std::map<std::pair<uint32_t, uint32_t>, std::unordered_map<Term, Term>> settled_;
    // For terms and nodes, what `can_split` has found, when the term can be written or not.
    std::array<std::unordered_map<Use, std::optional<bool>, HashUse>, 2> splits_;
    // One split can depend on another one before it.
    uint32_t split_depth_ = 0;
    // Whether a term is not too long for changes.
    std::unordered_map<Term, bool> short_;
    // By the number of each term, the last count that it was in.
    std::vector<uint32_t> counted_at_;
    uint32_t counted_ = 0;
    // For variables, by their place in `holders_`, and ways.
    std::map<std::tuple<uint32_t, uint32_t, uint32_t>, Term> values_on_ways_;
    std::unordered_map<Use, Form, HashUse> forms_;
    std::unordered_map<uint32_t, Form> held_forms_;
    // For each node, where ways to it begin, with their places in `ModelNode::edges`.
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> ways_to_;

    // For registers by their offsets, and what is in them.
    std::map<std::pair<uint32_t, Term>, bool> is_left_;

    std::vector<Use> open_;
    std::unordered_set<Use, HashUse> seen_;
    // The nodes whose conditions matter, and the effects that do.
    std::vector<bool> is_decided_;
    // Hidden conditions of which `Outline::passed` has everything.
    std::set<uint32_t> has_passed_;
    std::vector<std::set<uint32_t>> needed_effects_;
    std::set<std::pair<Term, uint32_t>, IsOlderPlace> read_places_;
    std::vector<std::unique_ptr<Ranges>> ranges_;

    // All users of each term, those that no variable has replaced, and terms with new ones.
    std::unordered_map<Term, Users> users_, left_;
    std::unordered_set<Term> shared_;

    std::unordered_map<Use, Term, HashUse> written_;
    std::map<Point, std::vector<uint32_t>> by_point_;
    std::vector<uint32_t> numbers_;
};
} // namespace

bool is_same(const Signature::Parameter &parameter, const Outline::Variable &variable)
{
    return parameter.place && variable.place && parameter.place->contains(*variable.place);
}

const Fixed *find_fixed(const Code &code, const Signature::Parameter &parameter)
{
    for (const Fixed &each : code.fixed)
    {
        const bool is_there =
            parameter.place
                ? each.kind == Fixed::Kind::place && each.place.offset == parameter.place->offset
                : each.kind == Fixed::Kind::slot && each.address == parameter.distance;
        const uint32_t bits = each.size() * 8;
        if (is_there && (bits == parameter.bits || (parameter.is_guess && bits < parameter.bits)))
            return &each;
    }
    return nullptr;
}

void collect_sources(Outline &outline)
{
    std::unordered_map<Term, Outline::Variable *> by_term;
    for (Outline::Variable &each : outline.variables)
    {
        each.sources.clear();
        by_term.emplace(each.term, &each);
    }
    const auto add = [&](Term to, const std::vector<Outline::Source> &sources)
    {
        const auto found = by_term.find(to);
        if (found == by_term.end())
            return;
        std::vector<Outline::Source> &all = found->second->sources;
        for (const Outline::Source &each : sources)
            if (std::find(all.begin(), all.end(), each) == all.end())
                all.push_back(each);
    };
    for (const Outline::Node &node : outline.nodes)
    {
        for (const Outline::Statement &statement : node.statements)
            for (size_t at = 0; at < statement.to.size(); ++at)
                add(statement.to[at], statement.sources.at(at));
        for (const Outline::Way &way : node.ways)
            for (const Outline::Given &each : way.values)
                add(each.to, each.sources);
    }
}

std::vector<Place> list_results(const Outline &outline)
{
    std::vector<Place> places;
    for (const Outline::Node &node : outline.nodes)
        for (const Outline::Way &way : node.ways)
            for (const auto &[place, value] : way.results)
                places.push_back(place);
    return places;
}

std::vector<Term> list_terms(const Outline &outline)
{
    std::vector<Term> roots;
    const auto add = [&](Term term) { roots.push_back(term); };
    for (const Outline::Node &node : outline.nodes)
    {
        for (const Outline::Statement &each : node.statements)
        {
            for (Term term : {each.address, each.value, each.target})
                add(term);
            std::for_each(each.arguments.begin(), each.arguments.end(), add);
            for (const auto &[place, value] : each.others)
                add(value);
        }
        for (const Outline::Way &way : node.ways)
        {
            add(way.condition);
            add(way.jump);
            for (const Outline::Given &each : way.values)
                add(each.value);
            for (const auto &[place, value] : way.results)
                add(value);
        }
    }
    return list_terms(roots);
}

Outline make_outline(Model &model, const Signature &signature, const OutlineOptions &options)
{
    return Outliner(model, signature, options).run();
}
} // namespace chernobog::symbolic
