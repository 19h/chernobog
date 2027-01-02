#include "witness.hpp"
#include "model_machine.hpp"
#include <algorithm>
#include <queue>

namespace chernobog::symbolic
{
namespace
{
// Names of inputs that nobody can choose, such as flags that the processor leaves undefined.
constexpr char anything[] = "?";

bool is_undefined(const std::string &name)
{
    return name.rfind("undefined", 0) == 0 || name.rfind("unused", 0) == 0;
}

// What the terms of the model are at one place of a path, calculated from the start.
struct Context
{
    using Meanings = std::unordered_map<Term, Term>;

    // Nodes where nothing begins anew share it.
    std::shared_ptr<Meanings> terms = std::make_shared<Meanings>();
    uint32_t node = 0;
    // How many nodes were executed before.
    size_t time = 0;
};

// Terms that a path decides, and what they are then.
class Decided
{
  public:
    Decided(Context::Meanings terms, std::shared_ptr<const Decided> before)
        : terms_(std::move(terms)), before_(std::move(before))
    {
        // Few large ones are faster than many small ones.
        for (; before_ && before_->terms_.size() <= 2 * terms_.size(); before_ = before_->before_)
            terms_.insert(before_->terms_.begin(), before_->terms_.end());
    }

    Term find(Term term) const
    {
        for (const Decided *at = this; at; at = at->before_.get())
            if (const auto found = at->terms_.find(term); found != at->terms_.end())
                return found->second;
        return nullptr;
    }

  private:
    Context::Meanings terms_;
    std::shared_ptr<const Decided> before_;
};

// A path ends with a way out of a node.
struct Step
{
    const Step *before = nullptr;
    Ways::Way way;
    // Nothing for the start, and when the way leaves the function.
    const ModelEdge *edge = nullptr;
    // Of the node to which it leads. Made when the path goes on.
    std::shared_ptr<Context> context;
    // The ways, and how many of them come after the last one that an input was found for.
    size_t length = 0, new_length = 0;
    // What the path needs for this way besides the others, or nothing.
    Term condition = nullptr;
    // What follows from everything that it needs. Made when somebody asks.
    std::shared_ptr<Ranges> ranges;
    std::shared_ptr<const Decided> decided;
    enum class State : uint8_t
    {
        open,
        // It has an input.
        found,
        // No path that begins like this has one.
        impossible,
        undecided,
        // Nobody knows, because a question was too hard.
        unknown
    };
    bool is_closed() const { return state == State::impossible || state == State::undecided; }
    State state = State::open;
    // Of the limits with which nobody knew it. Larger ones can help.
    size_t part = 0;
    std::shared_ptr<const Witness> witness;
    bool is_expanded = false;
    std::vector<Step *> next;
    // The last search that came here.
    size_t search = 0;
};

// When execution with an input is at a node.
struct Visit
{
    std::shared_ptr<const Witness> witness;
    // How many ways it has taken before.
    size_t length = 0;
};

// Memory at the start. What does not matter is zero.
class StartMemory : public Snapshot
{
  public:
    StartMemory(const Code &code, const Witness &witness)
        : Snapshot(nullptr), code_(code), witness_(witness)
    {
    }

    Byte read(uint64_t address) const override
    {
        if (const Byte constant = find_constant(address))
            return constant;
        const auto found = witness_.memory.find(address);
        return found == witness_.memory.end() ? uint8_t(0) : found->second;
    }
    Byte find_constant(uint64_t address) const
    {
        const Constant *const found = code_.find_constant(address - witness_.distance, 1);
        if (!found)
            return std::nullopt;
        const uint32_t at = uint32_t(address - witness_.distance - found->address);
        const auto next = found->pointers.upper_bound(at);
        if (next != found->pointers.begin())
            if (const auto pointer = std::prev(next); at < pointer->first + code_.address_bits / 8)
                return uint8_t((pointer->second + witness_.distance) >> (at - pointer->first) * 8);
        return found->bytes[at];
    }

  private:
    const Code &code_;
    const Witness &witness_;
};

// Executes the model with an input, and writes down what it asks for.
class Follower : public Outside
{
  public:
    Follower(const Model &model, Witness &witness) : model_(model), witness_(witness) {}

    MaybeNumber named(const std::string &, uint32_t, const std::vector<Number> &) override
    {
        return std::nullopt;
    }
    uint64_t locate(uint64_t address) override { return address + witness_.distance; }
    MaybeNumber invent(uint32_t, const std::string &name, uint32_t bits) override
    {
        if (is_undefined(name))
            return std::nullopt;
        return give(name, bits);
    }
    bool learns() const override { return false; }
    Snapshot::Pointer call(uint32_t, const Effect &effect, Evaluation &,
                           const Snapshot::Pointer &memory,
                           std::vector<MaybeNumber> &results) override
    {
        for (const auto &[place, result] : effect.results)
            results.push_back(give(model_.terms.name_of(result), result->bits));
        if (effect.after == effect.before)
            return memory;
        auto after = std::make_shared<Snapshot>(memory);
        const auto changes =
            witness_.changes.find({ways.size(), model_.terms.name_of(effect.after)});
        if (changes != witness_.changes.end())
            for (const auto &[address, byte] : changes->second)
                after->write(address, byte);
        return after;
    }
    void visit(uint32_t, const ModelNode &here, Evaluation &evaluation,
               const Assumption *wrong) override
    {
        if (refuted || forbidden)
            return;
        refuted = wrong;
        for (const Effect &effect : here.effects)
        {
            if (effect.kind != Effect::Kind::store || forbidden)
                continue;
            const MaybeNumber address = evaluation.find(effect.address);
            for (uint32_t at : {uint32_t(0), uint32_t(effect.value->bits / 8 - 1)})
                if (const Constant *const found =
                        !address ? nullptr
                                 : model_.code->find_constant(
                                       address->low() + at - witness_.distance, 1))
                {
                    forbidden = &effect;
                    constant = found;
                }
        }
        if (refuted || forbidden)
            most_ways = ways.size();
    }
    void enter(const ModelEdge &edge, const ModelNode &, Evaluation &) override
    {
        ways.push_back({node, edge.way});
        node = edge.target;
    }

    uint32_t node = 0;
    std::vector<Ways::Way> ways;
    // An assumption that does not hold, or a store that the processor refuses. Only the ways
    // before it count.
    const Assumption *refuted = nullptr;
    const Effect *forbidden = nullptr;
    const Constant *constant = nullptr;
    size_t most_ways = ~size_t(0);

  private:
    // Any number will do when the witness does not have it.
    Number give(const std::string &name, uint32_t bits)
    {
        return witness_.given.emplace(Witness::Time(ways.size(), name), Number(bits)).first->second;
    }

    const Model &model_;
    Witness &witness_;
};

class Finder
{
  public:
    Finder(const Description &description, const WitnessOptions &options)
        : code_(*description.code), model_(*description.model), options_(options),
          before_(model_.nodes.size()), visits_(model_.nodes.size()), known_(options.known)
    {
        for (const ModelNode &node : model_.nodes)
            for (const Variable &variable : node.variables)
                calculated_.insert(variable.term);
        for (const ModelNode &node : model_.nodes)
            for (const Effect &effect : node.effects)
            {
                for (const auto &[place, result] : effect.results)
                    calculated_.insert(result);
                if (effect.after && effect.after->op == Op::memory)
                    calculated_.insert(effect.after);
            }
        for (const auto &[term, node] : model_.defined_in)
            if (term->op == Op::input && calculated_.count(term) == 0)
                invented_[node].push_back(term);
        for (const auto &[term, node] : model_.defined_in)
            calculated_.insert(term);
        for (auto &[node, terms] : invented_)
            std::sort(terms.begin(), terms.end(), IsOlder());
        for (uint32_t from = 0; from < model_.nodes.size(); ++from)
            if (model_.nodes[from].is_reached)
                for (const ModelEdge &edge : model_.nodes[from].edges)
                    before_[edge.target].push_back(from);
        for (const Fixed &each : code_.fixed)
            if (each.kind != Fixed::Kind::place)
                fix(each);
    }

    Witnesses run()
    {
        end_ = options_.deadline.within(options_.most);
        // The first path of all begins in front of the first node.
        auto start = std::make_shared<Context>();
        start->terms->emplace(model_.stack, t_.number(model_.stack->bits, options_.stack));
        define(*start);
        Step &root = steps_.emplace_back();
        root.context = std::move(start);
        root.state = Step::State::found;
        // Those near the start come first, because their inputs help with the others. Hard ones
        // have their turn again, when more is known.
        std::vector<Ways::Way> all;
        for (uint32_t node : list_nodes())
        {
            const ModelNode &from = model_.nodes[node];
            for (const ModelEdge &edge : from.edges)
                all.push_back({node, edge.way});
            if (from.leave != ModelNode::Leave::no)
                all.push_back({node, Ways::Way::leaves});
        }
        t_.deadline = end_;
        try
        {
            for (size_t part = largest_part; part != 0; part /= 4)
                for (const Ways::Way &way : all)
                {
                    const auto reason = result_.open.find(way);
                    if (reason == result_.open.end() || reason->second == Witnesses::Reason::limit)
                        look_for(root, way, part);
                }
        }
        catch (const OutOfTime &)
        {
            // Everything that was found until now is right.
        }
        if (end_.is_cancelled())
            throw OutOfTime(true);
        for (const Ways::Way &way : all)
            if (known_.count(way) == 0)
                result_.open.emplace(way, Witnesses::Reason::limit);
        return std::move(result_);
    }

  private:
    // A place in memory.
    void fix(const Fixed &fixed)
    {
        const uint64_t address =
            fixed.address + (fixed.kind == Fixed::Kind::slot ? options_.stack : options_.distance);
        const Number value = fixed.value.at(options_.distance);
        t_.start = t_.memory("memory");
        t_.fixed.emplace_back(t_.number(code_.address_bits, address), t_.number(value));
        for (uint32_t at = 0; at < fixed.size(); ++at)
            fixed_.emplace(address + at, uint8_t(extract(value, at * 8, 8).low()));
    }

    // Terms.

    Term replace(const Context &context, Term root)
    {
        end_.check();
        Context::Meanings &known = *context.terms;
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            if (known.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            const size_t count = open.size();
            for (Term operand : term->of)
                if (known.count(operand) == 0)
                    open.push_back(operand);
            if (open.size() != count)
                continue;
            known.emplace(term, copy(known, term));
            open.pop_back();
        }
        return known.at(root);
    }

    Term copy(const Context::Meanings &known, Term term)
    {
        // Something that has no value at this place.
        const auto name = [&]
        {
            const std::string &old_name = model_.terms.name_of(term);
            return calculated_.count(term) != 0 ? anything + old_name : old_name;
        };
        const Terms &old = model_.terms;
        switch (term->op)
        {
        case Op::number:
            return t_.number(old.number_of(term));
        case Op::address:
            return t_.number(term->bits, term->value + options_.distance);
        case Op::input:
            return t_.input(name(), term->bits);
        case Op::memory:
            return t_.memory(name());
        default:
            break;
        }
        std::vector<Term> of;
        for (Term operand : term->of)
            of.push_back(known.at(operand));
        if (term->op == Op::named)
            // Nobody can calculate it.
            return t_.named(anything + old.name_of(term), term->bits, std::move(of));
        return make(term, std::move(of));
    }

    // The same operation with other operands.
    Term make(Term term, std::vector<Term> of)
    {
        const Term result = t_.make(term->op, term->bits, std::move(of), term->value);
        // Of a table.
        if (result->op == Op::load && result->of[0]->op == Op::memory)
            if (const std::optional<Number> address = t_.find_number(result->of[1]))
                if (const std::optional<ConstantValue> value =
                        read_constant(code_, address->low() - options_.distance, result->bits))
                    return t_.number(value->at(options_.distance));
        return result;
    }

    // Whether something in a term decides that nobody can choose.
    bool needs_anything(Term root)
    {
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            if (needs_anything_.count(term) != 0)
            {
                open.pop_back();
                continue;
            }
            const size_t count = open.size();
            bool needs =
                (term->op == Op::input || term->op == Op::named || term->op == Op::memory) &&
                t_.name_of(term).rfind(anything, 0) == 0;
            for (Term operand : term->of)
                if (const auto found = needs_anything_.find(operand);
                    found == needs_anything_.end())
                    open.push_back(operand);
                else
                    needs |= found->second;
            if (open.size() != count)
                continue;
            needs_anything_.emplace(term, needs);
            open.pop_back();
        }
        return needs_anything_.at(root);
    }

    // The same as a term wherever everything holds that the path needs. Ways that were not taken
    // are left out, with all that has no value because of that.
    Term decide(Term root, Step &step)
    {
        end_.check();
        Ranges &ranges = ranges_of(step);
        Context::Meanings known;
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            const size_t count = open.size();
            const auto get = [&](Term operand)
            {
                const auto found = known.find(operand);
                if (found == known.end())
                    open.push_back(operand);
                return found == known.end() ? nullptr : found->second;
            };
            Term result = nullptr;
            if (known.count(term) != 0)
                ;
            else if (!needs_anything(term))
                result = term;
            else if (const Term before = step.decided ? step.decided->find(term) : nullptr)
                result = before;
            else if (const Range range = term->bits != 0 && term->bits <= 64 ? ranges.range_of(term)
                                                                             : Range{1, 0, 1};
                     range.length == 0)
                result = t_.number(term->bits, range.start);
            else if (term->op == Op::choose)
            {
                const Range which = ranges.range_of(term->of[0]);
                if (which.length == 0)
                    result = get(term->of[which.start != 0 ? 1 : 2]);
                else if (const Term condition = get(term->of[0]))
                {
                    if (const std::optional<Number> number = t_.find_number(condition))
                        result = get(term->of[number->is_zero() ? 2 : 1]);
                    else if (const Term yes = get(term->of[1]), no = get(term->of[2]); yes && no)
                        result = make(term, {condition, yes, no});
                }
            }
            else
            {
                std::vector<Term> of;
                for (Term operand : term->of)
                    of.push_back(get(operand));
                if (open.size() == count)
                    result = term->of.empty()        ? term
                             : term->op == Op::named ? t_.named(t_.name_of(term), term->bits, of)
                                                     : make(term, std::move(of));
            }
            if (open.size() != count)
                continue;
            if (result)
                known.emplace(term, result);
            open.pop_back();
        }
        // More conditions change nothing about these.
        Context::Meanings decided;
        for (const auto &[term, result] : known)
            if (needs_anything(term) && !needs_anything(result))
                decided.emplace(term, result);
        if (!decided.empty())
            step.decided = std::make_shared<Decided>(std::move(decided), step.decided);
        return known.at(root);
    }

    // Whether something gets its value in a node.
    bool begins_something(uint32_t node) const
    {
        const ModelNode &here = model_.nodes[node];
        return !here.variables.empty() || here.memory || invented_.count(node) != 0 ||
               std::any_of(here.effects.begin(), here.effects.end(),
                           [](const Effect &each) { return each.kind == Effect::Kind::call; });
    }

    // What a node has from elsewhere: results of calls, and values from the processor.
    void define(const Context &context)
    {
        const std::string time = '#' + std::to_string(context.time);
        const auto name = [&](Term term)
        {
            const std::string &old = model_.terms.name_of(term);
            return (is_undefined(old) ? anything : "") + old + time;
        };
        if (const auto found = invented_.find(context.node); found != invented_.end())
            for (Term term : found->second)
                (*context.terms)[term] = t_.input(name(term), term->bits);
        for (const Effect &effect : model_.nodes[context.node].effects)
        {
            for (const auto &[place, result] : effect.results)
                (*context.terms)[result] = t_.input(name(result), result->bits);
            if (effect.kind == Effect::Kind::call && effect.after != effect.before)
                (*context.terms)[effect.after] = t_.memory(name(effect.after));
        }
    }

    std::shared_ptr<Context> enter(const Context &context, const ModelEdge &edge)
    {
        const ModelNode &target = model_.nodes[edge.target];
        auto next = std::make_shared<Context>();
        next->node = edge.target;
        next->time = context.time + 1;
        if (!begins_something(edge.target))
        {
            next->terms = context.terms;
            return next;
        }
        std::vector<std::pair<Term, Term>> values;
        for (size_t at = 0; at < target.variables.size(); ++at)
            values.emplace_back(target.variables[at].term, replace(context, edge.values.at(at)));
        if (target.memory)
            values.emplace_back(target.memory, replace(context, edge.memory));
        // Nothing that was calculated stays, because it can depend on what begins anew.
        for (const auto &[term, value] : *context.terms)
            if (term == model_.stack || calculated_.count(term) != 0)
                next->terms->emplace(term, value);
        for (const auto &[term, value] : values)
            (*next->terms)[term] = value;
        define(*next);
        return next;
    }

    // Paths.

    std::vector<Term> list_conditions(const Step &step) const
    {
        std::vector<Term> all;
        for (const Step *at = &step; at; at = at->before)
            if (at->condition)
                all.push_back(at->condition);
        std::reverse(all.begin(), all.end());
        return all;
    }

    Ranges &ranges_of(Step &step)
    {
        // The last one that has some, and those after it with a condition.
        std::vector<Term> conditions;
        const Step *at = &step;
        for (; !at->ranges && at->before; at = at->before)
            if (at->condition)
                conditions.push_back(at->condition);
        std::reverse(conditions.begin(), conditions.end());
        if (!step.ranges)
            step.ranges = conditions.empty() && at->ranges
                              ? at->ranges
                              : std::make_shared<Ranges>(conditions, at->ranges.get());
        return *step.ranges;
    }

    void expand(Step &step)
    {
        step.is_expanded = true;
        if (!step.context)
            step.context = enter(*step.before->context, *step.edge);
        Context &context = *step.context;
        const ModelNode &node = model_.nodes[context.node];
        const auto add = [&](uint32_t way, Term condition, const ModelEdge *edge)
        {
            Term needed = replace(context, condition);
            if (!t_.find_number(needed))
            {
                if (const Range range = ranges_of(step).range_of(needed); range.length == 0)
                    needed = t_.number(1, range.start);
                else if (needs_anything(needed))
                    needed = decide(needed, step);
            }
            const std::optional<Number> value = t_.find_number(needed);
            if (value && value->is_zero())
                return;
            Step &next = steps_.emplace_back();
            next.before = &step;
            next.way = {context.node, way};
            next.edge = edge;
            next.decided = step.decided;
            next.length = step.length + 1;
            next.new_length = step.new_length + 1;
            if (!value)
                next.condition = needed;
            // The same input often goes on here.
            if (takes(step.witness.get(), next))
                find(next, step.witness);
            else if (!value && needs_anything(needed))
                next.state = Step::State::undecided;
            else if (value && step.state == Step::State::unknown)
            {
                next.state = Step::State::unknown;
                next.part = step.part;
            }
            step.next.push_back(&next);
        };
        for (const ModelEdge &edge : node.edges)
            add(edge.way, edge.condition, &edge);
        if (node.leave != ModelNode::Leave::no)
            add(Ways::Way::leaves, node.leave_condition, nullptr);
    }

    static void find(Step &step, std::shared_ptr<const Witness> witness)
    {
        step.state = Step::State::found;
        step.witness = std::move(witness);
        step.new_length = 0;
    }

    // Goes along the path of an input. Returns nothing when a part of it is missing.
    Step *follow(Step &root, const Visit &visit)
    {
        Step *at = &root;
        while (at->length < visit.length)
        {
            if (!at->is_expanded)
                expand(*at);
            const auto next = std::find_if(at->next.begin(), at->next.end(), [&](const Step *each)
                                           { return takes(visit.witness.get(), *each); });
            if (next == at->next.end())
                return nullptr;
            at = *next;
            if (at->state != Step::State::found)
                find(*at, visit.witness);
        }
        return at;
    }

    // Whether an input that takes the path before this step takes the step, too.
    static bool takes(const Witness *witness, const Step &step)
    {
        if (!witness || witness->ways.size() < step.length)
            return false;
        const Ways::Way &way = witness->ways[step.length - 1];
        return way.node == step.way.node && way.way == step.way.way;
    }

    // The nodes that can be reached, and those near the start first.
    std::vector<uint32_t> list_nodes() const
    {
        std::vector<uint32_t> nodes{0};
        std::vector<bool> is_known(model_.nodes.size());
        is_known[0] = true;
        for (size_t at = 0; at < nodes.size(); ++at)
            for (const ModelEdge &edge : model_.nodes[nodes[at]].edges)
                if (!is_known[edge.target])
                {
                    is_known[edge.target] = true;
                    nodes.push_back(edge.target);
                }
        return nodes;
    }

    // The nodes from which this one can be reached, and how many ways it is away from them. The
    // nearest ones come first.
    struct Distances
    {
        std::vector<size_t> of;
        std::vector<uint32_t> nodes;
    };
    Distances measure(uint32_t node) const
    {
        Distances result{std::vector<size_t>(model_.nodes.size(), unreachable), {node}};
        result.of[node] = 0;
        for (size_t at = 0; at < result.nodes.size(); ++at)
            for (uint32_t from : before_[result.nodes[at]])
                if (result.of[from] == unreachable)
                {
                    result.of[from] = result.of[result.nodes[at]] + 1;
                    result.nodes.push_back(from);
                }
        return result;
    }

    bool is_late() const { return end_.is_over(); }

    // Goes on where an input came near to the way. Takes only a part of the limits.
    void look_for(Step &root, const Ways::Way &wanted, size_t part)
    {
        const auto has_it = [&] { return known_.count(wanted) != 0; };
        if (has_it())
            return;
        // To measure the distances takes longer than that for a large function.
        end_.check();
        ++searches_;
        const Distances distances = measure(wanted.node);
        struct Entry
        {
            // How many ways are between the last input and the wanted way, at least.
            size_t rest = 0;
            size_t length = 0, number = 0;
            Step *step = nullptr;
            const Visit *visit = nullptr;

            bool operator<(const Entry &other) const
            {
                return std::tie(other.rest, other.length, other.number) <
                       std::tie(rest, length, number);
            }
        };
        std::priority_queue<Entry> open;
        size_t count = 0, next_node = 0;
        // Everything is tried when nothing else has helped.
        open.push({last_rest, 0, count, &root});
        const size_t questions = result_.questions, steps = steps_.size();
        bool is_hard = false, is_undecided = false;
        const auto is_wanted = [&](const Step &step)
        { return step.way.node == wanted.node && step.way.way == wanted.way && step.before; };
        while (!open.empty() && !is_late() && steps_.size() - steps < options_.most_steps / part &&
               steps_.size() < options_.most_kept &&
               result_.questions - questions < (options_.most_questions + part - 1) / part)
        {
            for (; next_node < distances.nodes.size() &&
                   distances.of[distances.nodes[next_node]] <= open.top().rest;
                 ++next_node)
                for (const Visit *visit : visits_[distances.nodes[next_node]])
                    open.push({distances.of[distances.nodes[next_node]], visit->length, ++count,
                               nullptr, visit});
            const Entry entry = open.top();
            open.pop();
            Step *const at = entry.step ? entry.step : follow(root, *entry.visit);
            if (!at || at->search == searches_)
                continue;
            Step &step = *at;
            step.search = searches_;
            // An input for a part of the path can take the way, too.
            if (step.state == Step::State::open ||
                (step.state == Step::State::unknown && step.part > part))
                check(step, part);
            if (has_it())
                return;
            is_hard |= step.state == Step::State::unknown;
            is_undecided |= step.state == Step::State::undecided;
            if ((step.before && !step.edge) || step.is_closed() || is_wanted(step))
                continue;
            if (!step.is_expanded)
                expand(step);
            for (Step *next : step.next)
            {
                const size_t rest = is_wanted(*next) ? 0
                                    : next->edge     ? distances.of[next->edge->target]
                                                     : unreachable;
                if (rest == unreachable)
                    continue;
                const bool is_found = next->state == Step::State::found;
                next->new_length = is_found ? 0 : step.new_length + 1;
                // Nobody knows whether there is an input for such a path.
                const size_t more = step.state == Step::State::unknown ? late_steps : 0;
                open.push({next->new_length + rest + more, next->length, ++count, next});
            }
        }
        result_.open[wanted] = !open.empty() || is_hard || is_late() ? Witnesses::Reason::limit
                               : is_undecided                        ? Witnesses::Reason::undecided
                                                                     : Witnesses::Reason::no_path;
    }

    // Remembers where an input leads to, for some of its visits of each node.
    void add_visits(const std::shared_ptr<const Witness> &witness)
    {
        std::unordered_map<uint32_t, std::vector<size_t>> lengths;
        for (size_t length = 0; length < witness->ways.size(); ++length)
        {
            std::vector<size_t> &all = lengths[witness->ways[length].node];
            if (all.size() == most_visits_of_input)
                all.pop_back();
            all.push_back(length);
        }
        for (const auto &[node, all] : lengths)
            for (size_t length : all)
                if (visits_[node].size() < most_visits)
                    visits_[node].push_back(&all_visits_.emplace_back(Visit{witness, length}));
    }

    // Inputs.

    // What a condition asks about: inputs, and places in memory without what decides where they
    // are.
    const std::vector<Term> &list_subjects(Term condition)
    {
        const auto [found, is_new] = subjects_.try_emplace(condition);
        if (!is_new)
            return found->second;
        std::unordered_set<Term> seen;
        std::vector<Term> open{condition};
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (!seen.insert(term).second)
                continue;
            const bool is_place = term->op == Op::load && term->of[0]->op == Op::memory;
            if (is_place || term->op == Op::input)
                found->second.push_back(term);
            else
                open.insert(open.end(), term->of.begin(), term->of.end());
        }
        return found->second;
    }

    // The conditions that have to do with those from a position on.
    std::vector<Term> list_related(const std::vector<Term> &conditions, size_t from)
    {
        std::vector<Term> result(conditions.begin() + from, conditions.end());
        std::vector<bool> is_taken(from);
        std::unordered_set<Term> subjects;
        for (Term each : result)
            subjects.insert(list_subjects(each).begin(), list_subjects(each).end());
        for (bool has_more = true; has_more;)
        {
            has_more = false;
            for (size_t at = from; at-- != 0;)
            {
                const std::vector<Term> &own = list_subjects(conditions[at]);
                if (is_taken[at] || std::none_of(own.begin(), own.end(), [&](Term each)
                                                 { return subjects.count(each) != 0; }))
                    continue;
                is_taken[at] = has_more = true;
                result.push_back(conditions[at]);
                subjects.insert(own.begin(), own.end());
            }
        }
        return result;
    }

    // The next search begins with an input. It keeps the numbers that the input does not have.
    void begin_with(const Witness &witness)
    {
        const auto name_of = [](const Witness::Time &time)
        { return time.second + '#' + std::to_string(time.first); };
        for (const auto &[name, value] : witness.registers)
            search_.begin_with(name, value);
        for (const auto &[time, value] : witness.given)
            search_.begin_with(name_of(time), value);
        for (const auto &[address, byte] : witness.memory)
            search_.begin_with("memory", address, byte);
        for (const auto &[time, bytes] : witness.changes)
            for (const auto &[address, byte] : bytes)
                search_.begin_with(name_of(time), address, byte);
    }

    Answer ask(const std::vector<Term> &conditions, std::optional<Question> &question)
    {
        ++result_.questions;
        question.emplace(t_, limits_);
        question->require(conditions);
        return question->ask();
    }

    // Looks for a solution. `from` is the first condition that the last input does not meet.
    Answer solve(const std::vector<Term> &conditions, size_t from,
                 std::optional<Question> &question)
    {
        if (search_.find(t_, conditions, options_.most_searched))
            return Answer::possible;
        // A part of the conditions is often enough for a proof, and helps with the others.
        const std::vector<Term> related = list_related(conditions, from);
        if (related.size() < conditions.size())
        {
            const Answer answer = ask(related, question);
            if (answer != Answer::possible)
                return answer;
            search_.forget();
            if (last_)
                begin_with(*last_);
            begin_with(read(related, list_terms(related), question->solution()));
            question.reset();
            if (search_.find(t_, conditions, options_.most_searched))
                return Answer::possible;
        }
        return ask(conditions, question);
    }

    // Looks for an input that takes a path, with a part of the limits.
    void check(Step &step, size_t part)
    {
        step.state = Step::State::unknown;
        step.part = part;
        limits_ = options_.limits;
        const uint32_t more = uint32_t(largest_part / part);
        limits_.steps *= more;
        limits_.milliseconds *= more;
        std::vector<Term> conditions = list_conditions(step);
        // What another input needs for the first part of the path.
        const Step *found = step.before;
        while (found && !found->witness)
            found = found->before;
        last_ = found ? found->witness : nullptr;
        size_t from = found ? list_conditions(*found).size() : 0;
        search_.forget();
        if (last_)
            begin_with(*last_);
        for (size_t round = 0; round < most_rounds && !is_late(); ++round)
        {
            const std::vector<Term> all = list_terms(conditions, options_.most_terms);
            if (all.empty() && !conditions.empty())
                return;
            std::optional<Question> question;
            const Answer answer = solve(conditions, std::min(from, conditions.size()), question);
            if (answer == Answer::impossible)
                step.state = Step::State::impossible;
            if (answer != Answer::possible)
                return;
            Environment *const solution = question ? &question->solution() : &search_.solution();
            auto witness = std::make_shared<Witness>(read(conditions, all, *solution));
            const size_t count = conditions.size();
            respect_constants(conditions, all, *solution, *witness);
            if (conditions.size() == count && execute(step, witness, conditions))
            {
                find(step, std::move(witness));
                return;
            }
            // There is nothing else to try, in later rounds neither.
            if (conditions.size() == count)
            {
                step.part = 0;
                return;
            }
            // Only the new conditions do not hold.
            from = count;
            last_ = std::move(witness);
            search_.forget();
            begin_with(*last_);
        }
    }

    // Everything of a solution that decides about the conditions.
    Witness read(const std::vector<Term> &conditions, const std::vector<Term> &all,
                 Environment &solution)
    {
        // Writes down each byte of memory that is used.
        struct Watch : Environment
        {
            explicit Watch(Environment &environment) : real(environment) {}
            Number input(const std::string &name, uint32_t bits) override
            {
                return real.input(name, bits);
            }
            uint8_t byte(const std::string &memory, uint64_t address) override
            {
                const uint8_t value = real.byte(memory, address);
                bytes[memory][address] = value;
                return value;
            }
            Number named(const std::string &name, uint32_t bits,
                         const std::vector<Number> &of) override
            {
                return real.named(name, bits, of);
            }
            uint64_t locate(uint64_t address) override { return real.locate(address); }

            Environment &real;
            std::map<std::string, std::map<uint64_t, uint8_t>> bytes;
        };
        Watch watch(solution);
        Evaluation evaluation(t_, watch);
        for (Term condition : conditions)
            evaluation.find(condition);
        Witness witness;
        witness.distance = options_.distance;
        // `name#time`
        const auto split = [](const std::string &name) -> std::optional<Witness::Time>
        {
            const size_t at = name.rfind('#');
            return at == std::string::npos
                       ? std::nullopt
                       : std::optional(
                             Witness::Time(std::stoull(name.substr(at + 1)), name.substr(0, at)));
        };
        for (Term term : all)
            if (term->op == Op::input)
            {
                const std::string &name = t_.name_of(term);
                const Number value = solution.input(name, term->bits);
                if (const auto time = split(name))
                    witness.given.insert_or_assign(*time, value);
                else
                    witness.registers.insert_or_assign(name, value);
            }
        for (auto &[name, bytes] : watch.bytes)
            if (const auto time = split(name))
                witness.changes[*time] = std::move(bytes);
            else
                witness.memory = std::move(bytes);
        add_fixed(witness);
        return witness;
    }

    // Values that somebody has given belong to every input.
    void add_fixed(Witness &witness) const
    {
        for (const auto &[address, byte] : fixed_)
            witness.memory[address] = byte;
        for (const Fixed &fixed : code_.fixed)
            for (const Register *each : registers_)
            {
                if (fixed.kind != Fixed::Kind::place || !each->place.contains(fixed.place))
                    continue;
                Number &value =
                    witness.registers.try_emplace(each->name, Number(each->place.size * 8))
                        .first->second;
                std::array<uint8_t, Number::most_bits / 8> bytes{};
                value.to_bytes(bytes.data());
                fixed.value.at(options_.distance)
                    .to_bytes(bytes.data() + (fixed.place.offset - each->place.offset));
                value = Number::from_bytes(bytes.data(), each->place.size);
            }
    }

    // A byte that every input has.
    Snapshot::Byte find_known(const StartMemory &start, uint64_t address) const
    {
        if (const auto found = fixed_.find(address); found != fixed_.end())
            return found->second;
        return start.find_constant(address);
    }

    // The solution can have other numbers in a table than the program. Then these become a
    // condition, for the address that was used.
    void respect_constants(std::vector<Term> &conditions, const std::vector<Term> &all,
                           Environment &solution, const Witness &witness)
    {
        const StartMemory start(code_, witness);
        Evaluation evaluation(t_, solution);
        for (Term term : all)
        {
            if (term->op != Op::load)
                continue;
            Term first = term->of[0];
            while (first->op == Op::store)
                first = first->of[0];
            if (first->op != Op::memory || t_.name_of(first) != "memory")
                continue;
            const uint64_t address = evaluation.value_of(term->of[1]).low();
            std::vector<uint8_t> bytes;
            bool is_different = false;
            for (uint32_t at = 0; at < term->bits / 8u; ++at)
                if (const Snapshot::Byte byte = find_known(start, address + at))
                {
                    bytes.push_back(*byte);
                    is_different |= *byte != solution.byte("memory", address + at);
                }
            if (!is_different)
                continue;
            const Term other =
                           t_.bit_not(t_.equal(term->of[1], t_.number(term->of[1]->bits, address))),
                       place = t_.number(term->of[1]->bits, address);
            // A load that goes beyond the table does not help.
            conditions.push_back(
                bytes.size() != term->bits / 8u
                    ? other
                    : t_.bit_or(other, t_.equal(t_.keep(Op::load, term->bits, {first, place}),
                                                t_.number(Number::from_bytes(bytes.data(),
                                                                             bytes.size())))));
        }
    }

    // Whether execution takes the path. Otherwise there can be more conditions.
    bool execute(Step &step, std::shared_ptr<Witness> witness, std::vector<Term> &conditions)
    {
        // What the function does after the path is also of use.
        Follower follower(model_, *witness);
        ModelMachine machine(model_, follower, std::make_shared<StartMemory>(code_, *witness),
                             preparation_);
        for (const Register *each : registers_)
        {
            const uint32_t bits = each->place.size * 8;
            const auto found = witness->registers.find(each->name);
            machine.set_input(each->name, bits,
                              each->place.offset == code_.stack_pointer
                                  ? Number(bits, options_.stack)
                              : found == witness->registers.end() ? Number(bits)
                                                                  : found->second);
        }
        const ModelMachine::Outcome outcome = machine.run(step.length + more_nodes);
        if (outcome.kind == ModelMachine::Outcome::Kind::returns ||
            outcome.kind == ModelMachine::Outcome::Kind::jumps)
            follower.ways.push_back({follower.node, Ways::Way::leaves});
        if (follower.ways.size() > follower.most_ways)
            follower.ways.resize(follower.most_ways);
        witness->ways = std::move(follower.ways);
        bool is_useful = false;
        for (const Ways::Way &way : witness->ways)
            if (known_.insert(way).second)
            {
                result_.found.emplace(way, witness);
                result_.open.erase(way);
                is_useful = true;
            }
        if (is_useful)
            add_visits(witness);
        bool is_taken = true;
        for (const Step *at = &step; is_taken && at->before; at = at->before)
            is_taken = takes(witness.get(), *at);
        if (is_taken)
            return true;
        // Everything that the path needs besides its conditions.
        const auto require = [&](Term needed)
        {
            needed = decide(needed, step);
            if (needed->op != Op::number && !needs_anything(needed) &&
                std::find(conditions.begin(), conditions.end(), needed) == conditions.end())
                conditions.push_back(needed);
        };
        for (const Step *at = step.before; at; at = at->before)
        {
            const Context &context = *at->context;
            if (follower.refuted)
                for (const Assumption::Condition &each : follower.refuted->conditions)
                    if (each.place == Ranges::everywhere || each.place == context.node)
                        require(replace(context, each.term));
            if (follower.forbidden && context.time == follower.most_ways)
            {
                // Somewhere else than in the memory that never changes.
                const Term address = replace(context, follower.forbidden->address);
                const uint64_t more = follower.forbidden->value->bits / 8 - 1;
                require(t_.bit_not(
                    t_.below(t_.add(address, more - follower.constant->address - options_.distance),
                             t_.number(address->bits, follower.constant->bytes.size() + more))));
            }
        }
        return false;
    }

    static constexpr size_t unreachable = ~size_t(0);
    // All ways have their turn with a part of the limits, and then with four times as much.
    static constexpr size_t largest_part = 16;
    // For each path.
    static constexpr size_t most_rounds = 24;
    static constexpr size_t late_steps = 20, last_rest = 1000000, more_nodes = 200;
    // Of a node, and how many of them belong to one input.
    static constexpr size_t most_visits = 24, most_visits_of_input = 3;

    const Code &code_;
    const Model &model_;
    const WitnessOptions &options_;
    const std::shared_ptr<const ModelMachine::Preparation> preparation_ =
        std::make_shared<ModelMachine::Preparation>(model_);
    const std::vector<const Register *> registers_ = list_large_registers(code_);
    // Bytes with a value that somebody has given, by their address while the program runs.
    std::map<uint64_t, uint8_t> fixed_;
    std::vector<std::vector<uint32_t>> before_;
    // Inputs and memory of the model that get their value from it, and those from elsewhere.
    std::unordered_set<Term> calculated_;
    std::unordered_map<uint32_t, std::vector<Term>> invented_;
    // Those of all paths.
    Terms t_;
    std::unordered_map<Term, bool> needs_anything_;
    std::unordered_map<Term, std::vector<Term>> subjects_;
    Search search_;
    // Of the next question.
    Limits limits_;
    // The input with which the search began.
    std::shared_ptr<const Witness> last_;
    std::deque<Step> steps_;
    size_t searches_ = 0;
    // For each node, some of its visits.
    std::deque<Visit> all_visits_;
    std::vector<std::vector<const Visit *>> visits_;
    std::set<Ways::Way> known_;
    Witnesses result_;
    Deadline end_;
};
} // namespace

const char *name_of(Witnesses::Reason reason)
{
    switch (reason)
    {
    case Witnesses::Reason::undecided:
        return "undecided";
    case Witnesses::Reason::no_path:
        return "no path";
    case Witnesses::Reason::limit:
        return "limit";
    }
    return "";
}

Witnesses find_witnesses(const Description &description, const WitnessOptions &options)
{
    return Finder(description, options).run();
}
} // namespace chernobog::symbolic
