#include "model_machine.hpp"
#include "graph.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
Snapshot::Snapshot(Pointer before) : before_(std::move(before))
{
    if (!before_)
        return;
    layers_ = before_->layers_ + 1;
    if (layers_ <= most_layers)
        return;
    // Newer ones come first, and stay.
    for (; before_->before_; before_ = before_->before_)
    {
        if (!is_forgotten_)
            bytes_.insert(before_->bytes_.begin(), before_->bytes_.end());
        is_forgotten_ |= before_->is_forgotten_;
    }
    layers_ = 1;
}

Snapshot::Byte Snapshot::read(uint64_t address) const
{
    for (const Snapshot *at = this; at; at = at->before_.get())
    {
        if (const auto found = at->bytes_.find(address); found != at->bytes_.end())
            return found->second;
        if (at->is_forgotten_)
            return std::nullopt;
        if (!at->before_ && at != this)
            return at->read(address);
    }
    return uint8_t(0);
}

ModelMachine::ModelMachine(const Model &model, Outside &outside, Snapshot::Pointer memory)
    : model_(model), outside_(outside)
{
    memories_["memory"] = std::move(memory);
    std::unordered_set<Term> known;
    for (const ModelNode &node : model.nodes)
    {
        for (const Variable &variable : node.variables)
            known.insert(variable.term);
        for (const Effect &effect : node.effects)
            for (const auto &[place, result] : effect.results)
                known.insert(result);
    }
    for (const auto &[term, node] : model.defined_in)
        if (term->op == Op::input && known.count(term) == 0)
            invented_[node].push_back(term);
    for (auto &[node, terms] : invented_)
        std::sort(terms.begin(), terms.end(), IsOlder());
    std::map<uint32_t, std::vector<Term>> conditions;
    for (const Assumption &assumption : model.regions.assumptions())
        for (const Assumption::Condition &each : assumption.conditions)
            conditions[each.place].push_back(each.term);
    for (const auto &[place, terms] : conditions)
        terms_of_conditions_.emplace(place, list_terms(terms));
    const Graph graph = make_graph(*model.code);
    for (uint32_t node : graph.order())
        if (graph.is_head(node))
        {
            const std::vector<uint32_t> loop = graph.list_loop(node);
            // Those that a loop with several entries has before this node keep their values.
            std::unordered_set<uint32_t> nodes;
            for (uint32_t each : loop)
                if (graph.goes_back(each, node))
                    nodes.insert(each);
            for (const auto &[term, defined] : model.defined_in)
                if (nodes.count(defined) != 0)
                    inside_[node].push_back(term);
        }
}

void ModelMachine::set_input(const std::string &name, uint32_t bits, const MaybeNumber &value)
{
    inputs_.insert_or_assign({name, bits}, value);
}

MaybeNumber ModelMachine::find_input(const std::string &name, uint32_t bits)
{
    const auto found = inputs_.find({name, bits});
    return found == inputs_.end() ? outside_.invent(node_, name, bits) : found->second;
}

Snapshot::Byte ModelMachine::find_byte(const std::string &memory, uint64_t address)
{
    if (const auto found = memories_.find(memory); found != memories_.end())
        return found->second->read(address);
    const MaybeNumber any = outside_.invent(node_, memory + ":" + std::to_string(address), 8);
    return any ? Snapshot::Byte(uint8_t(any->low())) : std::nullopt;
}

void ModelMachine::begin()
{
    PartialEnvironment &environment = *this;
    evaluation_ = std::make_unique<Evaluation>(model_.terms, environment);
    for (const auto &[term, value] : learned_)
        evaluation_->give(term, value);
}

void ModelMachine::remember()
{
    for (const auto &[term, value] : evaluation_->given())
        if (term->op == Op::input)
            set_input(model_.terms.name_of(term), term->bits, value);
        else
            learned_.insert_or_assign(term, value);
}

bool ModelMachine::holds(Term condition)
{
    const MaybeNumber value = evaluation_->find(condition);
    return value && !value->is_zero();
}

Snapshot::Pointer ModelMachine::store(Term memory)
{
    std::vector<Term> stores;
    bool is_known = true;
    while (memory->op != Op::memory)
        if (memory->op == Op::choose)
        {
            const MaybeNumber condition = evaluation_->find(memory->of[0]);
            // Nobody knows which of the two it is.
            if (!condition)
            {
                is_known = false;
                break;
            }
            memory = memory->of[condition->is_zero() ? 2 : 1];
        }
        else
        {
            stores.push_back(memory);
            memory = memory->of[0];
        }
    const Snapshot::Pointer before =
        is_known ? memories_.at(model_.terms.name_of(memory)) : memories_.at("memory");
    if (stores.empty() && is_known)
        return before;
    const auto after = std::make_shared<Snapshot>(before);
    if (!is_known)
        after->forget();
    for (size_t number = stores.size(); number-- != 0;)
    {
        const MaybeNumber address = evaluation_->find(stores[number]->of[1]);
        const MaybeNumber value = evaluation_->find(stores[number]->of[2]);
        if (!address)
        {
            after->forget();
            continue;
        }
        for (uint32_t at = 0; at < stores[number]->of[2]->bits / 8u; ++at)
        {
            uint64_t place = address->low() + at;
            if (model_.code->address_bits < 64)
                place &= mask_of(model_.code->address_bits);
            after->write(place, value ? Snapshot::Byte(uint8_t(extract(*value, at * 8, 8).low()))
                                      : std::nullopt);
        }
    }
    return after;
}

const Assumption *ModelMachine::find_refuted()
{
    // Those with values that exist, or that make no difference.
    std::unordered_set<Term> defined;
    const auto is_defined = [&](Term term) { return defined.count(term) != 0; };
    const auto is_zero = [&](Term term)
    {
        const MaybeNumber value = evaluation_->find(term);
        return value && value->is_zero();
    };
    const auto find = [&](Term term)
    {
        switch (term->op)
        {
        case Op::input:
            return inputs_.count({model_.terms.name_of(term), term->bits}) != 0;
        case Op::memory:
            return memories_.count(model_.terms.name_of(term)) != 0;
        case Op::choose:
            return is_defined(term->of[0]) && is_defined(term->of[is_zero(term->of[0]) ? 2 : 1]);
        case Op::bit_and:
        case Op::bit_or:
            if (term->bits == 1 && std::any_of(term->of.begin(), term->of.end(),
                                               [&](Term each)
                                               {
                                                   return is_defined(each) &&
                                                          (term->op == Op::bit_and ? is_zero(each)
                                                                                   : holds(each));
                                               }))
                return true;
            break;
        default:
            break;
        }
        return std::all_of(term->of.begin(), term->of.end(), is_defined);
    };
    for (uint32_t place : {Ranges::everywhere, node_})
        if (const auto here = terms_of_conditions_.find(place); here != terms_of_conditions_.end())
            for (Term term : here->second)
                if (!is_defined(term) && find(term))
                    defined.insert(term);
    const Assumption *found = nullptr;
    for (const Assumption &assumption : model_.regions.assumptions())
        for (const Assumption::Condition &each : assumption.conditions)
            if ((each.place == node_ || each.place == Ranges::everywhere) &&
                is_defined(each.term) && is_zero(each.term))
            {
                // An address that left its object explains those that seem to be in it.
                if (assumption.kind == Assumption::Kind::inside)
                    return &assumption;
                found = found ? found : &assumption;
            }
    return found;
}

ModelMachine::Outcome ModelMachine::run(size_t most_nodes)
{
    Outcome outcome;
    for (size_t count = 0; count < most_nodes; ++count)
    {
        const ModelNode &node = model_.nodes[node_];
        outcome.node = node_;
        if (!node.is_reached)
        {
            outcome.kind = Outcome::Kind::lost;
            return outcome;
        }
        if (const auto found = invented_.find(node_); found != invented_.end())
            for (Term term : found->second)
                set_input(model_.terms.name_of(term), term->bits,
                          outside_.invent(node_, model_.terms.name_of(term), term->bits));
        begin();
        for (const Effect &effect : node.effects)
        {
            if (effect.kind != Effect::Kind::call)
                continue;
            std::vector<MaybeNumber> results;
            const Snapshot::Pointer after =
                outside_.call(node_, effect, *evaluation_, store(effect.before), results);
            for (size_t at = 0; at < effect.results.size(); ++at)
            {
                const Term result = effect.results[at].second;
                set_input(model_.terms.name_of(result), result->bits, results.at(at));
            }
            if (effect.after != effect.before)
                memories_[model_.terms.name_of(effect.after)] = after;
            begin();
        }
        if (!outcome.refuted)
            outcome.refuted = find_refuted();
        outside_.visit(node_, node, *evaluation_, outcome.refuted);
        std::optional<uint32_t> way;
        bool is_known = true;
        const auto add = [&](uint32_t number, Term condition)
        {
            if (!way && holds(condition))
                way = number;
            is_known = is_known && evaluation_->find(condition);
        };
        if (node.leave != ModelNode::Leave::no)
            add(Outside::leaves, node.leave_condition);
        for (const ModelEdge &edge : node.edges)
            add(edge.way, edge.condition);
        if (!way && !is_known)
            way = outside_.choose(node_, node, *evaluation_);
        remember();
        if (!way)
        {
            outcome.kind = !is_known ? Outcome::Kind::unknown
                           : model_.code->blocks[node_].end == Block::End::stop
                               ? Outcome::Kind::stops
                               : Outcome::Kind::lost;
            return outcome;
        }
        if (*way == Outside::leaves)
        {
            outcome.kind = node.leave == ModelNode::Leave::returns ? Outcome::Kind::returns
                                                                   : Outcome::Kind::jumps;
            outcome.target = evaluation_->find(node.leave_target);
            return outcome;
        }
        const auto next = std::find_if(node.edges.begin(), node.edges.end(),
                                       [&](const ModelEdge &edge) { return edge.way == *way; });
        // All variables change at once.
        const ModelNode &target = model_.nodes[next->target];
        outside_.enter(*next, target, *evaluation_);
        std::vector<std::pair<Term, MaybeNumber>> values;
        for (size_t at = 0; at < target.variables.size(); ++at)
            values.emplace_back(target.variables[at].term, evaluation_->find(next->values.at(at)));
        const Snapshot::Pointer memory = next->memory ? store(next->memory) : nullptr;
        if (next->goes_back)
        {
            // What the last round has calculated is gone.
            learned_.clear();
            for (Term term : inside_[next->target])
            {
                const std::string &name = model_.terms.name_of(term);
                if (term->op == Op::memory)
                    memories_.erase(name);
                else
                    inputs_.erase({name, term->bits});
            }
        }
        for (const auto &[term, value] : values)
            set_input(model_.terms.name_of(term), term->bits, value);
        if (memory)
            memories_[model_.terms.name_of(target.memory)] = memory;
        node_ = next->target;
    }
    outcome.kind = Outcome::Kind::goes_on;
    return outcome;
}

MaybeNumber ModelMachine::read(Place place)
{
    return evaluation_->find(model_.nodes[node_].end->read(place));
}

Snapshot::Byte ModelMachine::read_memory(uint64_t address)
{
    if (!last_)
        last_ = store(model_.nodes[node_].end->memory);
    return last_->read(address);
}
} // namespace chernobog::symbolic
