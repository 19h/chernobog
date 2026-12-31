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
        bytes_.insert(before_->bytes_.begin(), before_->bytes_.end());
    layers_ = 1;
}

uint8_t Snapshot::read(uint64_t address) const
{
    for (const Snapshot *at = this; at; at = at->before_.get())
    {
        if (const auto found = at->bytes_.find(address); found != at->bytes_.end())
            return found->second;
        if (!at->before_ && at != this)
            return at->read(address);
    }
    return 0;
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
    std::vector<Term> conditions;
    for (const Assumption &assumption : model.regions.assumptions())
        for (const Assumption::Condition &each : assumption.conditions)
            conditions.push_back(each.term);
    terms_of_conditions_ = list_terms(conditions);
    std::vector<std::vector<uint32_t>> next;
    for (const Block &block : model.code->blocks)
    {
        next.emplace_back();
        for (const Block::Target &target : block.targets)
            next.back().push_back(target.block);
    }
    const Graph graph(std::move(next));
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

void ModelMachine::set_input(const std::string &name, const Number &value)
{
    inputs_.insert_or_assign({name, value.bits()}, value);
}

Number ModelMachine::input(const std::string &name, uint32_t bits)
{
    const auto found = inputs_.find({name, bits});
    return found == inputs_.end() ? outside_.invent(node_, name, bits) : found->second;
}

uint8_t ModelMachine::byte(const std::string &memory, uint64_t address)
{
    const auto found = memories_.find(memory);
    if (found == memories_.end())
        return uint8_t(outside_.invent(node_, memory + ":" + std::to_string(address), 8).low());
    return found->second->read(address);
}

Number ModelMachine::named(const std::string &name, uint32_t bits, const std::vector<Number> &of)
{
    return outside_.named(name, bits, of);
}

Snapshot::Pointer ModelMachine::store(Term memory)
{
    std::vector<Term> stores;
    for (; memory->op != Op::memory;)
        if (memory->op == Op::choose)
            memory = memory->of[evaluation_->value_of(memory->of[0]).is_zero() ? 2 : 1];
        else
        {
            stores.push_back(memory);
            memory = memory->of[0];
        }
    const Snapshot::Pointer before = memories_.at(model_.terms.name_of(memory));
    if (stores.empty())
        return before;
    const auto after = std::make_shared<Snapshot>(before);
    for (size_t number = stores.size(); number-- != 0;)
    {
        const uint64_t address = evaluation_->value_of(stores[number]->of[1]).low();
        const Number value = evaluation_->value_of(stores[number]->of[2]);
        for (uint32_t at = 0; at < value.bits() / 8; ++at)
        {
            uint64_t place = address + at;
            if (model_.code->address_bits < 64)
                place &= mask_of(model_.code->address_bits);
            after->write(place, uint8_t(extract(value, at * 8, 8).low()));
        }
    }
    return after;
}

const Assumption *ModelMachine::find_refuted()
{
    // Those with values that exist, or that make no difference.
    std::unordered_set<Term> defined;
    const auto is_defined = [&](Term term) { return defined.count(term) != 0; };
    const auto find = [&](Term term)
    {
        switch (term->op)
        {
        case Op::input:
            return inputs_.count({model_.terms.name_of(term), term->bits}) != 0;
        case Op::memory:
            return memories_.count(model_.terms.name_of(term)) != 0;
        case Op::choose:
            return is_defined(term->of[0]) &&
                   is_defined(term->of[evaluation_->value_of(term->of[0]).is_zero() ? 2 : 1]);
        case Op::bit_and:
        case Op::bit_or:
            if (term->bits == 1 && std::any_of(term->of.begin(), term->of.end(),
                                               [&](Term each)
                                               {
                                                   return is_defined(each) &&
                                                          evaluation_->value_of(each).is_zero() ==
                                                              (term->op == Op::bit_and);
                                               }))
                return true;
            break;
        default:
            break;
        }
        return std::all_of(term->of.begin(), term->of.end(), is_defined);
    };
    for (Term term : terms_of_conditions_)
        if (find(term))
            defined.insert(term);
    const Assumption *found = nullptr;
    for (const Assumption &assumption : model_.regions.assumptions())
        for (const Assumption::Condition &each : assumption.conditions)
            if ((each.place == node_ || each.place == Ranges::everywhere) &&
                is_defined(each.term) && evaluation_->value_of(each.term).is_zero())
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
    Environment &environment = *this;
    const auto begin = [&]
    { evaluation_ = std::make_unique<Evaluation>(model_.terms, environment); };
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
                set_input(model_.terms.name_of(term),
                          outside_.invent(node_, model_.terms.name_of(term), term->bits));
        begin();
        for (const Effect &effect : node.effects)
        {
            if (effect.kind != Effect::Kind::call)
                continue;
            std::vector<Number> arguments, results;
            for (Term argument : effect.arguments)
                arguments.push_back(evaluation_->value_of(argument));
            const uint64_t target = effect.target ? evaluation_->value_of(effect.target).low() : 0;
            const Snapshot::Pointer after =
                outside_.call(node_, effect, target, arguments, store(effect.before), results);
            for (size_t at = 0; at < effect.results.size(); ++at)
                set_input(model_.terms.name_of(effect.results[at].second), results.at(at));
            if (effect.after != effect.before)
                memories_[model_.terms.name_of(effect.after)] = after;
            begin();
        }
        if (!outcome.refuted)
            outcome.refuted = find_refuted();
        outside_.visit(node_, node, *evaluation_, outcome.refuted);
        if (node.leave != ModelNode::Leave::no &&
            !evaluation_->value_of(node.leave_condition).is_zero())
        {
            outcome.kind = node.leave == ModelNode::Leave::returns ? Outcome::Kind::returns
                                                                   : Outcome::Kind::jumps;
            outcome.target = evaluation_->value_of(node.leave_target).low();
            return outcome;
        }
        const ModelEdge *next = nullptr;
        for (const ModelEdge &edge : node.edges)
            if (!evaluation_->value_of(edge.condition).is_zero())
            {
                next = &edge;
                break;
            }
        if (!next)
        {
            outcome.kind = model_.code->blocks[node_].end == Block::End::stop ? Outcome::Kind::stops
                                                                              : Outcome::Kind::lost;
            return outcome;
        }
        // All variables change at once.
        const ModelNode &target = model_.nodes[next->target];
        std::vector<std::pair<Term, Number>> values;
        for (size_t at = 0; at < target.variables.size(); ++at)
            values.emplace_back(target.variables[at].term,
                                evaluation_->value_of(next->values.at(at)));
        const Snapshot::Pointer memory = next->memory ? store(next->memory) : nullptr;
        if (next->goes_back)
            // What the last round has calculated is gone.
            for (Term term : inside_[next->target])
            {
                const std::string &name = model_.terms.name_of(term);
                if (term->op == Op::memory)
                    memories_.erase(name);
                else
                    inputs_.erase({name, term->bits});
            }
        for (const auto &[term, value] : values)
            set_input(model_.terms.name_of(term), value);
        if (memory)
            memories_[model_.terms.name_of(target.memory)] = memory;
        node_ = next->target;
    }
    outcome.kind = Outcome::Kind::goes_on;
    return outcome;
}

Number ModelMachine::read(Place place)
{
    return evaluation_->value_of(model_.nodes[node_].end->read(place));
}

uint8_t ModelMachine::read_memory(uint64_t address)
{
    if (!last_)
        last_ = store(model_.nodes[node_].end->memory);
    return last_->read(address);
}
} // namespace chernobog::symbolic
