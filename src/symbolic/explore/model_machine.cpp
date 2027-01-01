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

ModelMachine::Preparation::Preparation(const Model &model)
{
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
            invented[node].push_back(term);
    for (auto &[node, terms] : invented)
        std::sort(terms.begin(), terms.end(), IsOlder());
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
                    inside[node].push_back(term);
        }
    std::vector<Term> always;
    const std::vector<Assumption> &assumptions = model.regions.assumptions();
    for (size_t number = 0; number < assumptions.size(); ++number)
        for (const Assumption::Condition &each : assumptions[number].conditions)
            if (each.place == Ranges::everywhere)
            {
                everywhere[each.term].push_back(number);
                always.push_back(each.term);
            }
            else
                here[each.place].push_back({number, each.term});

    // Nodes with a larger number are executed later, apart from the next rounds of loops. For
    // each term, the last one of the inputs without which nobody knows its value.
    std::vector<uint32_t> places(model.nodes.size());
    for (uint32_t place = 0; place < graph.order().size(); ++place)
        places[graph.order()[place]] = place + 1;
    struct Last
    {
        uint32_t place = 0;
        Term input = nullptr;
    };
    const auto earlier = [](const Last &a, const Last &b) { return b.place < a.place ? b : a; };
    const auto later = [](const Last &a, const Last &b) { return b.place > a.place ? b : a; };
    std::unordered_map<Term, Last> lasts;
    for (Term term : list_terms(always))
    {
        Last last;
        const auto of = [&](size_t operand) { return lasts.at(term->of[operand]); };
        switch (term->op)
        {
        case Op::input:
            if (const auto found = model.defined_in.find(term); found != model.defined_in.end())
                last = {places[found->second], term};
            break;
        case Op::load:
            last = of(1);
            break;
        case Op::choose:
            last = earlier(of(0), later(of(1), of(2)));
            break;
        // One operand can decide.
        case Op::bit_and:
        case Op::bit_or:
        case Op::multiply:
            last = of(0);
            for (size_t operand = 1; operand < term->of.size(); ++operand)
                last = earlier(last, of(operand));
            break;
        default:
            for (size_t operand = 0; operand < term->of.size(); ++operand)
                last = later(last, of(operand));
            break;
        }
        lasts.emplace(term, last);
    }
    for (const auto &[term, numbers] : everywhere)
        starts_with[lasts.at(term).input].push_back(term);
}

ModelMachine::ModelMachine(const Model &model, Outside &outside, Snapshot::Pointer memory,
                           std::shared_ptr<const Preparation> preparation)
    : model_(model), outside_(outside), preparation_(std::move(preparation)),
      evaluation_(model.terms, *this)
{
    if (!preparation_)
        preparation_ = std::make_shared<Preparation>(model);
    memories_["memory"] = std::move(memory);
    begin(nullptr);
}

void ModelMachine::set_input(const std::string &name, uint32_t bits, const MaybeNumber &value)
{
    inputs_.insert_or_assign({name, bits}, value);
}

void ModelMachine::set(Term input, const MaybeNumber &value)
{
    const auto [found, is_new] =
        inputs_.try_emplace({model_.terms.name_of(input), input->bits}, value);
    if (!is_new && found->second == value)
        return;
    found->second = value;
    begin(input);
}

void ModelMachine::set(Term memory, Snapshot::Pointer value)
{
    memories_[model_.terms.name_of(memory)] = std::move(value);
    begin(memory);
}

void ModelMachine::begin(Term term)
{
    if (term)
        evaluation_.change(term);
    const auto found = preparation_->starts_with.find(term);
    if (found != preparation_->starts_with.end())
        for (Term condition : found->second)
            evaluation_.watch(condition);
}

MaybeNumber ModelMachine::find_input(const std::string &name, uint32_t bits)
{
    const auto found = inputs_.find({name, bits});
    return found == inputs_.end() ? std::nullopt : found->second;
}

Snapshot::Byte ModelMachine::find_byte(const std::string &memory, uint64_t address)
{
    const auto found = memories_.find(memory);
    return found == memories_.end() ? std::nullopt : found->second->read(address);
}

void ModelMachine::remember()
{
    for (const auto &[term, value] : evaluation_.take_given())
        if (term->op == Op::input)
            set_input(model_.terms.name_of(term), term->bits, value);
        else
            learned_.push_back(term);
}

bool ModelMachine::holds(Term condition)
{
    const MaybeNumber value = evaluation_.find(condition);
    return value && !value->is_zero();
}

Snapshot::Pointer ModelMachine::store(Term memory)
{
    std::vector<Term> stores;
    bool is_known = true;
    while (memory->op != Op::memory)
        if (memory->op == Op::choose)
        {
            const MaybeNumber condition = evaluation_.find(memory->of[0]);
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
        const MaybeNumber address = evaluation_.find(stores[number]->of[1]);
        const MaybeNumber value = evaluation_.find(stores[number]->of[2]);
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
    const std::vector<Assumption> &assumptions = model_.regions.assumptions();
    std::optional<size_t> found;
    const auto add = [&](size_t number)
    {
        // An address that left its object explains those that seem to be in it.
        const auto rank = [&](size_t each)
        { return std::pair(assumptions[each].kind != Assumption::Kind::inside, each); };
        if (!found || rank(number) < rank(*found))
            found = number;
    };
    const auto is_zero = [&](Term term)
    {
        const MaybeNumber value = evaluation_.find(term);
        return value && value->is_zero();
    };
    for (Term term : evaluation_.take_changed())
        if (is_zero(term))
            for (size_t number : preparation_->everywhere.at(term))
                add(number);
    if (const auto here = preparation_->here.find(node_); here != preparation_->here.end())
        for (const Preparation::Check &each : here->second)
            if (is_zero(each.term))
                add(each.assumption);
    return found ? &assumptions[*found] : nullptr;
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
        if (const auto found = preparation_->invented.find(node_);
            found != preparation_->invented.end())
            for (Term term : found->second)
                set(term, outside_.invent(node_, model_.terms.name_of(term), term->bits));
        if (outside_.learns())
            evaluation_.forget_unknown();
        for (const Effect &effect : node.effects)
        {
            if (effect.kind != Effect::Kind::call)
                continue;
            std::vector<MaybeNumber> results;
            const Snapshot::Pointer after =
                outside_.call(node_, effect, evaluation_, store(effect.before), results);
            for (size_t at = 0; at < effect.results.size(); ++at)
                set(effect.results[at].second, results.at(at));
            if (effect.after != effect.before)
                set(effect.after, after);
        }
        if (!outcome.refuted)
            outcome.refuted = find_refuted();
        outside_.visit(node_, node, evaluation_, outcome.refuted);
        std::optional<uint32_t> way;
        bool is_known = true;
        const auto add = [&](uint32_t number, Term condition)
        {
            if (!way && holds(condition))
                way = number;
            is_known = is_known && evaluation_.find(condition);
        };
        if (node.leave != ModelNode::Leave::no)
            add(Outside::leaves, node.leave_condition);
        for (const ModelEdge &edge : node.edges)
            add(edge.way, edge.condition);
        if (!way && !is_known)
            way = outside_.choose(node_, node, evaluation_);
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
            outcome.target = evaluation_.find(node.leave_target);
            return outcome;
        }
        const auto next = std::find_if(node.edges.begin(), node.edges.end(),
                                       [&](const ModelEdge &edge) { return edge.way == *way; });
        // All variables change at once.
        const ModelNode &target = model_.nodes[next->target];
        outside_.enter(*next, target, evaluation_);
        std::vector<std::pair<Term, MaybeNumber>> values;
        for (size_t at = 0; at < target.variables.size(); ++at)
            values.emplace_back(target.variables[at].term, evaluation_.find(next->values.at(at)));
        const Snapshot::Pointer memory = next->memory ? store(next->memory) : nullptr;
        const auto inside = preparation_->inside.find(next->target);
        if (next->goes_back && inside != preparation_->inside.end())
        {
            // What the last round has calculated is gone.
            for (Term term : std::exchange(learned_, {}))
                evaluation_.change(term);
            for (Term term : inside->second)
            {
                const std::string &name = model_.terms.name_of(term);
                if ((term->op == Op::memory ? memories_.erase(name)
                                            : inputs_.erase({name, term->bits})) != 0)
                    evaluation_.change(term);
            }
        }
        for (const auto &[term, value] : values)
            set(term, value);
        if (memory)
            set(target.memory, memory);
        node_ = next->target;
    }
    outcome.kind = Outcome::Kind::goes_on;
    return outcome;
}

MaybeNumber ModelMachine::read(Place place)
{
    return evaluation_.find(model_.nodes[node_].end->read(place));
}

Snapshot::Byte ModelMachine::read_memory(uint64_t address)
{
    if (!last_)
        last_ = store(model_.nodes[node_].end->memory);
    return last_->read(address);
}
} // namespace chernobog::symbolic
