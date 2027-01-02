#include "model.hpp"

namespace chernobog::symbolic
{
Model::Model(const Code &described) : code(&described), inputs(terms, described), start(inputs)
{
    nodes.resize(described.blocks.size());
    terms.fix_program(described.is_fixed);
    terms.read_constant = [this](uint64_t address, uint32_t bits) -> Term
    {
        const std::optional<ConstantValue> found = symbolic::read_constant(*code, address, bits);
        if (!found)
            return nullptr;
        return found->is_address ? terms.address(bits, found->number.low())
                                 : terms.number(found->number);
    };
    const uint32_t bits = described.address_bits;
    stack = start.read({described.stack_pointer, bits / 8});
    return_address = terms.load(start.memory, stack, bits);
    terms.start = start.memory;
    for (const Fixed &each : described.fixed)
    {
        const Term value = each.value.is_address ? terms.address(bits, each.value.number.low())
                                                 : terms.number(each.value.number);
        if (each.kind == Fixed::Kind::place)
            start.write(each.place.offset, value);
        else if (each.kind != Fixed::Kind::constant)
            terms.fixed.emplace_back(each.kind == Fixed::Kind::slot
                                         ? terms.add(stack, each.address)
                                         : terms.address(bits, each.address),
                                     value);
    }
}

std::string to_text(const Model &model)
{
    const Terms &t = model.terms;
    std::string text;
    const auto write = [&](const std::string &line) { text += line + "\n"; };
    // Deep terms get a number, and a line of their own before it is used.
    constexpr uint32_t most_depth = 4;
    std::unordered_set<Term> written;
    const std::function<std::string(Term)> show = [&](Term term) -> std::string
    {
        if (!term)
            return "nothing";
        if (term->depth <= most_depth)
            return to_text(t, term);
        const std::string name = "#" + std::to_string(term->number);
        if (written.insert(term).second)
        {
            const std::string meaning = to_text(t, term, show);
            write("    " + name + " = " + meaning);
        }
        return name;
    };
    for (size_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        if (!node.is_reached)
            continue;
        write("node " + std::to_string(number));
        for (const Variable &variable : node.variables)
            write("  variable " + show(variable.term) +
                  (variable.address ? " at " + show(variable.address) : "") +
                  (variable.object ? " from " + show(variable.object) : ""));
        if (node.memory)
            write("  variable " + show(node.memory));
        for (Term fact : node.facts)
            write("  fact " + show(fact));
        for (const Effect &effect : node.effects)
            if (effect.kind == Effect::Kind::store)
                write("  store " + show(effect.address) + " " + show(effect.value));
            else
            {
                std::string line = "  call " + effect.call->name + " " + show(effect.target);
                for (Term argument : effect.arguments)
                    line += " " + show(argument);
                for (const auto *values : {&effect.more, &effect.others})
                    for (const auto &[place, value] : *values)
                        line += " " + model.code->name_of(place) + ": " + show(value);
                write(line);
            }
        for (const ModelEdge &edge : node.edges)
        {
            write("  " + std::string(edge.goes_back ? "back " : "") + "to " +
                  std::to_string(edge.target) + " if " + show(edge.condition) +
                  (edge.proved ? ", so " + show(edge.proved) : ""));
            for (size_t at = 0; at < edge.values.size(); ++at)
                write("    " + show(model.nodes[edge.target].variables[at].term) + " = " +
                      show(edge.values[at]));
        }
        for (const ModelEdge &edge : node.impossible)
            write("  never to " + std::to_string(edge.target) + ", when " + show(edge.condition));
        if (node.leave == ModelNode::Leave::no && node.leave_condition)
            write("  never leaves, when " + show(node.leave_condition));
        if (node.leave == ModelNode::Leave::returns)
            write("  return if " + show(node.leave_condition));
        else if (node.leave == ModelNode::Leave::jumps)
            write("  jump " + show(node.leave_target) + " if " + show(node.leave_condition));
    }
    for (const Assumption &assumption : model.regions.assumptions())
    {
        write(std::string("assumption ") + name_of(assumption.kind) + " " +
              show(assumption.object) + " " + show(assumption.pointer));
        for (const Assumption::Condition &each : assumption.conditions)
            write("  needs " + show(each.term) +
                  (each.place == Ranges::everywhere ? "" : " in " + std::to_string(each.place)));
    }
    return text;
}
} // namespace chernobog::symbolic
