#include "evaluate.hpp"

namespace chernobog::symbolic
{
Number Evaluation::value_of(Term root)
{
    // The conditions of memory are operands, too, so everything is there when it is needed.
    for (Term term : list_terms({root}))
    {
        if (term->bits == 0 || values_.count(term))
            continue;
        std::vector<Number> of;
        for (Term operand : term->of)
            if (operand->bits != 0)
                of.push_back(values_.at(operand));
        Number value;
        switch (term->op)
        {
        case Op::number:
            value = terms_.number_of(term);
            break;
        case Op::input:
            value = environment_.input(terms_.name_of(term), term->bits);
            break;
        case Op::address:
            value = Number(term->bits, environment_.locate(term->value));
            break;
        case Op::named:
            value = environment_.named(terms_.name_of(term), term->bits, of);
            break;
        case Op::load:
        {
            std::vector<uint8_t> bytes(term->bits / 8u);
            for (size_t at = 0; at < bytes.size(); ++at)
                bytes[at] = load(term->of[0], add(of[0], Number(of[0].bits(), at)).low());
            value = Number::from_bytes(bytes.data(), bytes.size());
            break;
        }
        default:
            value = calculate_term(term->op, term->bits, term->value, of);
            break;
        }
        values_.emplace(term, value);
    }
    return values_.at(root);
}

uint8_t Evaluation::load(Term memory, uint64_t address)
{
    for (;;)
        if (memory->op == Op::store)
        {
            const Number &place = values_.at(memory->of[1]), &value = values_.at(memory->of[2]);
            const uint64_t distance = subtract(Number(place.bits(), address), place).low();
            if (distance < value.bits() / 8)
                return uint8_t(extract(value, uint32_t(distance) * 8, 8).low());
            memory = memory->of[0];
        }
        else if (memory->op == Op::choose)
            memory = memory->of[values_.at(memory->of[0]).is_zero() ? 2 : 1];
        else
            return environment_.byte(terms_.name_of(memory), address);
}
} // namespace chernobog::symbolic
