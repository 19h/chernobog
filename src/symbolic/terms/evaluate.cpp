#include "evaluate.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
MaybeNumber Evaluation::find(Term root)
{
    if (has_news_)
    {
        for (auto each = values_.begin(); each != values_.end();)
            each = each->second ? std::next(each) : values_.erase(each);
        has_news_ = false;
    }
    if (const auto found = values_.find(root); found != values_.end())
        return found->second;
    // Operands come first. Memory has no value, but the operands of its stores and choices are
    // needed by the loads from it.
    std::vector<Term> open{root};
    while (!open.empty())
    {
        const Term term = open.back();
        if (values_.count(term) != 0)
        {
            open.pop_back();
            continue;
        }
        const size_t count = open.size();
        for (Term operand : term->of)
            if (values_.count(operand) == 0)
                open.push_back(operand);
        if (open.size() != count)
            continue;
        values_.emplace(term, term->bits == 0 ? std::nullopt : calculate(term));
        open.pop_back();
    }
    return values_.at(root);
}

void Evaluation::give(Term term, const Number &value)
{
    values_.insert_or_assign(term, value);
    given_.emplace_back(term, value);
    has_news_ = true;
}

MaybeNumber Evaluation::calculate(Term term)
{
    std::vector<Number> of;
    size_t count = 0;
    for (Term operand : term->of)
        if (operand->bits != 0)
        {
            ++count;
            if (const MaybeNumber &value = values_.at(operand))
                of.push_back(*value);
        }
    const bool is_known = of.size() == count;
    switch (term->op)
    {
    case Op::number:
        return terms_.number_of(term);
    case Op::input:
        return environment_.find_input(terms_.name_of(term), term->bits);
    case Op::address:
        return Number(term->bits, environment_.locate(term->value));
    case Op::named:
        return is_known ? environment_.find_named(terms_.name_of(term), term->bits, of)
                        : std::nullopt;
    case Op::load:
    {
        const MaybeNumber &address = values_.at(term->of[1]);
        std::vector<uint8_t> bytes(term->bits / 8u);
        for (size_t at = 0; at < bytes.size(); ++at)
        {
            const Byte byte =
                address ? load(term->of[0], add(*address, Number(address->bits(), at)).low())
                        : Byte();
            if (!byte.value)
                return std::nullopt;
            bytes[at] = *byte.value;
        }
        return Number::from_bytes(bytes.data(), bytes.size());
    }
    case Op::choose:
        if (const MaybeNumber &condition = values_.at(term->of[0]))
            return values_.at(term->of[condition->is_zero() ? 2 : 1]);
        // It makes no difference.
        return values_.at(term->of[1]) == values_.at(term->of[2]) ? values_.at(term->of[1])
                                                                  : std::nullopt;
    case Op::bit_and:
    case Op::multiply:
        if (!is_known &&
            std::any_of(of.begin(), of.end(), [](const Number &each) { return each.is_zero(); }))
            return Number(term->bits);
        break;
    case Op::bit_or:
        if (!is_known &&
            std::any_of(of.begin(), of.end(), [](const Number &each) { return each.is_ones(); }))
            return Number::ones(term->bits);
        break;
    default:
        break;
    }
    return is_known ? MaybeNumber(calculate_term(term->op, term->bits, term->value, of))
                    : std::nullopt;
}

Evaluation::Byte Evaluation::load(Term memory, uint64_t address)
{
    for (;;)
        if (memory->op == Op::store)
        {
            const MaybeNumber &place = values_.at(memory->of[1]),
                              &value = values_.at(memory->of[2]);
            // It can be the same place.
            if (!place)
                return {std::nullopt, memory->of[1]};
            const uint64_t distance = subtract(Number(place->bits(), address), *place).low();
            if (distance < memory->of[2]->bits / 8u)
            {
                if (!value)
                    return {std::nullopt, memory->of[2]};
                return {uint8_t(extract(*value, uint32_t(distance) * 8, 8).low())};
            }
            memory = memory->of[0];
        }
        else if (memory->op == Op::choose)
        {
            const MaybeNumber &condition = values_.at(memory->of[0]);
            if (!condition)
                return {std::nullopt, memory->of[0]};
            memory = memory->of[condition->is_zero() ? 2 : 1];
        }
        else
            return {environment_.find_byte(terms_.name_of(memory), address)};
}

Term Evaluation::find_cause(Term term)
{
    for (;;)
    {
        if (find(term))
            return term;
        Term cause = nullptr;
        if (term->op == Op::choose)
        {
            const MaybeNumber condition = find(term->of[0]);
            cause = term->of[!condition ? 0 : condition->is_zero() ? 2 : 1];
        }
        else if (const MaybeNumber address =
                     term->op == Op::load ? find(term->of[1]) : std::nullopt)
        {
            for (uint32_t at = 0; at < term->bits / 8u; ++at)
                if (const Byte byte =
                        load(term->of[0], add(*address, Number(address->bits(), at)).low());
                    !byte.value)
                {
                    cause = byte.cause;
                    break;
                }
        }
        else
            for (Term operand : term->of)
                if (operand->bits != 0 && !find(operand))
                {
                    cause = operand;
                    break;
                }
        if (!cause)
            return term;
        term = cause;
    }
}
} // namespace chernobog::symbolic
