#include "evaluate.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
Evaluation::Entry &Evaluation::entry_of(Term term)
{
    Entry &entry = values_[term];
    entry.term = term;
    return entry;
}

MaybeNumber Evaluation::find(Term root)
{
    Entry &wanted = entry_of(root);
    if (wanted.is_current)
        return wanted.value;
    // Operands come first. Memory has no value, but the operands of its stores and choices are
    // needed by the loads from it.
    std::vector<Entry *> open{&wanted};
    while (!open.empty())
    {
        Entry &entry = *open.back();
        if (entry.is_current)
        {
            open.pop_back();
            continue;
        }
        const size_t count = open.size();
        for (Term operand : entry.term->of)
            if (Entry &of = entry_of(operand); !of.is_current)
                open.push_back(&of);
        if (open.size() != count)
            continue;
        refused_.reset();
        entry.value = entry.term->bits == 0 ? std::nullopt : calculate(entry.term);
        entry.is_current = true;
        if (refused_)
        {
            if (entry.missing == none)
            {
                entry.missing = uint32_t(missing_.size());
                missing_.emplace_back();
            }
            refused_->entry = &entry;
            missing_[entry.missing] = *refused_;
        }
        if (!entry.is_linked)
            link(entry);
        open.pop_back();
    }
    return wanted.value;
}

void Evaluation::link(Entry &entry)
{
    entry.is_linked = true;
    for (Term operand : entry.term->of)
    {
        Entry &of = values_.at(operand);
        uses_.push_back({&entry, of.first_use});
        of.first_use = uint32_t(uses_.size() - 1);
    }
}

void Evaluation::forget(Entry &entry)
{
    if (!entry.is_current)
        return;
    entry.is_current = false;
    std::vector<Entry *> open{&entry};
    while (!open.empty())
    {
        const Entry &each = *open.back();
        open.pop_back();
        if (each.is_watched)
            changed_.push_back(each.term);
        for (uint32_t use = each.first_use; use != none; use = uses_[use].next)
            if (Entry &user = *uses_[use].user; user.is_current && !user.is_given)
            {
                user.is_current = false;
                open.push_back(&user);
            }
    }
}

void Evaluation::change(Term term)
{
    const auto found = values_.find(term);
    if (found == values_.end())
        return;
    found->second.is_given = false;
    forget(found->second);
}

void Evaluation::forget_unknown()
{
    size_t count = 0;
    for (const Missing &each : missing_)
    {
        Entry &entry = *each.entry;
        entry.missing = none;
        if (!entry.is_current || entry.value)
            continue;
        if (each.memory
                ? environment_.find_byte(terms_.name_of(each.memory), each.address).has_value()
                : calculate(entry.term).has_value())
        {
            forget(entry);
            continue;
        }
        entry.missing = uint32_t(count);
        missing_[count++] = each;
    }
    missing_.resize(count);
}

void Evaluation::give(Term term, const Number &value)
{
    Entry &entry = entry_of(term);
    forget_unknown();
    forget(entry);
    entry.value = value;
    entry.is_current = entry.is_given = true;
    given_.emplace_back(term, value);
}

void Evaluation::watch(Term term)
{
    Entry &entry = entry_of(term);
    if (!entry.is_watched)
        changed_.push_back(term);
    entry.is_watched = true;
}

MaybeNumber Evaluation::calculate(Term term)
{
    std::vector<Number> of;
    size_t count = 0;
    for (Term operand : term->of)
        if (operand->bits != 0)
        {
            ++count;
            if (const MaybeNumber &value = current(operand))
                of.push_back(*value);
        }
    const bool is_known = of.size() == count;
    switch (term->op)
    {
    case Op::number:
        return terms_.number_of(term);
    case Op::input:
    case Op::named:
    {
        if (!is_known)
            return std::nullopt;
        const std::string &name = terms_.name_of(term);
        const MaybeNumber value = term->op == Op::input
                                      ? environment_.find_input(name, term->bits)
                                      : environment_.find_named(name, term->bits, of);
        if (!value)
            refused_.emplace();
        return value;
    }
    case Op::address:
        return Number(term->bits, environment_.locate(term->value));
    case Op::load:
    {
        const MaybeNumber &address = current(term->of[1]);
        std::vector<uint8_t> bytes(term->bits / 8u);
        for (size_t at = 0; at < bytes.size(); ++at)
        {
            if (!address)
                return std::nullopt;
            const uint64_t place = add(*address, Number(address->bits(), at)).low();
            const Byte byte = load(term->of[0], place);
            if (byte.memory)
                refused_ = Missing{nullptr, byte.memory, place};
            if (!byte.value)
                return std::nullopt;
            bytes[at] = *byte.value;
        }
        return Number::from_bytes(bytes.data(), bytes.size());
    }
    case Op::choose:
        if (const MaybeNumber &condition = current(term->of[0]))
            return current(term->of[condition->is_zero() ? 2 : 1]);
        // It makes no difference.
        return current(term->of[1]) == current(term->of[2]) ? current(term->of[1]) : std::nullopt;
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
            const MaybeNumber &place = current(memory->of[1]), &value = current(memory->of[2]);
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
            const MaybeNumber &condition = current(memory->of[0]);
            if (!condition)
                return {std::nullopt, memory->of[0]};
            memory = memory->of[condition->is_zero() ? 2 : 1];
        }
        else
        {
            const std::optional<uint8_t> value =
                environment_.find_byte(terms_.name_of(memory), address);
            return {value, nullptr, value ? nullptr : memory};
        }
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
