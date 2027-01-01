#include "state.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
std::vector<const Register *> list_large_registers(const Code &code)
{
    std::vector<const Register *> registers, found;
    for (const Register &each : code.registers)
        registers.push_back(&each);
    std::stable_sort(registers.begin(), registers.end(), [](const Register *a, const Register *b)
                     { return a->place.size > b->place.size; });
    std::vector<bool> is_used(code.register_bytes, false);
    for (const Register *each : registers)
    {
        const auto first = is_used.begin() + each->place.offset;
        if (std::find(first, first + each->place.size, true) != first + each->place.size)
            continue;
        std::fill_n(first, each->place.size, true);
        found.push_back(each);
    }
    return found;
}

State::State(Terms &terms, const Code &code)
    : memory(terms.memory("memory")), terms_(&terms), parts_((code.register_bytes + 63) / 64)
{
    const auto empty = std::make_shared<Bytes>();
    std::fill(parts_.begin(), parts_.end(), empty);
    for (const Register *each : list_large_registers(code))
    {
        const std::string name =
            each->name.empty() ? "register" + std::to_string(each->place.offset) : each->name;
        write(each->place.offset, terms.input(name, each->place.size * 8));
    }
}

Term State::read(Place place) const
{
    // Mostly a register is one term.
    if (const Term whole = at(place.offset).term; whole && whole->bits == place.size * 8)
    {
        uint32_t same = 0;
        while (same < place.size && at(place.offset + same).term == whole &&
               at(place.offset + same).at == same)
            ++same;
        if (same == place.size)
            return whole;
    }
    std::vector<Term> parts;
    for (uint32_t end = place.end(); end != place.offset;)
    {
        // As many bytes of the same term as there are.
        uint32_t start = end - 1;
        const Byte last = at(start);
        if (!last.term)
        {
            // No register of the code.
            parts.push_back(terms_->input("register" + std::to_string(start), 8));
            end = start;
            continue;
        }
        while (start != place.offset && at(start - 1).term == last.term &&
               at(start - 1).at + 1 == at(start).at)
            --start;
        const uint32_t from = at(start).at, size = end - start;
        parts.push_back(from == 0 && size * 8 == last.term->bits
                            ? last.term
                            : terms_->extract(last.term, from * 8, size * 8));
        end = start;
    }
    return parts.size() == 1 ? parts[0] : terms_->make(Op::join, place.size * 8, parts);
}

void State::write(uint32_t offset, Term value)
{
    for (uint32_t number = 0; number < value->bits / 8u; ++number)
    {
        std::shared_ptr<Bytes> &part = parts_.at((offset + number) / 64);
        if (part.use_count() != 1)
            part = std::make_shared<Bytes>(*part);
        (*part)[(offset + number) % 64] = {value, number};
    }
}

bool State::shares(Place place, const State &other) const
{
    for (uint32_t number = place.offset; number < place.end(); ++number)
    {
        if (parts_.at(number / 64) == other.parts_.at(number / 64))
        {
            number |= 63;
            continue;
        }
        const Byte &one = at(number), &two = other.at(number);
        if (one.term != two.term || one.at != two.at)
            return false;
    }
    return true;
}

Term Effects::load(uint32_t, State &state, Term address, uint32_t bits)
{
    return state.terms().load(state.memory, address, bits);
}

void Effects::store(uint32_t, State &state, Term address, Term value)
{
    state.memory = state.terms().store(state.memory, address, value);
}

Term Effects::invent(uint32_t, State &state, const std::string &name, uint32_t bits)
{
    return state.terms().new_input(name, bits);
}

void StepTerms::run(uint32_t from, uint32_t to)
{
    for (uint32_t at = from; at < to; ++at)
        run_one(at);
}

void StepTerms::run_one(uint32_t number)
{
    const Step &step = block_.steps[number];
    Term &result = values_[number];
    Terms &terms = state_.terms();
    std::vector<Term> of;
    for (uint32_t operand : step.of)
        if (operand != Step::none)
            of.push_back(values_[operand]);
    switch (step.op)
    {
    case Op::number:
        result = terms.number(code_.number_of(step));
        break;
    case Op::address:
        result = terms.address(step.bits, step.value);
        break;
    case Op::read:
        result = state_.read({uint32_t(step.value), step.bits / 8u});
        break;
    case Op::undefined:
        result = effects_.invent(number, state_, "undefined", step.bits);
        break;
    case Op::load:
        result = effects_.load(number, state_, of[0], step.bits);
        break;
    case Op::write:
        state_.write(uint32_t(step.value), of[0]);
        break;
    case Op::store:
        effects_.store(number, state_, of[0], of[1]);
        break;
    case Op::named:
    {
        const Named &named = code_.names.at(size_t(step.value));
        for (uint32_t operand : named.of)
            of.push_back(values_[operand]);
        result = terms.named(named.name, step.bits, of);
        break;
    }
    case Op::outside:
        result =
            effects_.invent(number, state_, code_.names.at(size_t(step.value)).name, step.bits);
        break;
    case Op::call:
    {
        const Call &call = code_.calls.at(size_t(step.value));
        for (const Call::Argument &argument : call.arguments)
            of.push_back(values_[argument.value]);
        effects_.call(number, state_, call,
                      call.target == Step::none ? nullptr : values_[call.target], of);
        break;
    }
    default:
        result = terms.make(step.op, step.bits, of, step.value);
        break;
    }
}
} // namespace chernobog::symbolic
