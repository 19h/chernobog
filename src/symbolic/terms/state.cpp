#include "state.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
State::State(Terms &terms, const Code &code)
    : memory(terms.memory("memory")), terms_(&terms), bytes_(code.register_bytes)
{
    std::vector<const Register *> registers;
    for (const Register &each : code.registers)
        registers.push_back(&each);
    // The largest one of those that share bytes gives them their name.
    std::stable_sort(registers.begin(), registers.end(), [](const Register *a, const Register *b)
                     { return a->place.size > b->place.size; });
    for (const Register *each : registers)
    {
        const Place &place = each->place;
        const auto first = bytes_.begin() + place.offset;
        if (std::any_of(first, first + place.size, [](const Byte &byte) { return byte.term; }))
            continue;
        const std::string name =
            each->name.empty() ? "register" + std::to_string(place.offset) : each->name;
        write(place.offset, terms.input(name, place.size * 8));
    }
    for (uint32_t at = 0; at < bytes_.size(); ++at)
        if (!bytes_[at].term)
            bytes_[at] = {terms.input("register" + std::to_string(at), 8), 0};
}

Term State::read(Place place) const
{
    std::vector<Term> parts;
    for (uint32_t end = place.end(); end != place.offset;)
    {
        // As many bytes of the same term as there are.
        uint32_t start = end - 1;
        const Byte last = bytes_.at(start);
        while (start != place.offset && bytes_[start - 1].term == last.term &&
               bytes_[start - 1].at + 1 == bytes_[start].at)
            --start;
        const uint32_t from = bytes_[start].at, size = end - start;
        parts.push_back(from == 0 && size * 8 == last.term->bits
                            ? last.term
                            : terms_->extract(last.term, from * 8, size * 8));
        end = start;
    }
    return parts.size() == 1 ? parts[0] : terms_->make(Op::join, place.size * 8, parts);
}

void State::write(uint32_t offset, Term value)
{
    for (uint32_t at = 0; at < value->bits / 8u; ++at)
        bytes_.at(offset + at) = {value, at};
}

void State::forget(Place place, const std::string &name)
{
    // No number has more bits.
    for (uint32_t at = 0; at < place.size; at += Number::most_bits / 8)
        write(place.offset + at,
              terms_->new_input(name, std::min(place.size - at, Number::most_bits / 8) * 8));
}

void StepTerms::run(uint32_t from, uint32_t to)
{
    for (uint32_t at = from; at < to; ++at)
        run(block_.steps[at], values_[at]);
}

void StepTerms::run(const Step &step, Term &result)
{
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
        result = terms.new_input("undefined", step.bits);
        break;
    case Op::load:
        result = terms.load(state_.memory, of[0], step.bits);
        break;
    case Op::write:
        state_.write(uint32_t(step.value), of[0]);
        break;
    case Op::store:
        state_.memory = terms.store(state_.memory, of[0], of[1]);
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
        result = terms.new_input(code_.names.at(size_t(step.value)).name, step.bits);
        break;
    case Op::call:
    {
        const Call &call = code_.calls.at(size_t(step.value));
        for (const Call::Argument &argument : call.arguments)
            of.push_back(values_[argument.value]);
        calls_.call(call, call.target == Step::none ? nullptr : values_[call.target], of, state_);
        break;
    }
    default:
        result = terms.make(step.op, step.bits, of, step.value);
        break;
    }
}
} // namespace chernobog::symbolic
