#include "machine.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Blocks that one machine instruction may go through, such as those of a repeated one.
constexpr size_t most_blocks = 1 << 16;
} // namespace

MaybeNumber RegisterFile::read(Place place) const
{
    const auto first = known_.begin() + place.offset;
    if (!std::all_of(first, first + place.size, [](bool known) { return known; }))
        return std::nullopt;
    return Number::from_bytes(bytes_.data() + place.offset, place.size);
}

void RegisterFile::write(uint32_t offset, const Number &value)
{
    value.to_bytes(bytes_.data() + offset);
    std::fill_n(known_.begin() + offset, value.bits() / 8, true);
}

void RegisterFile::forget(Place place)
{
    std::fill_n(known_.begin() + place.offset, place.size, false);
}

Outcome Machine::execute(Position position)
{
    const uint64_t address = code_.blocks[position.block].marks[position.mark].address;
    Outcome outcome;
    for (size_t count = 0; count < most_blocks; ++count)
    {
        const Block &block = code_.blocks[position.block];
        // A block without marks belongs to the instruction from which it was reached.
        uint32_t from = 0;
        uint32_t to = uint32_t(block.steps.size());
        if (!block.marks.empty())
        {
            const Mark &mark = block.marks[position.mark];
            if (mark.address != address)
                return {Outcome::Kind::instruction, mark.address};
            from = mark.first;
            if (position.mark + 1 < block.marks.size())
                to = block.marks[position.mark + 1].first;
        }
        values_.assign(block.steps.size(), std::nullopt);
        run(block, from, to);
        if (position.mark + 1 < block.marks.size())
            return {Outcome::Kind::instruction, block.marks[position.mark + 1].address};
        const std::optional<uint32_t> next = leave(block, outcome);
        if (!next)
            return outcome;
        position = {*next, 0};
    }
    return outcome;
}

std::optional<uint32_t> Machine::leave(const Block &block, Outcome &outcome)
{
    const MaybeNumber value = value_of(block.value);
    outcome = Outcome();
    switch (block.end)
    {
    case Block::End::go:
        return block.targets[0].block;
    case Block::End::branch:
        if (!value)
            return std::nullopt;
        return block.targets[value->is_zero()].block;
    case Block::End::table:
        if (!value)
            return std::nullopt;
        for (const Block::Target &target : block.targets)
            if (&target == &block.targets.back() ||
                std::count(target.values.begin(), target.values.end(), value->low()))
                return target.block;
        return std::nullopt;
    case Block::End::computed:
        if (value)
            outcome = {Outcome::Kind::computed, value->low()};
        return std::nullopt;
    case Block::End::stop:
        outcome.kind = Outcome::Kind::stop;
        return std::nullopt;
    }
    return std::nullopt;
}

void Machine::run(const Block &block, uint32_t from, uint32_t to)
{
    for (uint32_t at = from; at < to; ++at)
        execute(block, block.steps[at], values_[at]);
}

void Machine::execute(const Block &block, const Step &step, MaybeNumber &result)
{
    std::array<MaybeNumber, 3> values;
    std::array<const Number *, 3> operands{};
    bool is_known = true;
    for (size_t at = 0; at < step.of.size() && step.of[at] != Step::none; ++at)
    {
        values[at] = value_of(step.of[at]);
        operands[at] = values[at] ? &*values[at] : nullptr;
        is_known &= values[at].has_value();
    }
    switch (step.op)
    {
    case Op::number:
        result = code_.number_of(step);
        break;
    case Op::address:
        result = Number(step.bits, world_.locate(step.value));
        break;
    case Op::read:
        result = registers_.read({uint32_t(step.value), step.bits / 8u});
        break;
    case Op::undefined:
        break;
    case Op::load:
        result = world_.load(values[0], step.bits);
        break;
    case Op::write:
        if (values[0])
            registers_.write(uint32_t(step.value), *values[0]);
        else
            registers_.forget({uint32_t(step.value), block.steps[step.of[0]].bits / 8u});
        break;
    case Op::store:
        world_.store(values[0], values[1], block.steps[step.of[1]].bits);
        break;
    case Op::call:
        call(code_.calls[size_t(step.value)]);
        break;
    case Op::named:
    case Op::outside:
    {
        const Named &named = code_.names[size_t(step.value)];
        std::vector<MaybeNumber> of;
        for (uint32_t operand : named.of)
            of.push_back(value_of(operand));
        result = world_.name(step, named, of);
        break;
    }
    case Op::choose:
        // The other value may be unknown.
        if (values[0])
            result = values[values[0]->is_zero() ? 2 : 1];
        break;
    default:
        if (is_known)
            result = calculate(step, operands[0], operands[1], operands[2]);
        break;
    }
}

void Machine::call(const Call &call)
{
    std::vector<MaybeNumber> arguments;
    for (const Call::Argument &argument : call.arguments)
        arguments.push_back(value_of(argument.value));
    world_.begin_call(registers_);
    for (const std::vector<Place> *places : {&call.results, &call.spoiled})
        for (const Place &place : *places)
            registers_.forget(place);
    world_.call(call, value_of(call.target), arguments, registers_);
}
} // namespace chernobog::symbolic
