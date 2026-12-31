#include "builder.hpp"
#include <utility>

namespace chernobog::symbolic
{
uint32_t Builder::push(Op op, uint32_t bits, uint64_t value, uint32_t a, uint32_t b, uint32_t c)
{
    Step step;
    step.op = op;
    step.bits = uint16_t(bits);
    step.of = {a, b, c};
    step.value = value;
    block_.steps.push_back(step);
    return uint32_t(block_.steps.size() - 1);
}

uint32_t Builder::number(uint32_t bits, uint64_t value) { return number(Number(bits, value)); }

uint32_t Builder::number(const Number &value)
{
    if (value.bits() <= 64)
        return push(Op::number, value.bits(), value.low());
    code_.numbers.push_back(value);
    return push(Op::number, value.bits(), code_.numbers.size() - 1);
}

uint32_t Builder::address(uint64_t value)
{
    return push(Op::address, code_.address_bits, Number(code_.address_bits, value).low());
}

uint32_t Builder::read(Place place) { return push(Op::read, place.size * 8, place.offset); }

uint32_t Builder::undefined(uint32_t bits) { return push(Op::undefined, bits, 0); }

uint32_t Builder::load(uint32_t address, uint32_t bits) { return push(Op::load, bits, 0, address); }

uint32_t Builder::calculate(Op op, uint32_t a)
{
    const uint32_t bits = op == Op::parity ? 1 : bits_of(a);
    return push(op, bits, 0, a);
}

uint32_t Builder::calculate(Op op, uint32_t a, uint32_t b)
{
    uint32_t bits = bits_of(a);
    if (op == Op::join)
        bits += bits_of(b);
    else if (op == Op::equal || op == Op::below || op == Op::less)
        bits = 1;
    return push(op, bits, 0, a, b);
}

uint32_t Builder::choose(uint32_t condition, uint32_t yes, uint32_t no)
{
    return push(Op::choose, bits_of(yes), 0, condition, yes, no);
}

uint32_t Builder::extract(uint32_t a, uint32_t from, uint32_t bits)
{
    return from == 0 && bits == bits_of(a) ? a : push(Op::extract, bits, from, a);
}

uint32_t Builder::resize(uint32_t a, uint32_t bits)
{
    return bits > bits_of(a) ? push(Op::zero_extend, bits, 0, a) : extract(a, 0, bits);
}

uint32_t Builder::resize_signed(uint32_t a, uint32_t bits)
{
    return bits > bits_of(a) ? push(Op::sign_extend, bits, 0, a) : extract(a, 0, bits);
}

uint32_t Builder::move(uint32_t address, uint64_t distance)
{
    return distance ? calculate(Op::add, address, number(bits_of(address), distance)) : address;
}

std::optional<uint64_t> Builder::find_constant(uint32_t step) const
{
    const Step &found = block_.steps.at(step);
    if (found.op != Op::number || found.bits > 64)
        return std::nullopt;
    return found.value;
}

uint32_t Builder::is_zero(uint32_t a)
{
    return calculate(Op::equal, a, number(Number(bits_of(a))));
}

uint32_t Builder::named(uint32_t bits, std::string name, std::vector<uint32_t> of)
{
    code_.names.push_back({std::move(name), std::move(of)});
    return push(Op::named, bits, code_.names.size() - 1);
}

uint32_t Builder::outside(uint32_t bits, std::string name, std::vector<uint32_t> of)
{
    code_.names.push_back({std::move(name), std::move(of)});
    return push(Op::outside, bits, code_.names.size() - 1);
}

void Builder::write(uint32_t offset, uint32_t value) { push(Op::write, 0, offset, value); }

void Builder::store(uint32_t address, uint32_t value) { push(Op::store, 0, 0, address, value); }

void Builder::call(Call call)
{
    code_.calls.push_back(std::move(call));
    push(Op::call, 0, code_.calls.size() - 1);
}
} // namespace chernobog::symbolic
