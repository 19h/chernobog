#include "symbolic/terms/rules.hpp"

namespace chernobog::symbolic
{
namespace
{
// How far back `remove_hidden_store` looks.
constexpr size_t most_stores = 32;

// The distance from the start of `b` to that of `a` when it is a number. Addresses wrap around.
struct Distance
{
    bool is_known = false;
    uint64_t forward = 0, back = 0;
};

Distance measure(Terms &t, Term a, Term b)
{
    const std::optional<Number> found = find_difference(t, a, b);
    if (!found)
        return {};
    return {true, found->low(), negate(*found).low()};
}

// The value of a read-only place in the program.
Term find_constant(Terms &t, Term address, uint32_t bits)
{
    if (!t.read_constant || address->op != Op::add || address->of.size() != 2 ||
        address->of[0]->op != Op::address || address->of[1]->op != Op::number)
        return nullptr;
    return t.read_constant(address->of[1]->value, bits);
}

// What a place has when memory got a value at this distance before it, or nothing when that is
// no part of it. The rest comes from memory.
Term load_around(Terms &t, Term memory, Term address, uint32_t bits, Term value,
                 const Distance &from)
{
    const uint32_t size = bits / 8u, stored = value->bits / 8u;
    if (from.forward < stored)
    {
        const uint32_t first = uint32_t(from.forward);
        if (first + size <= stored)
            return t.extract(value, first * 8, bits);
        // The end comes from somewhere else.
        const uint32_t here = stored - first;
        return t.join(t.load(memory, t.add(address, here), (size - here) * 8),
                      t.extract(value, first * 8, here * 8));
    }
    if (from.back < size)
    {
        // The start comes from somewhere else.
        const uint32_t before = uint32_t(from.back);
        return t.join(t.load(memory, t.add(address, before), (size - before) * 8),
                      t.load(memory, address, before * 8));
    }
    return nullptr;
}

// From what somebody has said about memory at the start.
Term find_fixed(Terms &t, Term memory, Term address, uint32_t bits)
{
    for (const auto &[place, value] : t.fixed)
        if (const Distance from = measure(t, address, place); from.is_known)
            if (const Term found = load_around(t, memory, address, bits, value, from))
                return found;
    return nullptr;
}
} // namespace

// Goes back from store to store until one of them can have the bytes.
Term simplify_load(Terms &t, Term n)
{
    const Term memory = n->of[0], address = n->of[1];
    const uint32_t size = n->bits / 8u;
    if (const Term constant = find_constant(t, address, n->bits))
        return constant;
    Term at = memory;
    for (;;)
    {
        if (at->op == Op::memory && t.find_older)
            if (const Term older = t.find_older(at, address, size))
            {
                at = older;
                continue;
            }
        if (at->op != Op::store)
            break;
        const Term place = at->of[1], value = at->of[2];
        const Distance from = measure(t, address, place);
        if (!from.is_known)
        {
            if (!t.are_apart || !t.are_apart(address, size, place, value->bits / 8u))
                break;
        }
        else if (const Term found = load_around(t, at, address, n->bits, value, from))
            return found;
        at = at->of[0];
    }
    if (at == t.start)
        if (const Term found = find_fixed(t, at, address, n->bits))
            return found;
    if (at->op == Op::choose)
        return choose_loaded(t, at, address, t.load(at->of[1], address, n->bits),
                             t.load(at->of[2], address, n->bits));
    return at == memory ? nullptr : t.load(at, address, n->bits);
}

Term choose_loaded(Terms &t, Term memory, Term address, Term yes, Term no)
{
    const auto is_left = [&](Term value)
    { return value->op == Op::load && value->of[1] == address && value->bits == yes->bits; };
    return yes != no && is_left(yes) && is_left(no) ? t.keep(Op::load, yes->bits, {memory, address})
                                                    : t.choose(memory->of[0], yes, no);
}

// To store what is there already changes nothing.
Term simplify_store(Terms &t, Term n)
{
    return t.load(n->of[0], n->of[1], n->of[2]->bits) == n->of[2] ? n->of[0] : nullptr;
}

// Nobody sees an older store when this one covers all of its bytes, whatever is between them.
Term remove_hidden_store(Terms &t, Term n)
{
    const Term address = n->of[1], value = n->of[2];
    const uint32_t size = value->bits / 8u;
    std::vector<Term> between;
    for (Term at = n->of[0]; at->op == Op::store && between.size() < most_stores; at = at->of[0])
    {
        const Distance to = measure(t, at->of[1], address);
        if (!to.is_known || to.forward >= size || at->of[2]->bits / 8u > size - to.forward)
        {
            between.push_back(at);
            continue;
        }
        Term memory = at->of[0];
        for (size_t number = between.size(); number-- != 0;)
            memory = t.store(memory, between[number]->of[1], between[number]->of[2]);
        return t.store(memory, address, value);
    }
    return nullptr;
}
} // namespace chernobog::symbolic
