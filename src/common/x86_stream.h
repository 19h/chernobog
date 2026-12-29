#pragma once

#include "bounded_dataflow.h"
#include "x86_abstract.h"
#include <array>
#include <map>

namespace chernobog::x86_stream
{
using namespace x86_abstract;

struct Slice
{
    int reg = -1;
    unsigned width = 0;
    unsigned offset = 0;
};

// A class number identifies equal reaching pointer values within ONE state.
// Different numbers do not imply disjoint objects. No absolute address, ABI or
// initial memory contents are needed to forward a store through an alias.
struct Address
{
    int base;
    int64_t delta = 0;
    bool operator==(const Address &b) const { return base == b.base && delta == b.delta; }
    std::optional<Address> add(int64_t n) const
    {
        if ((n > 0 && delta > INT64_MAX - n) || (n < 0 && delta < INT64_MIN - n))
            return {};
        return Address{base, delta + n};
    }
};

// Represent all completions of the six abstract status bits. The extra
// implication for CMP retains information a bitwise join would throw away:
// if a has its sign bit clear, CF=0 implies 0 <= a-b <= a < 2^(w-1).
inline uint64_t completions(Flags flags, bool nonnegative_lhs = false)
{
    uint64_t result = 0;
    for (unsigned f = 0; f <= ALL; ++f)
        if ((f & flags.known) == flags.value && (!nonnegative_lhs || (f & CF) || !(f & SF)))
            result |= UINT64_C(1) << f;
    return result;
}

inline uint64_t satisfying(Condition c)
{
    uint64_t result = 0;
    for (unsigned f = 0; f <= ALL; ++f)
        if (evaluate_complete(c, uint8_t(f)))
            result |= UINT64_C(1) << f;
    return result;
}

struct Context
{
    std::array<Word, 16> regs{};
    std::array<Address, 16> origins{};
    int tracked = -1;
    std::map<int64_t, uint8_t> bytes;
    uint64_t flags = UINT64_MAX;

    Context() { reset_origins(); }
    void forget_memory()
    {
        bytes.clear();
        tracked = -1;
    }
    void reset_origins()
    {
        forget_memory();
        for (int i = 0; i < 16; ++i)
            origins[i] = {i};
    }
    bool operator==(const Context &b) const
    {
        for (int i = 0; i < 16; ++i)
            if (regs[i].known != b.regs[i].known || regs[i].value != b.regs[i].value)
                return false;
        return flags == b.flags && origins == b.origins && tracked == b.tracked && bytes == b.bytes;
    }
    void join(const Context &b)
    {
        flags |= b.flags;
        for (int i = 0; i < 16; ++i)
            regs[i].join(b.regs[i]);
        if (origins != b.origins)
            reset_origins();
        else if (tracked != b.tracked)
            forget_memory();
        else
            for (auto it = bytes.begin(); it != bytes.end();)
            {
                auto other = b.bytes.find(it->first);
                if (other == b.bytes.end() || it->second != other->second)
                    it = bytes.erase(it);
                else
                    ++it;
            }
    }
    std::optional<uint64_t> read(Slice s) const { return regs[s.reg].read(s.width, s.offset); }
    void assign(Slice s, std::optional<uint64_t> value, std::optional<Address> alias = {})
    {
        regs[s.reg].write(s.width, s.offset, value, true);
        if (s.width == 64 && alias)
        {
            origins[s.reg] = *alias;
            return;
        }
        // Choose a name not held by any surviving register, including aliases
        // of the old destination. Never resurrect bytes via a reused name.
        unsigned used = 0;
        for (int i = 0; i < 16; ++i)
            if (i != s.reg)
                used |= 1u << origins[i].base;
        int fresh = 0;
        while (used & (1u << fresh))
            ++fresh;
        if (tracked == fresh)
            forget_memory();
        origins[s.reg] = {fresh};
    }
    std::optional<uint64_t> load(std::optional<Address> a, unsigned width) const
    {
        if (!a || !valid_width(width) || a->base != tracked || !a->add(width / 8 - 1))
            return {};
        uint64_t value = 0;
        for (unsigned i = 0; i < width / 8; ++i)
        {
            auto it = bytes.find(a->delta + i);
            if (it == bytes.end())
                return {};
            value |= uint64_t(it->second) << (8 * i);
        }
        return value;
    }
    void store(std::optional<Address> a, unsigned width, std::optional<uint64_t> value)
    {
        if (!a || !valid_width(width) || !a->add(width / 8 - 1))
            return forget_memory();
        if (a->base != tracked || bytes.size() + width / 8 > 64)
            forget_memory();
        tracked = a->base;
        for (unsigned i = 0; i < width / 8; ++i)
            if (value)
                bytes[a->delta + i] = uint8_t(*value >> (8 * i));
            else
                bytes.erase(a->delta + i);
    }
    void compare(Operation op, unsigned width, std::optional<uint64_t> a, std::optional<uint64_t> b,
                 bool same)
    {
        Flags result;
        transfer(op, width, a, b, same, result);
        flags = completions(result, op == Operation::compare && a && valid_width(width) &&
                                        !(*a & (UINT64_C(1) << (width - 1))));
    }
    void constrain(Condition c, bool taken)
    {
        const auto mask = satisfying(c);
        const auto feasible = flags & (taken ? mask : ~mask);
        // Keep infeasible alternatives conservative. Only a separate, converged
        // solve can remove an edge; never derive a fact from an empty set.
        if (feasible)
            flags = feasible;
    }
};

using Alternatives = BoundedAlternatives<Context>;
inline std::optional<bool> outcome(const Alternatives &inputs, Condition condition)
{
    uint64_t flags = 0;
    for (const auto &s : inputs.states())
        flags |= s.flags;
    const auto yes = satisfying(condition);
    if (!flags || ((flags & yes) && (flags & ~yes)))
        return {};
    return (flags & yes) != 0;
}
} // namespace chernobog::x86_stream
