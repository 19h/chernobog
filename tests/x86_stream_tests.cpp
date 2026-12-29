#include "common/x86_stream.h"
#include <cstdio>

namespace
{
using namespace chernobog::x86_stream;
int failures = 0;
void check(bool value, const char *description)
{
    if (!value)
    {
        std::fprintf(stderr, "FAIL: %s\n", description);
        ++failures;
    }
}

void memory()
{
    Context s;
    const Slice a{1, 64}, b{2, 64};
    s.assign(b, {}, s.origins[a.reg].add(68));
    const auto at = [&] { return s.origins[b.reg].add(-12); };
    check(!s.load(at(), 32), "no initial memory");
    s.store(at(), 32, 0x0102ff04);
    check(s.load(s.origins[1].add(56), 32) == 0x0102ff04, "equivalent biased aliases");
    s.store(s.origins[1].add(57), 16, 0x4321);
    check(s.load(at(), 32) == 0x01432104, "little-endian partial overlap");
    auto t = s;
    t.store(at(), 8, 3);
    t.join(s);
    check(!t.load(at(), 32) && t.load(s.origins[1].add(57), 16) == 0x4321,
          "join retains only common bytes");
    s.store(s.origins[3], 32, 1);
    check(!s.load(at(), 32), "different symbolic addresses may alias");
    s.store(at(), 32, 7);
    s.assign({2, 8}, 1);
    check(!s.load(at(), 32), "partial write kills address but not equivalent surviving base");
    check(s.load(s.origins[1].add(56), 32) == 7, "alias survives independent clobber");
    s.assign({1, 32}, 9);
    check(s.read(a) == 9 && !s.load(s.origins[1].add(56), 32),
          "zero extension cannot revive an old origin");
    s.assign(a, 0x2801);
    s.assign({1, 8, 8}, 0x17);
    check(s.read(a) == 0x1701, "high-byte register write");
    s.store(Address{0, INT64_MAX}, 16, 0x1234);
    check(!s.load(Address{0, INT64_MAX}, 8) && !Address{0, INT64_MIN}.add(-1),
          "wrapped offsets abstain");
}

void path()
{
    // Check inclusion of the exact status for every pair, not just the
    // particular branch being simplified.
    bool covers = true;
    for (unsigned l = 0; l <= 255; ++l)
    {
        Context s;
        s.compare(Operation::compare, 8, l, {}, false);
        for (unsigned r = 0; r <= 255; ++r)
        {
            Flags f;
            transfer(Operation::compare, 8, l, r, false, f);
            covers &= f.known == ALL && (s.flags & (UINT64_C(1) << f.value)) != 0;
        }
        s.constrain(Condition::above_equal, true);
        auto value = outcome(Alternatives(s), Condition::not_sign);
        covers &= l < 128 ? value == true : !value;
    }
    check(covers, "taken unsigned edge and sign-bit counterexample");
    Context a, b;
    a.compare(Operation::compare, 32, 1, 1, false);
    b.compare(Operation::compare, 32, 1, 2, false);
    Alternatives both(a);
    both.join(Alternatives(b));
    check(!outcome(both, Condition::equal) && outcome(both, Condition::below_equal) == true,
          "universal alternative outcome");
    for (unsigned i = 0; i < 10; ++i)
    {
        b.assign({0, 32}, i);
        both.join(Alternatives(b));
    }
    check(both.widened() && !outcome(both, Condition::equal),
          "widening does not lose counterexample");
    b.flags = 0;
    check(!outcome(Alternatives(b), Condition::equal), "no vacuous proof");
    std::vector<chernobog::FlowNode> graph = {{{}, true}, {{0, 2}, false}, {{1}, false}};
    auto solve = [&](size_t k, Context state)
    {
        if (k == 0)
            state = a;
        if (k == 2)
            state = Context{};
        return state;
    };
    auto inputs = chernobog::bounded_reachable_dataflow<Context>(graph, 3, 16, solve);
    check(inputs && (*inputs)[1] && !outcome(Alternatives(*(*inputs)[1]), Condition::equal),
          "backedge disagreement prevents proof");
    check(!chernobog::bounded_reachable_dataflow<Context>(graph, 3, 1, solve),
          "unconverged inputs stay unavailable");
    graph = {{{}, true}, {{}, true}, {{0, 1}, false}};
    for (int pass = 0; pass < 2; ++pass)
    {
        const auto cut = chernobog::backward_flow_slice(graph, 2, 2);
        check(cut && cut->graph[cut->query].unknown_entry, "a cut edge supplies unknown input");
        if (cut)
        {
            auto values = chernobog::bounded_reachable_dataflow<Alternatives>(
                cut->graph, 2, 4, [&](size_t i, const Alternatives &state)
                { return i == cut->query ? state : Alternatives(a); });
            check(values && (*values)[cut->query] &&
                      !outcome(*(*values)[cut->query], Condition::equal),
                  "neither predecessor order can certify a cut join");
        }
        std::reverse(graph.back().predecessors.begin(), graph.back().predecessors.end());
    }
}
} // namespace
int main()
{
    memory();
    path();
    return failures != 0;
}
