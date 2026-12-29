#include "deobf/analysis/mba_smt_generated_model.hpp"
#include <iostream>

namespace
{
using namespace chernobog::mba_smt;
int failures = 0;
void check(bool value, const char *description)
{
    if (!value)
    {
        std::cerr << "FAIL: " << description << '\n';
        ++failures;
    }
}

void test_vector()
{
    Statistics stats;
    detail::SolverSession session(Options::deep(), stats);
    auto &ctx = session.context;
    const auto lo = ctx.bv_val(uint64_t{0x010000ff0000ffff}, 64);
    const auto hi = ctx.bv_val(uint64_t{0x80007fff00fe0001}, 64);
    const auto packed = generated::pack(z3::concat(hi, lo), z3::concat(lo, hi));
    check(packed.extract(63, 0).simplify().get_numeral_uint64() == 0x00fffe01ffff0000ULL &&
              packed.extract(127, 64).simplify().get_numeral_uint64() == 0xffff000000fffe01ULL,
          "pack signed boundaries and source order");
    const auto x = session.fresh_value(64), memory = session.fresh_value(64);
    const auto lanes = generated::shuffle(z3::zext(x, 64), 0x44);
    const auto mask = ctx.bv_val(255, 64);
    const auto reconstruct = [&](const z3::expr &lower)
    {
        const auto pair = [&](unsigned i)
        {
            return z3::concat(generated::shift(lanes, 64, i + 8).extract(127, 64) & mask,
                              generated::shift(lanes, 64, i).extract(63, 0) & lower);
        };
        const auto a = generated::pack(pair(0), pair(16));
        const auto b = generated::pack(pair(32), pair(48));
        const auto c = generated::pack(a, b);
        return generated::pack(c, c).extract(63, 0);
    };
    const auto good = reconstruct(mask);
    check(generated::prove(session, ~good ^ memory, ~x ^ memory, "test scalar store"),
          "packed low word recovers original");
    check(!generated::prove(session, reconstruct(ctx.bv_val(254, 64)), x, "test wrong mask") &&
              stats.disproved == 1,
          "altered mask gives counterexample");
    check(!generated::prove(session, generated::shuffle(lanes, 0x11), lanes, "test wrong lanes") &&
              stats.disproved == 2,
          "permuted lanes give counterexample");
    check((generated::shift(lanes, 32, 32) == 0).simplify().is_true(), "shift count is not masked");
}

void test_indices()
{
    Statistics stats;
    detail::SolverSession session(Options::deep(), stats);
    auto byte = session.fresh_value(8);
    auto value = z3::zext(byte, 24);
    for (unsigned divisor : {3u, 5u, 6u, 10u})
    {
        const auto factor = unsigned(((uint64_t{1} << 32) + divisor - 1) / divisor);
        const auto low = (value + 1) * int(factor);
        const auto wide = z3::zext(low, 32);
        const auto source = z3::lshr(wide * int(divisor), 32);
        check(generated::increment_modulus(session, byte, source) == divisor,
              "exhaustive divisor recovery");
        check(generated::prove(session, source, z3::urem(z3::zext(byte, 56) + 1, int(divisor)),
                               "test high product"),
              "symbolic high-product proof");
        const auto off_by_one = z3::ite(value == 255, source + 1, source);
        check(!generated::increment_modulus(session, byte, off_by_one), "last byte input matters");
    }
    bool stale = true;
    check(!session.eligible_for_commit(false, [&] { return !stale; }), "stale source rejected");
    Options cancelled;
    cancelled.cancelled = [] { return true; };
    detail::SolverSession stopped(cancelled, stats);
    const auto unknown = stopped.fresh_value(8);
    check(!generated::increment_modulus(stopped, unknown, z3::zext(unknown, 56)),
          "cancellation aborts enumeration");
}
} // namespace

int main()
{
    test_vector();
    test_indices();
    return failures != 0;
}
