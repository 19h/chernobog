#pragma once

#include "mba_smt_internal.hpp"

namespace chernobog::mba_smt::generated
{
// Only the projection proof needs 128-bit values. The general scalar term
// language, search and helper admission remain unchanged.
template <class Lane> z3::expr assemble(unsigned count, Lane lane)
{
    auto result = lane(0);
    for (unsigned i = 1; i < count; ++i)
        result = z3::concat(lane(i), result);
    return result;
}

inline z3::expr shuffle(const z3::expr &value, unsigned control)
{
    return assemble(4,
                    [&](unsigned i)
                    {
                        const unsigned offset = ((control >> (2 * i)) & 3) * 32;
                        return value.extract(offset + 31, offset);
                    });
}

inline z3::expr shift(const z3::expr &value, unsigned width, unsigned count)
{
    return assemble(
        128 / width, [&](unsigned i)
        { return z3::lshr(value.extract((i + 1) * width - 1, i * width), int(count)); });
}

inline z3::expr pack(const z3::expr &low, const z3::expr &high)
{
    // PACKUSWB clamps a signed 16-bit input to the unsigned byte range.
    return assemble(16,
                    [&](unsigned i)
                    {
                        const unsigned offset = (i % 8) * 16;
                        const auto word = (i < 8 ? low : high).extract(offset + 15, offset);
                        return z3::ite(
                            word < 0, word.ctx().bv_val(0, 8),
                            z3::ite(word > 255, word.ctx().bv_val(255, 8), word.extract(7, 0)));
                    });
}

// A first wrap is only a hypothesis. Require all byte inputs, including
// 255, to agree with the increment at the widened destination width.
inline std::optional<unsigned> increment_modulus(detail::SolverSession &session,
                                                 const z3::expr &byte, const z3::expr &output)
{
    z3::expr_vector vars(session.context), values(session.context);
    vars.push_back(byte);
    values.push_back(session.context.bv_val(0, 8));
    auto expression = output.simplify();
    unsigned divisor = 0;
    for (unsigned i = 0; i < 256; ++i)
    {
        if ((i % 16) == 0 && !session.has_budget())
            return std::nullopt;
        auto sample = session.context.bv_val(i, 8);
        values.set(0, sample);
        uint64_t actual = 0;
        if (!expression.substitute(vars, values).simplify().is_numeral_u64(actual))
            return std::nullopt;
        if (!divisor && !actual)
            divisor = i + 1;
        if (actual != (divisor ? (i + 1) % divisor : i + 1))
            return std::nullopt;
    }
    return divisor > 1 ? std::optional<unsigned>(divisor) : std::nullopt;
}

inline bool prove(detail::SolverSession &session, const z3::expr &source, const z3::expr &candidate,
                  const char *purpose, DiagnosticStage stage = DiagnosticStage::CandidateProof)
{
    z3::solver solver(session.context);
    solver.add(source != candidate);
    const auto result = session.check(solver, purpose);
    auto &stats = session.statistics;
    auto &verdict = stage == DiagnosticStage::EmittedProof ? stats.last_emitted_verdict
                                                           : stats.last_candidate_verdict;
    DiagnosticOutcome outcome;
    if (result == z3::unsat)
    {
        ++stats.verified;
        verdict = unsigned(Verdict::Verified) + 1;
        outcome = DiagnosticOutcome::Verified;
    }
    else if (result == z3::sat)
    {
        ++stats.disproved;
        verdict = unsigned(Verdict::Disproved) + 1;
        outcome = DiagnosticOutcome::Disproved;
    }
    else
    {
        ++stats.unknown;
        verdict = unsigned(Verdict::Unknown) + 1;
        outcome = DiagnosticOutcome::Unknown;
    }
    record_diagnostic(stats, session.options, stage, outcome, session.diagnostic_block);
    return result == z3::unsat;
}
} // namespace chernobog::mba_smt::generated
