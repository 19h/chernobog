#include "mba_smt_generated.hpp"
#include "mba_smt_emission.hpp"
#include "../analysis/ast.h"
#include "../analysis/mba_smt_generated_model.hpp"
#include "../../common/solver_evidence.hpp"
#include "../../common/warn_off.h"
#include <intel.hpp>
#include "../../common/warn_on.h"
#include <tuple>

namespace chernobog::mba_smt
{
namespace
{
using Value = std::optional<z3::expr>;
using Session = detail::SolverSession;
constexpr size_t window_limit = 384;

bool gpr(mreg_t r)
{
    const int reg = mreg2reg(r, 8);
    return reg >= R_ax && reg <= R_r15 && reg != R_sp && reg2mreg(reg) == r;
}

bool xmm(mreg_t r)
{
    const int reg = mreg2reg(r, 16);
    return reg >= R_xmm0 && reg <= R_xmm15 && reg2mreg(reg) == r;
}

bool plain(const mop_t &op)
{
    return !op.valnum && !op.oprops &&
           (op.t == mop_z || (op.t == mop_r && op.r >= 0 && op.size > 0 && op.size <= 16) ||
            (op.t == mop_n && op.nnn && op.size > 0 && op.size <= 8));
}

// Generated helpers have register arguments, not the propagated zero-extension
// trees admitted by packed_low_qword. Only pure, effect-free two-argument
// helpers with the exact generated signatures can occur in a slice.
bool helper(const minsn_t &call)
{
    if (call.opcode != m_call || call.iprops || call.l.t != mop_h || !call.l.helper ||
        call.l.oprops || call.r.t != mop_z || call.d.t != mop_f || !call.d.f ||
        (call.d.oprops & ~OPROP_UDT))
        return false;
    const auto &info = *call.d.f;
    constexpr int required = FCI_PROP | FCI_PURE;
    if ((info.flags & required) != required ||
        (info.flags & ~(required | FCI_FINAL | FCI_SPLOK | FCI_NOSIDE)) || info.callee != BADADDR ||
        info.solid_args != 2 || info.args.size() != 2 || info.cc != CM_CC_FASTCALL ||
        info.call_spd || info.stkargs_top || !info.return_argloc.is_badloc() ||
        !info.visible_memory.empty() || !info.fti_attrs.empty() || !info.retregs.empty() ||
        !info.spoiled.empty() || !info.return_regs.empty() || !info.pass_regs.empty() ||
        !info.dead_regs.empty() || info.return_type.get_size() != size_t(call.d.size))
        return false;
    for (const auto &arg : info.args)
        if ((arg.t != mop_r && arg.t != mop_n) || !plain(arg) || arg.type.is_volatile() ||
            arg.type.get_size() != size_t(arg.size) || arg.flags || !arg.argloc.is_badloc())
            return false;
    const auto &a = info.args[0], &b = info.args[1];
    if (a.t != mop_r || a.type != info.return_type)
        return false;
    // Integer rotates can be interleaved but never enter the vector expression.
    if (info.role == ROLE_ROL || info.role == ROLE_ROR)
        return a.size <= 8 && b.size == 1 && b.type.is_integral();
    if (info.role != ROLE_UNK || a.size != 16)
        return false;
    if (call.is_helper("_mm_shuffle_epi32") || call.is_helper("_mm_srli_epi32") ||
        call.is_helper("_mm_srli_epi64"))
        return b.size == 1 && b.type.is_integral();
    return b.t == mop_r && b.type == a.type &&
           (call.is_helper("_mm_packus_epi16") || call.is_helper("_mm_and_pd") ||
            call.is_helper("_mm_and_si128") || call.is_helper("_mm_xor_si128"));
}

bool admitted(const minsn_t &ins)
{
    // Some generated register copies mark both full XMM operands as UDT.
    // This is not a relaxation for scalar leaves or partial register writes.
    if (ins.opcode == m_mov && !ins.iprops && ins.r.t == mop_z && ins.l.t == mop_r &&
        ins.d.t == mop_r && ins.l.size == 16 && ins.d.size == 16 && !ins.l.valnum &&
        !ins.d.valnum && ins.l.oprops == OPROP_UDT && ins.d.oprops == OPROP_UDT && xmm(ins.l.r) &&
        xmm(ins.d.r))
        return true;
    // Skip interleaved instructions only when their explicit register writes
    // account for all clobbers. Unrelated memory operations remain in place;
    // no load is hoisted, replayed or introduced by either replacement.
    const bool simple = ins.opcode == m_ldx || ins.opcode == m_stx || ins.opcode == m_mov ||
                        ins.opcode == m_bnot || ins.opcode == m_xdu || ins.opcode == m_xds ||
                        ins.opcode == m_add || ins.opcode == m_sub || ins.opcode == m_mul ||
                        ins.opcode == m_xor || ins.opcode == m_shr || ins.opcode == m_or ||
                        ins.opcode == m_and || (ins.opcode == m_und && ins.d.is_cc()) ||
                        (ins.opcode >= m_cfadd && ins.opcode <= m_setle) ||
                        (ins.opcode == m_umod && ins.r.t == mop_n && ins.r.nnn && ins.r.size == 8 &&
                         ins.r.nnn->value != 0);
    const bool lane_move = ins.opcode == m_f2f && ins.iprops == IPROP_FPINSN && ins.is_mov() &&
                           ins.l.t == mop_r && ins.l.size == 8 && ins.d.t == mop_r &&
                           xmm(ins.l.r) && xmm(ins.d.r);
    if ((!lane_move && (!simple || ins.iprops)) || !plain(ins.d) || ins.d.t != mop_r ||
        !plain(ins.r))
        return false;
    if (ins.l.t == mop_a)
        return ins.opcode == m_mov && ins.l.a && ins.l.a->t == mop_v;
    if (ins.l.t != mop_d)
        return plain(ins.l);
    if (!ins.l.d || ins.l.oprops || ins.l.valnum)
        return false;
    const auto &sub = *ins.l.d;
    if (sub.opcode == m_call)
        return ins.opcode == m_mov && ins.r.t == mop_z && ins.l.size == ins.d.size &&
               sub.d.size == ins.l.size && helper(sub);
    // One sign extension of a constant, or an earlier emitted scalar index.
    return !sub.iprops && sub.d.t == mop_z && sub.d.size == ins.l.size && plain(sub.l) &&
           plain(sub.r) &&
           ((ins.opcode == m_mov && sub.opcode == m_xds) ||
            (ins.opcode == m_umod && sub.opcode == m_add));
}

bool same(const minsn_t &live, const minsn_t &saved)
{
    if (saved.l.t != mop_d || saved.l.d->opcode != m_call)
        return same_microcode_instruction(live, saved);
    if (!admitted(live) || live.ea != saved.ea || live.opcode != saved.opcode ||
        live.iprops != saved.iprops || !ast::mops_equal_strict(live.r, saved.r) ||
        !ast::mops_equal_strict(live.d, saved.d) || live.l.t != mop_d || !helper(*live.l.d))
        return false;
    const auto &a = *live.l.d, &b = *saved.l.d;
    const auto &x = *a.d.f, &y = *b.d.f;
    if (a.ea != b.ea || !ast::mops_equal_strict(a.l, b.l) || !ast::mops_equal_strict(a.r, b.r) ||
        a.d.oprops != b.d.oprops || a.d.valnum != b.d.valnum || x.flags != y.flags ||
        x.return_type != y.return_type || x.lexcompare(y) != 0)
        return false;
    for (size_t i = 0; i < x.args.size(); ++i)
    {
        const auto &l = x.args[i], &r = y.args[i];
        if (l.ea != r.ea || l.name != r.name || l.argloc != r.argloc || l.type != r.type ||
            !ast::mops_equal_strict(l, r))
            return false;
    }
    return true;
}

bool writes(const minsn_t &ins, mreg_t start, int size)
{
    return ins.opcode != m_stx && ins.d.t == mop_r && ins.d.r < start + size &&
           ins.d.r + ins.d.size > start;
}

// The first instruction supplies either an unchanged GPR packed into a vector
// or a zero-extended byte. Nothing in the slice is removed, including loads.
const minsn_t *start_of(const minsn_t &site, bool store)
{
    size_t visited = 0;
    bool pack = false, product = false;
    for (auto *p = site.prev; p && ++visited <= window_limit; p = p->prev)
    {
        if (!admitted(*p))
            break;
        if (p->l.t == mop_d && p->l.d->opcode == m_call && p->l.d->is_helper("_mm_packus_epi16"))
            pack = true;
        if (p->opcode == m_mul && p->d.size == 8)
            product = true;
        if (p->opcode != m_xdu || p->r.t != mop_z || p->l.t != mop_r)
            continue;
        if (store && pack && p->l.size == 8 && p->d.size == 16 && gpr(p->l.r) && xmm(p->d.r))
            return p;
        if (!store && product && p->l.size == 1 && p->d.size == 4 && gpr(p->d.r) && p->next &&
            p->next->opcode == m_xdu && p->next->r.t == mop_z && p->next->l.is_reg(p->d.r, 4) &&
            p->next->d.is_reg(p->d.r, 8))
            return p;
    }
    return nullptr;
}

class Slice
{
    Session &session;
    ReadConstant read_constant;
    std::vector<std::unique_ptr<minsn_t>> code;
    std::map<std::tuple<size_t, mreg_t, int>, Value> cache;
    size_t visits = 0, read_depth = 0;
    std::set<size_t> operations;
    bool has_product = false, has_add32 = false;
    Value packed_low;
    size_t last_pack = 0;
    mreg_t source = mr_none, loaded = mr_none;
    ea_t mask_ea = BADADDR;
    uint64 mask_lo = 0, mask_hi = 0;
    const bool store;
    const z3::expr input, word;

    bool mask_at(ea_t ea, uint64 &lo, uint64 &hi) const
    {
        tinfo_t type;
        if (ea > BADADDR - 16 || getseg(ea) != getseg(ea + 15))
            return false;
        for (ea_t at = ea; at < ea + 16; ++at)
            if (get_tinfo(&type, get_item_head(at)) && type.is_volatile())
                return false;
        return read_constant(ea, 8, lo) && read_constant(ea + 8, 8, hi);
    }

    Value vector_load(size_t i)
    {
        if (!store || i < 2 || code[i]->d.size != 16 || mask_ea != BADADDR)
            return {};
        const auto &seg = *code[i - 2], &addr = *code[i - 1], &load = *code[i];
        if (seg.opcode != m_mov || addr.opcode != m_mov || seg.ea != load.ea ||
            addr.ea != load.ea || !seg.l.is_reg(reg2mreg(R_cs), 2) || seg.r.t != mop_z ||
            addr.r.t != mop_z || !ast::mops_equal_strict(load.l, seg.d) ||
            !ast::mops_equal_strict(load.r, addr.d) || writes(addr, seg.d.r, seg.d.size) ||
            addr.l.t != mop_n || addr.l.size != 8 || addr.d.size != 8 ||
            !mask_at(addr.l.nnn->value, mask_lo, mask_hi))
            return {};
        mask_ea = addr.l.nnn->value;
        return z3::concat(session.context.bv_val(uint64_t(mask_hi), 64),
                          session.context.bv_val(uint64_t(mask_lo), 64));
    }

    Value operand(const mop_t &op, size_t i)
    {
        if (op.t == mop_n)
            return session.context.bv_val(uint64_t(op.nnn->value), 8 * op.size);
        if (op.t == mop_r)
            return read(i, op.r, op.size);
        if (op.t != mop_d)
            return {};
        const auto &ins = *op.d;
        if (ins.opcode == m_xds && ins.l.t == mop_n && ins.l.size < op.size && ins.r.t == mop_z)
            return z3::sext(*operand(ins.l, i), 8 * (op.size - ins.l.size));
        if (ins.opcode != m_call || ins.d.size != 16 || ins.d.f->role != ROLE_UNK)
            return {};
        const auto &args = ins.d.f->args;
        const auto a = operand(args[0], i), b = operand(args[1], i);
        if (!a || !b)
            return {};
        operations.insert(i);
        if (args[1].size == 1)
        {
            uint64_t count;
            if (!b->simplify().is_numeral_u64(count))
                return {};
            if (ins.is_helper("_mm_shuffle_epi32"))
                return generated::shuffle(*a, unsigned(count));
            return generated::shift(*a, ins.is_helper("_mm_srli_epi32") ? 32 : 64, unsigned(count));
        }
        if (ins.is_helper("_mm_packus_epi16"))
        {
            auto packed = generated::pack(*a, *b);
            // Definition lookup visits a DAG, not necessarily execution order.
            if (!packed_low || i > last_pack)
            {
                last_pack = i;
                packed_low = packed.extract(63, 0);
            }
            return packed;
        }
        if (ins.is_helper("_mm_xor_si128"))
            return *a ^ *b;
        return *a & *b;
    }

    Value value(size_t i)
    {
        const auto &ins = *code[i];
        if (!i && !store)
            return z3::zext(input, 24);
        if (ins.opcode == m_ldx)
            return vector_load(i);
        // Reuse the already loaded low word only if that exact register
        // version survives until the store; do not emit its address or load.
        if (store && i && ins.opcode == m_xdu && ins.d.size == 16 && ins.l.size == 8 &&
            ins.r.t == mop_z && code[i - 1]->opcode == m_ldx && code[i - 1]->ea == ins.ea &&
            ast::mops_equal_strict(code[i - 1]->d, ins.l) && xmm(ins.d.r))
        {
            if (loaded != mr_none)
                return {};
            for (size_t j = i + 1; j < code.size(); ++j)
                if (writes(*code[j], ins.d.r, 8))
                    return {};
            loaded = ins.d.r;
            return z3::zext(word, 64);
        }
        const auto left = operand(ins.l, i);
        if (!left)
            return {};
        if (ins.is_mov() && ins.r.t == mop_z && ins.l.size == ins.d.size)
            return left;
        if (ins.opcode == m_xdu || ins.opcode == m_xds)
        {
            if (ins.l.size >= ins.d.size || ins.r.t != mop_z)
                return {};
            const int bits = 8 * (ins.d.size - ins.l.size);
            return ins.opcode == m_xdu ? z3::zext(*left, bits) : z3::sext(*left, bits);
        }
        if (ins.d.size != ins.l.size)
            return {};
        operations.insert(i);
        if (ins.opcode == m_bnot && ins.r.t == mop_z)
            return ~*left;
        const auto right = operand(ins.r, i);
        if (!right)
            return {};
        if (ins.opcode == m_shr && i == code.size() - 1 && ins.r.size == 1)
        {
            uint64_t count;
            if (right->simplify().is_numeral_u64(count) && count == 32)
                return z3::lshr(*left, 32);
        }
        if (ins.l.size != ins.r.size)
            return {};
        if (ins.opcode == m_add)
        {
            has_add32 |= ins.d.size == 4;
            return *left + *right;
        }
        if (ins.opcode == m_mul)
        {
            has_product |= ins.d.size == 8;
            return *left * *right;
        }
        return {};
    }

    Value read(size_t before, mreg_t r, int width)
    {
        const auto key = std::make_tuple(before, r, width);
        if (const auto it = cache.find(key); it != cache.end())
            return it->second;
        if (++visits > 256 || read_depth >= limits::expression_depth)
            return {};
        ++read_depth;
        auto result = definition(before, r, width);
        --read_depth;
        cache.emplace(key, result);
        return result;
    }

    Value definition(size_t i, mreg_t r, int width)
    {
        if (store && r == source && (width == 8 || width == 4))
            return input.extract(8 * width - 1, 0);
        while (i)
        {
            const auto &ins = *code[--i];
            if (!writes(ins, r, width))
                continue;
            const auto &dest = ins.d;
            const auto result = value(i);
            if (!result)
                return {};
            if (dest.r <= r && dest.r + dest.size >= r + width)
            {
                const int start = 8 * (r - dest.r);
                return result->extract(start + 8 * width - 1, start);
            }
            // Low qword MOVSD and the upper qword write from PUNPCKLQDQ
            // retain the other half from the preceding register version.
            if (width == 16 && dest.size == 8 && ins.is_mov() && xmm(r) &&
                (dest.r == r || dest.r == r + 8))
            {
                const auto other = read(i, dest.r == r ? r + 8 : r, 8);
                if (other)
                    return dest.r == r ? z3::concat(*other, *result) : z3::concat(*result, *other);
            }
            return {};
        }
        return {};
    }

    Value relift(const mop_t &op, ea_t ea, unsigned depth = 0) const
    {
        if (depth > 2 || op.size != 8 || op.oprops || op.valnum)
            return {};
        if (op.t == mop_r && op.r == source)
            return store ? input : z3::zext(input, 56);
        if (op.t == mop_r && store && op.r == loaded)
            return word;
        if (op.t == mop_n && op.nnn)
            return session.context.bv_val(uint64_t(op.nnn->value), 64);
        if (op.t != mop_d || !op.d || op.d->iprops || op.d->ea != ea || op.d->d.t != mop_z ||
            op.d->d.size != 8)
            return {};
        const auto &ins = *op.d;
        const auto a = relift(ins.l, ea, depth + 1);
        if (!a)
            return {};
        if (ins.opcode == m_bnot && ins.r.t == mop_z)
            return ~*a;
        const auto b = relift(ins.r, ea, depth + 1);
        if (b && ins.opcode == m_add)
            return *a + *b;
        if (b && ins.opcode == m_xor)
            return *a ^ *b;
        return {};
    }

  public:
    Slice(Session &proof, ReadConstant reader, bool packed)
        : session(proof), read_constant(reader), store(packed),
          input(session.fresh_value(store ? 64 : 8)), word(session.fresh_value(64))
    {
    }

    bool prepare(const minsn_t *start, const minsn_t &site, minsn_t &replacement)
    {
        source = store ? start->l.r : start->d.r;
        for (auto *p = start; p; p = p->next)
        {
            if (code.size() > window_limit || !admitted(*p) ||
                ((store || code.size() >= 2) && writes(*p, source, 8)))
                return false;
            code.emplace_back(std::make_unique<minsn_t>(*p));
            if (p == &site)
                break;
        }
        if (code.empty() || !same(site, *code.back()))
            return false;
        const auto &last = *code.back();
        const auto original = store ? operand(last.l, code.size() - 1) : value(code.size() - 1);
        // Charge only distinct operations on the backward slice, not moves,
        // repeated reads of a shared producer or unrelated intervening work.
        // Both candidate trees have exactly two non-move operations.
        if (!original || operations.size() <= 2 || !session.has_budget())
            return false;
        minsn_t inner(site.ea);
        inner.l.make_reg(source, 8);
        inner.d.size = 8;
        Value proposal, emitted;
        if (store)
        {
            if (!packed_low || loaded == mr_none || mask_ea == BADADDR ||
                !generated::prove(session, *packed_low, input, "Packed low qword"))
                return false;
            proposal = ~input ^ word;
            inner.opcode = m_bnot;
            minsn_t outer(site.ea);
            outer.opcode = m_xor;
            outer.l.create_from_insn(&inner);
            outer.r.make_reg(loaded, 8);
            outer.d.size = 8;
            replacement.l.create_from_insn(&outer);
            emitted = relift(replacement.l, site.ea);
        }
        else
        {
            if (!has_product || !has_add32)
                return false;
            const auto divisor = generated::increment_modulus(session, input, *original);
            if (!divisor)
                return false;
            proposal = z3::urem(z3::zext(input, 56) + 1, int(*divisor));
            inner.opcode = m_add;
            inner.r.make_number(1, 8);
            replacement.opcode = m_umod;
            replacement.l.create_from_insn(&inner);
            replacement.r.make_number(*divisor, 8);
            const auto a = relift(replacement.l, site.ea), b = relift(replacement.r, site.ea);
            if (a && b && replacement.opcode == m_umod && replacement.r.t == mop_n &&
                replacement.r.nnn->value)
                emitted = z3::urem(*a, *b);
        }
        ++session.statistics.candidates;
        return emitted && generated::prove(session, *original, *proposal, "Generated projection") &&
               generated::prove(session, *original, *emitted, "Emitted generated projection",
                                DiagnosticStage::EmittedProof);
    }

    bool unchanged(const minsn_t &site, const minsn_t &replacement) const
    {
        if (replacement.iprops != site.iprops || replacement.ea != site.ea ||
            !ast::mops_equal_strict(site.d, replacement.d) ||
            (store &&
             (replacement.opcode != m_stx || !ast::mops_equal_strict(site.r, replacement.r))))
            return false;
        uint64 lo, hi;
        if (store && (!mask_at(mask_ea, lo, hi) || lo != mask_lo || hi != mask_hi))
            return false;
        auto *live = &site;
        for (auto it = code.rbegin(); it != code.rend(); ++it, live = live->prev)
            if (!live || !same(*live, **it))
                return false;
        return true;
    }
};

bool attempt(mblock_t &block, minsn_t &site, const minsn_t *start, ReadConstant reader,
             FunctionBudget &budget, Options options)
{
    options.snapshot = budget.snapshot;
    options.diagnostic = {DiagnosticPhase::Microcode, uint64_t(site.ea), int(block.mba->maturity),
                          true};
    solver_evidence::Scope scope({int64_t(get_dbctx_id()), uint64_t(block.mba->entry_ea),
                                  uint64_t(site.ea), int(block.mba->maturity), "generated"});
    Statistics stats;
    Session session(options, stats);
    session.diagnostic_block = size_t(block.serial);
    const bool store = site.opcode == m_stx;
    Slice slice(session, reader, store);
    minsn_t replacement(site);
    const bool verified = slice.prepare(start, site, replacement);
    const auto current = [&]
    {
        return chernobog_generation_budget(block.mba) == &budget &&
               budget.snapshot == options.snapshot;
    };
    const bool apply =
        verified &&
        session.eligible_for_commit(false, [&]
                                    { return current() && slice.unchanged(site, replacement); }) &&
        current();
    if (apply)
    {
        // Never replace a store instruction or its address, even after proving
        // the expression. Its memory effects and all other producers survive.
        if (store)
            site.l.swap(replacement.l);
        else
            site.swap(replacement);
        ++budget.snapshot.mutation_epoch;
        block.mark_lists_dirty();
        block.mba->mark_chains_dirty();
        ++stats.applied;
        record_diagnostic(stats, options, DiagnosticStage::Commit, DiagnosticOutcome::Applied,
                          size_t(block.serial));
    }
    if (apply || current())
        accumulate_statistics(budget.totals, stats);
    return apply;
}
} // namespace

bool generated_explicit_effects(const minsn_t &ins) { return admitted(ins); }

int simplify_generated(mba_t &mba, ReadConstant reader)
{
    auto *budget = chernobog_generation_budget(&mba);
    if (!budget || !reader || mba.is_snippet() || mba.maturity > MMAT_GENERATED || inf_is_be() ||
        PH.id != PLFM_386 || !inf_is_64bit() || mba.qty > 1024 ||
        budget->spent_ns / 1000000 >= budget->limit_ms || has_volatile_inputs(mba.entry_ea))
        return 0;
    const auto begin = Session::Clock::now();
    Options options = budget->profile == Profile::Deep ? Options::deep() : Options{};
    options.backend = budget->backend;
    const auto generation = budget->snapshot.generation;
    bool cancelled = false;
    options.cancelled = [&]
    {
        cancelled = cancelled || user_cancelled() || chernobog_generation_budget(&mba) != budget ||
                    budget->snapshot.generation != generation;
        return cancelled;
    };
    options.absolute_deadline =
        begin + std::chrono::nanoseconds(uint64_t(budget->limit_ms) * 1000000 - budget->spent_ns);
    size_t visited = 0, attempts = 0;
    int changes = 0;
    const auto active = [&]
    {
        return !cancelled && visited < 32768 && attempts < 12 &&
               Session::Clock::now() < options.absolute_deadline;
    };
    try
    {
        for (int k = 0; k < mba.qty && active(); ++k)
        {
            auto *block = mba.get_mblock(k);
            for (auto *ins = block->head; ins && active(); ins = ins->next)
            {
                ++visited;
                const bool store = ins->opcode == m_stx && ins->l.t == mop_r && ins->l.size == 8 &&
                                   xmm(ins->l.r) && ins->r.t == mop_r && ins->r.size == 2 &&
                                   ins->d.size == 8;
                if (!store && !(ins->opcode == m_shr && ins->d.t == mop_r && ins->d.size == 8 &&
                                gpr(ins->d.r) && ins->l.is_reg(ins->d.r, 8)))
                    continue;
                if (options.cancelled())
                    break;
                if (const auto *start = start_of(*ins, store))
                {
                    ++attempts;
                    if (attempt(*block, *ins, start, reader, *budget, options))
                        ++changes;
                }
            }
        }
    }
    catch (const std::exception &)
    {
        if (chernobog_generation_budget(&mba) == budget &&
            budget->snapshot.generation == generation)
            ++budget->totals.unsupported;
    }
    if (chernobog_generation_budget(&mba) == budget && budget->snapshot.generation == generation)
        budget->spent_ns += uint64_t(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Session::Clock::now() - begin)
                .count());
    return changes;
}
} // namespace chernobog::mba_smt
