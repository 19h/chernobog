#include "deobf_main.h"
#include "analysis/opaque_eval.h"
#include "analysis/mba_cobra.hpp"
#include "chernobog/build_provenance.hpp"
#include "handlers/deflatten.h"
#include "handlers/bogus_cf.h"
#include "handlers/string_decrypt.h"
#include "handlers/const_decrypt.h"
#include "handlers/indirect_branch.h"
#include "handlers/block_merge.h"
#include "handlers/select_chain.h"
#include "handlers/mba_simplify.h"
#include "handlers/mba_smt.h"
#include "handlers/mba_smt_calls.h"
#include "handlers/mba_smt_generated.hpp"
#include "handlers/mba_smt_packed.hpp"
#include "handlers/vm_mba.h"
#include "handlers/identity_call.h"
#include "handlers/stack_string.h"
#include "handlers/hikari_wrapper.h"
#include "handlers/savedregs.h"
#include "handlers/stack_alias.h"
#include "handlers/dispatcher_thread.h"
#include "handlers/objc_resolve.h"
#include "handlers/global_const.h"
#include "handlers/ptr_resolve.h"
#include "handlers/indirect_call.h"
#include "handlers/resolver_call_args.h"
#include "handlers/ctree_string_decrypt.h"
#include "handlers/ctree_const_fold.h"
#include "execution_policy.hpp"
#include "rules/rule_registry.h"
#include "../common/quiet_microcode.hpp"
#include "../hybrid/session.hpp"
#include "../hybrid/z3_bridge.hpp"
#include "../hybrid/solver_inspection.hpp"
#include "../plugin/runtime_settings.h"
#include "../trace/ida/conclusions.hpp"
#include "../trace/ida/scheduler.hpp"

#include <optional>
#include <array>

// Forward declaration
static int run_deobfuscation_passes(mbl_array_t *mba, deobf_ctx_t *ctx, bool replay_only = false);

static void ensure_current_function_explored(ea_t function_ea)
{
    const chernobog::hybrid::EnsureExploredResult result =
        chernobog::hybrid::hybrid_ensure_current_function_explored(uint64_t(function_ea));
    if (result == chernobog::hybrid::EnsureExploredResult::FAILED ||
        result == chernobog::hybrid::EnsureExploredResult::CANCELLED)
    {
        deobf::log(
            "[chernobog][rax] Pre-deobfuscation exploration for %a did not produce fresh evidence; continuing without rax evidence\n",
            function_ea);
    }
}

struct deobf_module_state_t
{
    chernobog_t *deobf = nullptr;
    chernobog_optblock_t *optblock = nullptr;
    bool active = false;
    chernobog::deobf::execution_policy_t execution_policy;
    ea_t last_inactive_ea = BADADDR;
    std::set<std::pair<ea_t, int>> optblock_processed;
    uint64_t next_mba_generation = 0;
    std::map<const mbl_array_t *, uint64_t> mba_generations;
    std::set<std::tuple<const mbl_array_t *, int, uint64_t>> mba_maturity_processed;
    std::map<ea_t, chernobog::mba_smt::FunctionBudget> mba_smt_budgets;
    std::set<ea_t> deep_functions;
};

// IDA stores one pointer for this data ID in each database context.
static int s_deobf_data_id = 0;

static deobf_module_state_t *get_deobf_state()
{
    if (s_deobf_data_id == 0 || get_dbctx_id() < 0)
        return nullptr;
    return static_cast<deobf_module_state_t *>(get_module_data(s_deobf_data_id));
}

static void register_deobf_actions();
static void unregister_deobf_actions();

void chernobog_configure_automatic_deobfuscation(bool enabled)
{
    deobf_module_state_t *state = get_deobf_state();
    if (state != nullptr)
        state->execution_policy.configure_automatic(enabled);
}

void chernobog_request_function_deobfuscation(ea_t func_ea)
{
    deobf_module_state_t *state = get_deobf_state();
    if (state != nullptr && func_ea != BADADDR)
        state->execution_policy.request(uint64_t(func_ea));
}

bool chernobog_function_deobfuscation_enabled(ea_t func_ea)
{
    const deobf_module_state_t *state = get_deobf_state();
    return state != nullptr && state->active && func_ea != BADADDR &&
           state->execution_policy.allows(uint64_t(func_ea));
}

// Clear tracking for a function to allow re-deobfuscation
void chernobog_clear_function_tracking(ea_t func_ea)
{
    deobf_module_state_t *state = get_deobf_state();

    // Clear all maturity combinations for this function from optblock tracking
    if (state != nullptr)
    {
        for (int m = 0; m < 16; ++m)
            state->optblock_processed.erase({func_ea, m});
        state->mba_maturity_processed.clear();
        state->mba_generations.clear();
    }

    // Clear deferred analysis for all handlers
    deflatten_handler_t::clear_deferred(func_ea);
    identity_call_handler_t::clear_caches();
    vm_mba_handler_t::clear_function(func_ea);
}

void chernobog_begin_mba_tracking(mbl_array_t *mba)
{
    deobf_module_state_t *state = get_deobf_state();
    if (state == nullptr || mba == nullptr)
        return;
    // IDA can do other things while recordings are read, so that this comes first. The order
    // can depend on the conclusions of the last time, which are forgotten below.
    std::shared_ptr<chernobog::trace::Schedule> schedule;
    if (chernobog_function_deobfuscation_enabled(mba->entry_ea))
        schedule = chernobog::trace::ida::scheduler::begin(mba->entry_ea);
    for (auto it = state->mba_maturity_processed.begin();
         it != state->mba_maturity_processed.end();)
    {
        if (std::get<0>(*it) == mba)
            it = state->mba_maturity_processed.erase(it);
        else
            ++it;
    }
    state->mba_generations[mba] = ++state->next_mba_generation;
    auto &budget = state->mba_smt_budgets[mba->entry_ea];
    budget = {};
    budget.profile = state->deep_functions.count(mba->entry_ea)
                         ? chernobog::mba_smt::Profile::Deep
                         : chernobog::mba_smt::Profile::Normal;
    budget.snapshot = {state->mba_generations[mba], 0};
    budget.limit_ms = budget.profile == chernobog::mba_smt::Profile::Deep ? 30000 : 1000;
    chernobog::hybrid::solver_inspection_begin(uint64_t(mba->entry_ea));
    budget.schedule = std::move(schedule);
    chernobog::trace::ida::conclusions::begin(mba->entry_ea);
}

chernobog::mba_smt::FunctionBudget *chernobog_generation_budget(mba_t *mba)
{
    auto *state = get_deobf_state();
    qstring enabled;
    if (!state || !mba || !chernobog_function_deobfuscation_enabled(mba->entry_ea) ||
        (qgetenv("CHERNOBOG_MBA_SMT", &enabled) && enabled == "0"))
        return nullptr;
    auto generation = state->mba_generations.find(mba);
    auto budget = state->mba_smt_budgets.find(mba->entry_ea);
    if (generation == state->mba_generations.end() || budget == state->mba_smt_budgets.end() ||
        generation->second != budget->second.snapshot.generation)
        return nullptr;
    return &budget->second;
}

bool chernobog_function_requires_deobfuscation(ea_t func_ea)
{
    const deobf_module_state_t *state = get_deobf_state();
    return chernobog_function_deobfuscation_enabled(func_ea) &&
           state->optblock_processed.count({func_ea, MMAT_LOCOPT}) == 0;
}

void chernobog_mark_function_deobfuscated(ea_t func_ea)
{
    deobf_module_state_t *state = get_deobf_state();
    if (state != nullptr)
        state->optblock_processed.insert({func_ea, MMAT_LOCOPT});
    chernobog::hybrid::hybrid_seal_deobfuscation_projection(uint64_t(func_ea));
}

// Clear ALL tracking caches (called on database load if CHERNOBOG_RESET=1)
void chernobog_clear_all_tracking()
{
    deobf_module_state_t *state = get_deobf_state();
    if (state != nullptr)
    {
        state->execution_policy.clear_requests();
        state->optblock_processed.clear();
        state->mba_maturity_processed.clear();
        state->mba_generations.clear();
        state->mba_smt_budgets.clear();
    }
    deflatten_handler_t::clear_cache();
    identity_call_handler_t::clear_caches();
    hikari_wrapper_handler_t::clear_cache();
    opaque_eval_t::clear_cache();
    vm_mba_handler_t::clear();
    global_const_handler_t::clear_cache();
    deobf::log_verbose("[chernobog] Cleared all deobfuscation caches\n");
}

//--------------------------------------------------------------------------
// File-based debug logging for optblock
//--------------------------------------------------------------------------
#include "../common/compat.h"

static void optblock_debug(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    deobf::debug_vlog("/tmp/optblock_debug.log", fmt, args);
    va_end(args);
}

static bool has_reachable_mba_loop(const mbl_array_t *mba)
{
    if (!mba || mba->qty <= 0 || mba->qty > int(chernobog::mba_smt::limits::blocks))
        return false;
    std::array<unsigned char, chernobog::mba_smt::limits::blocks> colors{};
    const auto visit = [&](const auto &self, int index) -> bool
    {
        if (index < 0 || index >= mba->qty || colors[index] == 2)
            return false;
        if (colors[index] == 1)
            return true;
        colors[index] = 1;
        const auto *block = mba->get_mblock(index);
        for (int successor = 0; successor < block->nsucc(); ++successor)
            if (self(self, block->succ(successor)))
                return true;
        colors[index] = 2;
        return false;
    };
    return visit(visit, 0);
}

static bool prefers_ctree_mba_budget(const mbl_array_t *mba)
{
    if (!mba || mba->qty <= 0 || mba->qty > int(chernobog::mba_smt::limits::blocks))
        return false;
    bool arithmetic = false, bitwise_or_call = false;
    size_t visits = 0;
    const auto inspect = [&](const auto &self, const minsn_t *instruction, unsigned depth) -> bool
    {
        if (!instruction || depth > chernobog::mba_smt::limits::expression_depth ||
            ++visits > chernobog::mba_smt::limits::statements)
            return false;
        switch (instruction->opcode)
        {
        case m_add:
        case m_sub:
        case m_mul:
        case m_udiv:
            arithmetic = true;
            break;
        case m_shl:
            // Compilers spell multiplication by two as a one-bit shift.
            // Sign-extension shift pairs do not qualify a Boolean helper.
            arithmetic |=
                instruction->r.t == mop_n && instruction->r.nnn && instruction->r.nnn->value == 1;
            break;
        case m_and:
        case m_or:
        case m_xor:
        case m_bnot:
        case m_call:
            bitwise_or_call = true;
            break;
        default:
            break;
        }
        for (const mop_t *operand : {&instruction->l, &instruction->r})
            if (operand->t == mop_d && !self(self, operand->d, depth + 1))
                return false;
        return true;
    };

    std::array<bool, chernobog::mba_smt::limits::blocks> visited{};
    int index = 0;
    size_t blocks = 0;
    while (index >= 0 && index < mba->qty && !visited[index])
    {
        visited[index] = true;
        ++blocks;
        const auto *block = mba->get_mblock(index);
        for (const minsn_t *instruction = block->head; instruction; instruction = instruction->next)
            if (!inspect(inspect, instruction, 0))
                return false;
        if (block->nsucc() == 0)
            return blocks == size_t(mba->qty) && arithmetic && bitwise_or_call;
        if (block->nsucc() != 1 || (block->tail && is_mcode_jcond(block->tail->opcode)))
            return false;
        index = block->succ(0);
    }
    return false;
}

static bool has_spilled_packed_inputs(const mblock_t *block, size_t &visited)
{
    using namespace chernobog::mba_smt;
    const auto *mba = block->mba;
    std::set<sval_t> extended;
    const auto spilled = [&](const mop_t &arg)
    { return arg.t == mop_S && arg.s && arg.s->mba == mba && extended.count(arg.s->off); };
    for (const auto *ins = block->head; ins && visited++ < limits::statements; ins = ins->next)
    {
        if (ins->opcode == m_mov && ins->l.t == mop_d && ins->l.d &&
            packed_qword_helper(*ins->l.d) != m_nop)
        {
            const auto &args = ins->l.d->d.f->args;
            if (spilled(args[0]) && spilled(args[1]))
                return true;
        }
        if (ins->d.t == mop_S && ins->d.s && ins->d.s->mba == mba)
        {
            if (ins->opcode == m_xdu && ins->l.size == 8 && ins->d.size == 16)
                extended.insert(ins->d.s->off);
            else
                extended.erase(ins->d.s->off);
        }
    }
    return false;
}

static int run_semantic_mba(mbl_array_t *mba)
{
    auto *state = get_deobf_state();
    if (!state || !mba)
        return 0;
    auto &budget = state->mba_smt_budgets[mba->entry_ea];
    // The extra calls-stage analysis recovers narrowed loop-carried constants.
    const bool has_loop = has_reachable_mba_loop(mba);
    if (mba->maturity == MMAT_CALLS && (!has_loop || budget.defer_packed_spills))
        return 0;
    // An outlined expression can be straight-line even inside a caller loop.
    // Wait for global propagation to remove its duplicate spill computations.
    if (mba->maturity == MMAT_LOCOPT && !inf_is_be() &&
        mba->qty <= int(chernobog::mba_smt::limits::blocks))
    {
        size_t visited = 0;
        for (int i = 1; i < mba->qty; ++i)
        {
            const auto *block = mba->get_mblock(i);
            if (((!has_loop && i == 1) || (block->flags & MBL_INLINED)) &&
                has_spilled_packed_inputs(block, visited))
            {
                budget.defer_packed_spills = true;
                return 0;
            }
        }
    }

    const unsigned total_limit = budget.limit_ms;
    struct RestoreBudget
    {
        unsigned &limit;
        unsigned original;
        ~RestoreBudget()
        {
            // The public profile remains the whole-function limit.
            limit = original;
        }
    } restore{budget.limit_ms, total_limit};

    // Ctree reconstruction can combine scalar expressions split across native
    // instructions, including helpers the user has already inlined. Preserve
    // its allowance even when no call instruction remains in the function.
    const bool legacy_ctree_normal = total_limit <= 1000 &&
                                     budget.backend == chernobog::mba_smt::Backend::Legacy &&
                                     prefers_ctree_mba_budget(mba);
    // Local microcode trees can be irreducible prefixes of a compact ctree
    // expression. Reserve three quarters of the Normal Legacy allowance for
    // that whole expression. Branches, loops, pure Boolean helpers, and unknown
    // CFGs retain their existing microcode allowance.
    budget.limit_ms =
        legacy_ctree_normal
            ? total_limit / 4
            : total_limit - std::min(total_limit / 2, total_limit > 1000 ? 3000u : 500u);
    deobf::log_verbose("[MBA SMT] Phase allocation at %a: microcode=%u ms ctree_reserve=%u ms\n",
                       mba->entry_ea, budget.limit_ms, total_limit - budget.limit_ms);
    if (mba->maturity == MMAT_LOCOPT)
    {
        const unsigned early_allowance = total_limit > 1000 ? 10000 : 250;
        const auto spent_ms = static_cast<unsigned>(budget.spent_ns / 1000000);
        budget.limit_ms = std::min(budget.limit_ms, spent_ms + early_allowance);
    }
    return chernobog::mba_smt::simplify(mba, budget);
}

void chernobog_record_catalog_application(mbl_array_t *mba, ea_t source)
{
    auto *state = get_deobf_state();
    if (!state || !mba)
        return;
    const auto found = state->mba_smt_budgets.find(mba->entry_ea);
    if (found == state->mba_smt_budgets.end())
        return;
    auto &budget = found->second;
    chernobog::mba_smt::Options event;
    event.snapshot = budget.snapshot;
    event.diagnostic = {chernobog::mba_smt::DiagnosticPhase::Catalog, uint64_t(source),
                        int(mba->maturity), source != BADADDR};
    ++budget.catalog_applied;
    ++budget.snapshot.mutation_epoch;
    chernobog::mba_smt::record_diagnostic(budget.totals, event,
                                          chernobog::mba_smt::DiagnosticStage::Commit,
                                          chernobog::mba_smt::DiagnosticOutcome::Applied);
}

qstring chernobog_mba_smt_statistics(ea_t ea)
{
    qstring result;
    auto *state = get_deobf_state();
    if (!state)
        return "{}";
    auto found = state->mba_smt_budgets.find(ea);
    if (found == state->mba_smt_budgets.end())
        return "{}";
    const auto &budget = found->second;
    const auto &statistics = budget.totals;
    result.sprnt("{\"budget_ms\":%u,\"elapsed_ns\":%llu,"
                 "\"candidates\":%zu,\"verified\":%zu,\"applied\":%zu,\"disproved\":%zu,"
                 "\"unsupported\":%zu,\"unknown\":%zu,"
                 "\"invariants\":%zu,\"invariants_rejected\":%zu,\"exhausted\":%zu",
                 budget.limit_ms, static_cast<unsigned long long>(budget.spent_ns),
                 statistics.candidates, statistics.verified, statistics.applied,
                 statistics.disproved, statistics.unsupported, statistics.unknown,
                 statistics.invariants, statistics.invariants_rejected, statistics.exhausted);
    result.cat_sprnt(
        ",\"algebraic\":{\"backend\":\"%s\",\"diagnostic\":\"%s\",\"vendor_tree\":\"%s\",\"calls\":%zu,\"candidates\":%zu,\"unchanged\":%zu,\"unsupported\":%zu,\"exhausted\":%zu,\"failures\":%zu,\"proved\":%zu,\"emitted_proved\":%zu,\"applied\":%zu,\"frame_rejections\":%zu,\"raw_leaves\":%zu,\"input_nodes\":%zu,\"output_nodes\":%zu,\"raw_support\":%zu,\"canonical_support\":%zu,\"scratch_peak_bytes\":%zu,\"generation_ns\":%llu,\"candidate_proof_ns\":%llu,\"emission_ns\":%llu,\"emitted_proof_ns\":%llu,\"overshoot_ns\":%llu,\"process_peak_rss_bytes\":%llu,\"rejected_mutations\":%zu,\"cancel_stage\":%u,\"deadline_overshoot_ns\":%llu,\"last_solver_observed\":%u,\"last_solver_usable\":%s,\"last_status\":%u,\"last_reason\":%u,\"spot_check\":%s,\"raw_vars\":[",
        budget.backend == chernobog::mba_smt::Backend::Cobra ? "cobra" : "legacy",
        budget.backend_notice, chernobog::build_provenance::cobra_tree, statistics.cobra.calls,
        statistics.cobra.candidates, statistics.cobra.unchanged, statistics.cobra.unsupported,
        statistics.cobra.exhausted, statistics.cobra.failures, statistics.cobra.proved,
        statistics.cobra.emitted_proved, statistics.cobra.applied,
        statistics.cobra.frame_rejections, statistics.cobra.raw_leaves,
        statistics.cobra.input_nodes, statistics.cobra.output_nodes, statistics.cobra.raw_support,
        statistics.cobra.canonical_support, statistics.cobra.scratch_peak_bytes,
        static_cast<unsigned long long>(statistics.cobra.generation_ns),
        static_cast<unsigned long long>(statistics.cobra.candidate_proof_ns),
        static_cast<unsigned long long>(statistics.cobra.emission_ns),
        static_cast<unsigned long long>(statistics.cobra.emitted_proof_ns),
        static_cast<unsigned long long>(statistics.cobra.overshoot_ns),
        static_cast<unsigned long long>(
            chernobog::mba_smt::cobra_backend::process_peak_rss_bytes()),
        statistics.rejected_mutations, unsigned(statistics.cancel_stage),
        static_cast<unsigned long long>(statistics.deadline_overshoot_ns),
        statistics.last_solver_observed, statistics.last_solver_usable ? "true" : "false",
        statistics.cobra.last_status, statistics.cobra.last_reason,
        statistics.cobra.spot_check ? "true" : "false");
    for (size_t i = 0; i < statistics.cobra.raw_support && i < statistics.cobra.raw_indices.size();
         ++i)
    {
        if (i)
            result += ",";
        result.cat_sprnt("\"v%u\"", statistics.cobra.raw_indices[i]);
    }
    result.cat_sprnt(
        "],\"admitted\":%zu,\"rejected\":%zu,\"input_cost\":%zu,\"output_cost\":%zu,\"extraction_ns\":%llu,\"invocation_ns\":%llu,\"reconstruction_ns\":%llu,\"cleanup_ns\":%llu,\"timings_complete\":%s,\"last_candidate_verdict\":%u,\"last_emitted_verdict\":%u,\"last_receipt_cobra\":%s,\"last_deadline_exempt\":%s,\"snapshot_generation\":%llu,\"mutation_epoch\":%llu,\"last_generation_phase\":%u}}",
        statistics.cobra.admitted, statistics.cobra.rejected, statistics.cobra.input_cost,
        statistics.cobra.output_cost,
        static_cast<unsigned long long>(statistics.cobra.extraction_ns),
        static_cast<unsigned long long>(statistics.cobra.invocation_ns),
        static_cast<unsigned long long>(statistics.cobra.reconstruction_ns),
        static_cast<unsigned long long>(statistics.cobra.cleanup_ns),
        statistics.cobra.timings_complete ? "true" : "false", statistics.last_candidate_verdict,
        statistics.last_emitted_verdict, statistics.last_receipt_cobra ? "true" : "false",
        statistics.last_deadline_exempt ? "true" : "false",
        static_cast<unsigned long long>(budget.snapshot.generation),
        static_cast<unsigned long long>(budget.snapshot.mutation_epoch),
        statistics.cobra.last_generation_phase);
    // The existing algebraic object remains unchanged for API compatibility.
    result.remove(result.length() - 1, 1);
    result.cat_sprnt(
        ",\"catalog_applied\":%zu,\"cleanup_applied\":%zu,\"handler_changes\":%zu,\"regions\":{\"capacity\":%zu,\"unrecorded\":%llu,\"counts\":{",
        budget.catalog_applied, budget.cleanup_applied, budget.handler_changes,
        chernobog::mba_smt::RegionDiagnostics::capacity,
        static_cast<unsigned long long>(statistics.regions.unrecorded));
    for (size_t i = 0; i < statistics.regions.counts.size(); ++i)
    {
        if (i)
            result += ",";
        result.cat_sprnt("\"%s\":%llu",
                         chernobog::mba_smt::diagnostic_outcome_name(
                             static_cast<chernobog::mba_smt::DiagnosticOutcome>(i)),
                         static_cast<unsigned long long>(statistics.regions.counts[i]));
    }
    result += "},\"events\":[";
    for (size_t i = 0; i < statistics.regions.used; ++i)
    {
        const auto &event = statistics.regions.events[i];
        if (i)
            result += ",";
        result.cat_sprnt("{\"phase\":\"%s\",\"stage\":\"%s\",\"outcome\":\"%s\",\"source_ea\":",
                         chernobog::mba_smt::diagnostic_phase_name(event.context.phase),
                         chernobog::mba_smt::diagnostic_stage_name(event.stage),
                         chernobog::mba_smt::diagnostic_outcome_name(event.outcome));
        if (event.context.source_known)
            result.cat_sprnt("\"0x%llX\"",
                             static_cast<unsigned long long>(event.context.source_ea));
        else
            result += "null";
        result.cat_sprnt(
            ",\"maturity\":%d,\"block\":%zu,\"statement\":%zu,\"generation\":%llu,\"mutation_epoch\":%llu,\"region_key\":\"%016llx\",\"generation_reason\":%u,\"reject_reason\":%u}",
            event.context.maturity, event.block, event.statement,
            static_cast<unsigned long long>(event.snapshot.generation),
            static_cast<unsigned long long>(event.snapshot.mutation_epoch),
            static_cast<unsigned long long>(event.region_key), event.generation_reason,
            unsigned(event.reject_reason));
    }
    result += "]}}";
    return result;
}

int chernobog_simplify_mba_calls(cfuncptr_t &function)
{
    auto *state = get_deobf_state();
    if (!state || !function || !chernobog_function_deobfuscation_enabled(function->entry_ea))
    {
        return 0;
    }
    bool regenerated = false;
    for (unsigned attempt = 0; attempt < 2; ++attempt)
    {
        const auto result = chernobog::mba_smt::simplify_calls(
            function, state->mba_smt_budgets[function->entry_ea]);
        if (result.refresh_caller && attempt == 0)
        {
            // Decompiling a helper can refine IDA's guessed prototype. Refresh
            // the caller once so arguments discarded by its old guess become
            // available. No user declaration is overwritten by this pass.
            const ea_t entry = function->entry_ea;
            mark_cfunc_dirty(entry, false);
            hexrays_failure_t failure;
            cfuncptr_t refreshed = decompile(get_func(entry), &failure, DECOMP_NO_CACHE);
            if (refreshed)
            {
                function = refreshed;
                regenerated = true;
                continue;
            }
        }
        if (result.changes)
        {
            const int cleanup = ctree_const_fold_handler_t::run(function);
            state->mba_smt_budgets[function->entry_ea].cleanup_applied +=
                size_t(std::max(0, cleanup));
            function->recalc_item_addresses();
        }
        const auto &completed = state->mba_smt_budgets[function->entry_ea];
        deobf::log(
            "[chernobog] Ctree snapshot %a generation=%llu: catalog=%zu semantic=%zu cleanup=%zu\n",
            function->entry_ea, static_cast<unsigned long long>(completed.snapshot.generation),
            completed.catalog_applied, completed.totals.applied, completed.cleanup_applied);
        return result.changes + int(regenerated);
    }
    return int(regenerated);
}

namespace
{
struct deep_profile_t
{
    deobf_module_state_t *state = get_deobf_state();
    ea_t function_ea;
    bool already_enabled = false;

    explicit deep_profile_t(ea_t ea) : function_ea(ea)
    {
        if (state)
        {
            already_enabled = state->deep_functions.count(ea) != 0;
            state->deep_functions.insert(ea);
        }
    }

    ~deep_profile_t()
    {
        if (state && !already_enabled)
        {
            state->deep_functions.erase(function_ea);
        }
    }
};
}

int chernobog_simplify_mba_calls(vdui_t *view)
{
    if (!view || !view->cfunc)
    {
        return 0;
    }
    const ea_t entry = view->cfunc->entry_ea;
    qstring title;
    if (!get_widget_title(&title, view->ct))
    {
        return 0;
    }
    func_t *native = get_func(entry);
    if (!native)
    {
        return 0;
    }

    std::optional<deep_profile_t> profile;
    if (auto *state = get_deobf_state())
    {
        const auto budget = state->mba_smt_budgets.find(entry);
        if (budget != state->mba_smt_budgets.end() &&
            budget->second.limit_ms > chernobog::mba_smt::limits::normal_budget_ms)
        {
            profile.emplace(entry);
        }
    }

    // A cfuncptr_t copy still aliases the displayed tree. Editing it can leave
    // the viewer's item pointers and text anchors dangling during solver work.
    // Build a private tree, then let switch_to replace both the tree and text.
    hexrays_failure_t failure;
    cfuncptr_t updated = decompile(native, &failure, DECOMP_NO_CACHE);
    if (!updated)
    {
        return 0;
    }
    const int changes = chernobog_simplify_mba_calls(updated);
    TWidget *widget = find_widget(title.c_str());
    vdui_t *current = widget ? get_widget_vdui(widget) : nullptr;
    if (changes && current && current->cfunc && current->cfunc->entry_ea == entry)
    {
        current->switch_to(updated, false);
    }
    return changes;
}

bool chernobog_deep_deobfuscate(ea_t ea, qstring *text)
{
    auto *function = get_func(ea);
    if (!function || !get_deobf_state())
        return false;
    deep_profile_t profile(function->start_ea);
    chernobog_request_function_deobfuscation(function->start_ea);
    chernobog_clear_function_tracking(function->start_ea);
    mark_cfunc_dirty(function->start_ea, false);
    hexrays_failure_t failure;
    auto cfunc = decompile(function, &failure, DECOMP_NO_CACHE);
    if (!cfunc)
        return false;
    chernobog_simplify_mba_calls(cfunc);
    if (text)
    {
        qstring_printer_t printer(cfunc, *text, false);
        cfunc->print_func(printer);
    }
    return true;
}

//--------------------------------------------------------------------------
// Block-level optimizer callback - runs at various maturity levels
//--------------------------------------------------------------------------
int idaapi chernobog_optblock_t::func(mblock_t *blk)
{
    optblock_debug("[optblock] func() called\n");

    // Debug: log every call to see if we're being invoked
    if (get_dbctx_id() != owner_database_ || chernobog::QuietMicrocode::is_active())
        return 0;
    if (!blk || !blk->mba)
    {
        optblock_debug("[optblock] null blk or mba!\n");
        msg("[optblock] Called with null blk or mba\n");
        return 0;
    }

    int maturity = blk->mba->maturity;
    deobf_module_state_t *state = get_deobf_state();
    const bool enabled = chernobog_function_deobfuscation_enabled(blk->mba->entry_ea);
    optblock_debug("[optblock] enabled=%d, entry_ea=%llx, maturity=%d, blk=%d\n", enabled ? 1 : 0,
                   (unsigned long long)blk->mba->entry_ea, maturity, blk->serial);

    if (!enabled)
    {
        // Only log once per function to avoid spam
        if (state != nullptr && blk->mba->entry_ea != state->last_inactive_ea)
        {
            state->last_inactive_ea = blk->mba->entry_ea;
            deobf::log_verbose("[optblock] automatic deobfuscation disabled, skipping %a\n",
                               blk->mba->entry_ea);
        }
        return 0;
    }

    mbl_array_t *mba = blk->mba;
    ea_t func_ea = mba->entry_ea;
    chernobog::solver_evidence::Scope query_scope(
        {int64_t(get_dbctx_id()), uint64_t(func_ea), UINT64_MAX, int(mba->maturity), "optblock"});
    // maturity already declared above

    if (maturity != MMAT_LOCOPT && maturity != MMAT_CALLS && maturity != MMAT_GLBOPT1 &&
        maturity != MMAT_GLBOPT2)
        return 0;

    // Hex-Rays invokes optblock once per block. Deduplicate within this MBA,
    // while retaining separate function-level state for one-shot database and
    // byte mutations. A later no-cache decompilation gets a new hxe_microcode
    // lifecycle and must receive all transient microcode rewrites again.
    auto generation = state->mba_generations.find(mba);
    if (generation == state->mba_generations.end())
    {
        // Fail-safe for decompiler builds that omit hxe_microcode for a
        // cached MBA: assign a database-local lifecycle generation here.
        generation = state->mba_generations.emplace(mba, ++state->next_mba_generation).first;
    }
    const auto mba_key =
        std::make_tuple(static_cast<const mbl_array_t *>(mba), maturity, generation->second);
    if (!state->mba_maturity_processed.insert(mba_key).second)
    {
        optblock_debug("[optblock] Already processed MBA %p/%d\n", static_cast<void *>(mba),
                       maturity);
        return 0;
    }

    const auto key = std::make_pair(func_ea, maturity);
    const bool first_function_pass = state->optblock_processed.insert(key).second;

    optblock_debug("[optblock] NEW processing: maturity=%d, func=%llx\n", maturity,
                   (unsigned long long)func_ea);
    deobf::log_verbose("[optblock] Processing %a at maturity %d (blk %d)\n", func_ea, maturity,
                       blk->serial);

    // Run full deobfuscation at maturity 3 (MMAT_LOCOPT) - first opportunity for CFG mods
    if (maturity == MMAT_LOCOPT)
    {
        optblock_debug("[optblock] Running %s deobfuscation passes at maturity 3\n",
                       first_function_pass ? "FULL" : "REPLAY-SAFE");
        deobf_ctx_t full_ctx;
        full_ctx.mba = mba;
        full_ctx.func_ea = func_ea;

        const int full_changes = run_deobfuscation_passes(mba, &full_ctx, !first_function_pass);
        // The prerequisite captured the pre-pass identity. Preserve only the
        // display-only runtime plaintext projection across the exact bytes
        // written by this trusted pass; proof consumers remain fail-closed.
        chernobog::hybrid::hybrid_seal_deobfuscation_projection(uint64_t(func_ea));
        optblock_debug("[optblock] Detected obfuscations: 0x%x\n", full_ctx.detected_obf);
        optblock_debug(
            "[optblock] Full deobfuscation complete, changes: blocks=%d, branches=%d, indirect=%d\n",
            full_ctx.blocks_merged, full_ctx.branches_simplified, full_ctx.indirect_resolved);
        // The complete pass already includes global-constant and deflattening
        // handlers. Report its mutations to Hex-Rays and do not run those
        // handlers a second time on the same microcode maturity.
        return full_changes + run_semantic_mba(mba);
    }

    // Two-phase deflattening approach:
    //
    // NOTE: optblock handlers are typically NOT called at maturity 0.
    // IDA only starts invoking optblock at MMAT_LOCOPT (3) and above.
    //
    // So we do both analysis and application at maturity 3 (MMAT_LOCOPT),
    // which is the earliest maturity where optblock is invoked and where
    // the CFG is stable enough for modification.
    //
    // At maturity 3, the state machine patterns are still visible (switch/case
    // with state constants), but the CFG has explicit gotos that can be modified.

    // At MMAT_CALLS, specifically try to resolve indirect calls
    // This is when mcallinfo is available, making it safe to modify calls
    if (maturity == MMAT_CALLS)
    {
        deobf_ctx_t icall_ctx;
        icall_ctx.mba = mba;
        icall_ctx.func_ea = func_ea;

        int total_changes = stack_alias::run(mba);
        total_changes += dispatcher_thread::run(mba);
        total_changes += resolver_call_args_handler_t::run(mba, &icall_ctx);
        if (vm_mba_handler_t::detect(mba))
            total_changes += vm_mba_handler_t::run(mba, &icall_ctx);

        if (indirect_call_handler_t::detect(mba))
        {
            optblock_debug("[optblock] Running indirect call handler at MMAT_CALLS\n");
            deobf::log_verbose("[optblock] Running indirect call deobfuscation "
                               "at maturity %d (MMAT_CALLS)\n",
                               maturity);
            int changes = indirect_call_handler_t::run(mba, &icall_ctx);
            if (changes > 0)
            {
                deobf::log_verbose("[optblock] Resolved %d indirect calls at MMAT_CALLS\n",
                                   icall_ctx.indirect_resolved);
                total_changes += changes;
            }
        }
        return total_changes + run_semantic_mba(mba);
    }

    if (maturity == MMAT_GLBOPT2)
    {
        deobf_ctx_t late_ctx;
        late_ctx.mba = mba;
        late_ctx.func_ea = func_ea;
        int late_changes = 0;
        if (vm_mba_handler_t::detect(mba))
        {
            late_changes += vm_mba_handler_t::run(mba, &late_ctx);
            vm_mba_handler_t::dump_summary(func_ea);
        }
        if (mba_simplify_handler_t::detect(mba))
            late_changes += mba_simplify_handler_t::run(mba, &late_ctx);
        return late_changes + run_semantic_mba(mba);
    }

    deobf_ctx_t ctx;
    ctx.mba = mba;
    ctx.func_ea = func_ea;

    int total_changes = maturity == MMAT_GLBOPT1 ? run_semantic_mba(mba) : 0;

    // Try global constant inlining - works better at later maturity when addresses resolved
    if (maturity >= MMAT_LOCOPT && global_const_handler_t::detect(mba))
    {
        deobf::log_verbose("[optblock] Detected global constants at maturity %d\n", maturity);
        int changes = global_const_handler_t::run(mba, &ctx);
        if (changes > 0)
        {
            deobf::log_verbose("[optblock] Global const handler applied %d changes\n", changes);
            total_changes += changes;
        }
    }

    // Check for pending identity call analysis from maturity 0
    if (identity_call_handler_t::has_pending_analysis(func_ea))
    {
        deobf::log_verbose("[optblock] Applying deferred identity call transformations for %a\n",
                           func_ea);
        int changes = identity_call_handler_t::apply_deferred(mba, &ctx);
        if (changes > 0)
        {
            deobf::log_verbose("[optblock] Identity call handler applied %d changes\n", changes);
            total_changes += changes;
        }
    }

    // Check if we have pending deflattening analysis from maturity 0
    // The maturity 0 analysis uses block ADDRESSES which are stable across maturities
    if (deflatten_handler_t::has_pending_analysis(func_ea))
    {
        deobf::log_verbose("[optblock] Applying deferred analysis from maturity 0 for %a\n",
                           func_ea);
        int changes = deflatten_handler_t::apply_deferred(mba, &ctx);
        if (changes > 0)
        {
            deobf::log_verbose(
                "[optblock] Deflattening applied %d changes from deferred analysis\n", changes);
            total_changes += changes;
        }
        else
        {
            deobf::log_verbose("[optblock] Deferred analysis made no changes, "
                               "trying fresh analysis\n");
            // Fall through to fresh analysis
        }
        // apply_deferred clears the deferred analysis, so we won't try again
        if (changes > 0)
            return total_changes;
    }

    // No deferred analysis or it didn't help - try fresh analysis at maturity 3
    if (!deflatten_handler_t::detect(mba, &ctx))
    {
        deobf::log_verbose("[optblock] No flattening detected at %a\n", func_ea);
        return 0;
    }

    deobf::log_verbose("[optblock] Detected flattening at %a, running fresh analysis...\n",
                       func_ea);

    // Run the full deflattening pass
    int changes = deflatten_handler_t::run(mba, &ctx);
    if (changes > 0)
    {
        deobf::log_verbose("[optblock] Deflattening applied %d changes\n", changes);
    }
    else
    {
        deobf::log_verbose("[optblock] Deflattening found patterns but made no changes\n");
    }

    return changes;
}

//--------------------------------------------------------------------------
// Constructor/Destructor
//--------------------------------------------------------------------------
chernobog_t::chernobog_t() : owner_database_(get_dbctx_id()) {}

chernobog_optblock_t::chernobog_optblock_t() : owner_database_(get_dbctx_id()) {}

chernobog_t::~chernobog_t() {}

//--------------------------------------------------------------------------
// optinsn_t callback - called during microcode optimization
// This is where we do instruction-level simplification
//--------------------------------------------------------------------------
int idaapi chernobog_t::func(mblock_t *blk, minsn_t *ins, int optflags)
{
    if (get_dbctx_id() != owner_database_ || chernobog::QuietMicrocode::is_active())
        return 0;
    if (!blk || !ins)
    {
        return 0;
    }
    if (blk->mba == nullptr || !chernobog_function_deobfuscation_enabled(blk->mba->entry_ea))
    {
        return 0;
    }

    chernobog::solver_evidence::Scope query_scope({int64_t(get_dbctx_id()),
                                                   uint64_t(blk->mba->entry_ea), uint64_t(ins->ea),
                                                   int(blk->mba->maturity), "optinsn"});

    // Debug: log ldx instructions (opcode 14)
    if (ins->opcode == m_ldx)
    {
        static int ldx_count = 0;
        if (ldx_count < 20)
        {
            ++ldx_count;
            deobf::log_verbose("[optinsn] m_ldx: r.t=%d\n", ins->r.t);
        }
    }

    int changes = 0;

    // Try global constant inlining
    changes += global_const_handler_t::simplify_insn(blk, ins, nullptr);

    // VM rewrites are restricted to functions structurally admitted by the
    // opt-in detector at an earlier block maturity.
    changes += vm_mba_handler_t::simplify_insn(blk, ins, nullptr);

    // Try MBA simplification on this instruction
    changes += mba_simplify_handler_t::simplify_insn(blk, ins, nullptr);

    return changes;
}

//--------------------------------------------------------------------------
// Main deobfuscation entry point - from mba (used by auto mode)
//--------------------------------------------------------------------------
void chernobog_t::deobfuscate_mba(mbl_array_t *mba)
{
    if (!mba)
        return;

    chernobog_request_function_deobfuscation(mba->entry_ea);
    if (!chernobog_function_requires_deobfuscation(mba->entry_ea))
    {
        deobf::log(
            "[chernobog] Function %a already has a completed deobfuscation pass; duplicate request skipped\n",
            mba->entry_ea);
        return;
    }

    ensure_current_function_explored(mba->entry_ea);
    deobf::log("[chernobog] Deobfuscating %a (from mba)\n", mba->entry_ea);

    deobf_ctx_t ctx;
    ctx.mba = mba;
    ctx.func_ea = mba->entry_ea;

    // Run the core deobfuscation logic
    run_deobfuscation_passes(mba, &ctx);
    chernobog_mark_function_deobfuscated(mba->entry_ea);
}

//--------------------------------------------------------------------------
// Main deobfuscation entry point - from cfunc
//--------------------------------------------------------------------------
void chernobog_t::deobfuscate_function(cfunc_t *cfunc)
{
    if (!cfunc || !cfunc->mba)
        return;

    chernobog_request_function_deobfuscation(cfunc->entry_ea);
    if (!chernobog_function_requires_deobfuscation(cfunc->entry_ea))
    {
        deobf_ctx_t ctree_ctx;
        ctree_ctx.mba = cfunc->mba;
        ctree_ctx.cfunc = cfunc;
        ctree_ctx.func_ea = cfunc->entry_ea;
        const int ctree_changes = ctree_string_decrypt_handler_t::run(cfunc, &ctree_ctx);
        deobf::log(
            "[chernobog] Function %a already has a completed MBA pass; skipped duplicate byte/CFG transformations and applied %d ctree string literals\n",
            cfunc->entry_ea, ctree_changes);
        return;
    }

    ensure_current_function_explored(cfunc->entry_ea);
    deobf::log("[chernobog] Deobfuscating %a\n", cfunc->entry_ea);

    deobf_ctx_t ctx;
    ctx.mba = cfunc->mba;
    ctx.cfunc = cfunc;
    ctx.func_ea = cfunc->entry_ea;

    // Run the core deobfuscation logic
    run_deobfuscation_passes(cfunc->mba, &ctx);
    chernobog_mark_function_deobfuscated(cfunc->entry_ea);
}

//--------------------------------------------------------------------------
// Core deobfuscation passes (shared by all entry points)
//--------------------------------------------------------------------------
static int run_deobfuscation_passes(mbl_array_t *mba, deobf_ctx_t *ctx, bool replay_only)
{
    if (!mba || !ctx)
        return 0;

    // Database bytes can be patched by string/constant handlers. Restrict
    // global-value memoization to one coherent pass.
    opaque_eval_t::clear_cache();

    // Expose exact stack stores before detecting state-machine transitions.
    const int stack_changes = stack_alias::run(mba);

    // Detect what obfuscations are present
    ctx->detected_obf = chernobog_t::detect_obfuscations(mba);

    deobf::log("[chernobog] Obfuscation candidates: 0x%x\n", ctx->detected_obf);

    if (!replay_only && (ctx->detected_obf & OBF_STRING_ENC))
    {
        deobf::log("[chernobog] - String encryption detected\n");
    }
    if (ctx->detected_obf & OBF_CONST_ENC)
    {
        deobf::log("[chernobog] - Constant encryption detected\n");
    }
    if (ctx->detected_obf & OBF_FLATTENED)
    {
        deobf::log("[chernobog] - Control flow flattening detected\n");
    }
    if (ctx->detected_obf & OBF_BOGUS_CF)
    {
        deobf::log("[chernobog] - Bogus control flow detected\n");
    }
    if (ctx->detected_obf & OBF_INDIRECT_BR)
    {
        deobf::log("[chernobog] - Indirect branches detected\n");
    }
    if (ctx->detected_obf & OBF_SUBSTITUTION)
    {
        deobf::log("[chernobog] - Instruction substitution/MBA candidate\n");
    }
    if (ctx->detected_obf & OBF_SAVEDREGS)
    {
        deobf::log("[chernobog] - Register demotion (savedregs) detected\n");
    }
    if (ctx->detected_obf & OBF_OBJC_OBFUSC)
    {
        deobf::log("[chernobog] - Obfuscated ObjC calls detected\n");
    }
    if (ctx->detected_obf & OBF_GLOBAL_CONST)
    {
        deobf::log("[chernobog] - Global constants detected\n");
    }
    if (!replay_only && (ctx->detected_obf & OBF_PTR_INDIRECT))
    {
        deobf::log("[chernobog] - Indirect pointer references detected\n");
    }
    if (ctx->detected_obf & OBF_INDIRECT_CALL)
    {
        deobf::log("[chernobog] - Indirect call obfuscation detected\n");
    }
    if (ctx->detected_obf & OBF_VM_MBA)
    {
        deobf::log("[chernobog] - VM-family MBA handler detected\n");
    }
    if (ctx->detected_obf & OBF_SELECT_CHAIN)
    {
        deobf::log("[chernobog] - Long select chain detected\n");
    }

    // Apply deobfuscation passes in order
    int total_changes = 0;
    std::vector<std::pair<const char *, int>> applied_changes;
    const auto record_changes = [&](const char *label, int changes)
    {
        if (changes <= 0)
            return;
        total_changes += changes;
        applied_changes.emplace_back(label, changes);
    };
    record_changes("Stack aliases resolved", stack_changes);
    record_changes("Dispatcher paths resolved", dispatcher_thread::run(mba));

    // Collapse compiler-lowered select cascades before general CFG passes.
    // This prevents thousands of two-way blocks from reaching ctree.
    if (ctx->detected_obf & OBF_SELECT_CHAIN)
    {
        record_changes("Select chains collapsed", select_chain_handler_t::run(mba, ctx));
    }

    if (ctx->detected_obf & OBF_VM_MBA)
    {
        record_changes("VM/MBA expressions simplified", vm_mba_handler_t::run(mba, ctx));
    }

    // 1. First merge split blocks (simplest transformation)
    if (ctx->detected_obf & OBF_SPLIT_BLOCKS)
    {
        record_changes("Blocks merged", chernobog_t::merge_blocks(mba, ctx));
    }

    // 2. Decrypt strings
    if (!replay_only && (ctx->detected_obf & OBF_STRING_ENC))
    {
        record_changes("Strings decrypted", chernobog_t::decrypt_strings(mba, ctx));
    }

    // 2.5. Reconstruct stack strings
    if (ctx->detected_obf & OBF_STACK_STRING)
    {
        record_changes("Stack strings reconstructed", stack_string_handler_t::run(mba, ctx));
    }

    // 3. Decrypt constants
    if (ctx->detected_obf & OBF_CONST_ENC)
    {
        record_changes("Constants decrypted", chernobog_t::decrypt_consts(mba, ctx));
    }

    // 3.5. Inline global constants
    if (ctx->detected_obf & OBF_GLOBAL_CONST)
    {
        record_changes("Global constants inlined", global_const_handler_t::run(mba, ctx));
    }
    record_changes("Write-only stores removed",
                   global_const_handler_t::remove_write_only_stores(mba));

    // 3.6. Resolve indirect pointer references
    if (!replay_only && (ctx->detected_obf & OBF_PTR_INDIRECT))
    {
        record_changes("Pointer references resolved", ptr_resolve_handler_t::run(mba, ctx));
    }

    // 4. Simplify substituted expressions
    if (ctx->detected_obf & OBF_SUBSTITUTION)
    {
        record_changes("Substituted expressions simplified",
                       chernobog_t::simplify_substitutions(mba, ctx));
    }

    // 5. Resolve indirect branches
    if (ctx->detected_obf & OBF_INDIRECT_BR)
    {
        record_changes("Indirect branches resolved",
                       chernobog_t::resolve_indirect_branches(mba, ctx));
    }

    // 5.1. Resolve indirect calls (Hikari IndirectCall obfuscation)
    if (ctx->detected_obf & OBF_INDIRECT_CALL)
    {
        record_changes("Indirect calls resolved", indirect_call_handler_t::run(mba, ctx));
    }

    // 5.5. Resolve identity function calls
    if (ctx->detected_obf & OBF_IDENTITY_CALL)
    {
        record_changes("Identity calls resolved", identity_call_handler_t::run(mba, ctx));
    }

    // 5.6. Resolve Hikari function wrappers
    if (ctx->detected_obf & OBF_FUNC_WRAPPER)
    {
        record_changes("Function wrappers resolved", hikari_wrapper_handler_t::run(mba, ctx));
    }

    // 5.7. Resolve savedregs (register demotion) patterns
    if (ctx->detected_obf & OBF_SAVEDREGS)
    {
        record_changes("Saved-register references resolved", savedregs_handler_t::run(mba, ctx));
    }

    // 5.8. Resolve obfuscated ObjC method calls
    if (ctx->detected_obf & OBF_OBJC_OBFUSC)
    {
        record_changes("Objective-C calls resolved", objc_resolve_handler_t::run(mba, ctx));
    }

    // 6. Remove bogus control flow
    if (ctx->detected_obf & OBF_BOGUS_CF)
    {
        record_changes("Bogus branches removed", chernobog_t::remove_bogus_cf(mba, ctx));
    }
    record_changes("Dispatcher paths resolved", dispatcher_thread::run(mba));

    // 7. Deflatten control flow (most complex, do last)
    if (ctx->detected_obf & OBF_FLATTENED)
    {
        record_changes("Flattened control flow rewritten", chernobog_t::deflatten(mba, ctx));
    }

    // 8. Ctree-level string analysis (runs on cfunc if available)
    if (ctx->cfunc)
    {
        // Manual deobfuscation operates on the cfunc that entered this pass.
        // Seal after all MBA/byte handlers, before its ctree phase, so runtime
        // literals are available in this first pass as well as in the refresh
        // requested by the action handler.
        chernobog::hybrid::hybrid_seal_deobfuscation_projection(uint64_t(ctx->func_ea));
        int str_changes = ctree_string_decrypt_handler_t::run(ctx->cfunc, ctx);
        record_changes("Ctree string literals materialized", str_changes);
    }

    if (auto *state = get_deobf_state())
        state->mba_smt_budgets[ctx->func_ea].handler_changes += size_t(std::max(0, total_changes));
    if (total_changes == 0)
    {
        deobf::log("[chernobog] Handler pass complete for this IR snapshot: no changes\n");
        return 0;
    }

    deobf::log("[chernobog] Handler pass complete for this IR snapshot: %d changes\n",
               total_changes);
    for (const auto &entry : applied_changes)
        deobf::log("[chernobog]   %s: %d\n", entry.first, entry.second);
    return total_changes;
}

//--------------------------------------------------------------------------
// Deobfuscate by address
//--------------------------------------------------------------------------
void chernobog_t::deobfuscate_function(ea_t ea)
{
    func_t *func = get_func(ea);
    if (!func)
    {
        deobf::log("[chernobog] No function at %a\n", ea);
        return;
    }

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile(func, &hf, DECOMP_NO_CACHE);
    if (!cfunc)
    {
        deobf::log("[chernobog] Failed to decompile %a: %s\n", ea, hf.desc().c_str());
        return;
    }

    deobfuscate_function(cfunc);
}

//--------------------------------------------------------------------------
// Analyze function without modifying
//--------------------------------------------------------------------------
void chernobog_t::analyze_function(ea_t ea)
{
    func_t *func = get_func(ea);
    if (!func)
    {
        deobf::log("[chernobog] No function at %a\n", ea);
        return;
    }

    hexrays_failure_t hf;
    cfuncptr_t cfunc = decompile(func, &hf, DECOMP_NO_CACHE);
    if (!cfunc)
    {
        deobf::log("[chernobog] Failed to decompile %a: %s\n", ea, hf.desc().c_str());
        return;
    }

    deobf_ctx_t ctx;
    ctx.mba = cfunc->mba;
    ctx.cfunc = cfunc;
    ctx.func_ea = ea;

    uint32_t obf = detect_obfuscations(cfunc->mba);

    msg("[chernobog] Analysis of %a:\n", ea);
    msg("  Obfuscation candidates: 0x%x\n", obf);

    if (obf & OBF_FLATTENED)
        msg("  - Control flow flattening\n");
    if (obf & OBF_BOGUS_CF)
        msg("  - Bogus control flow\n");
    if (obf & OBF_STRING_ENC)
        msg("  - String encryption\n");
    if (obf & OBF_CONST_ENC)
        msg("  - Constant encryption\n");
    if (obf & OBF_INDIRECT_BR)
        msg("  - Indirect branches\n");
    if (obf & OBF_SUBSTITUTION)
        msg("  - Instruction substitution/MBA candidate\n");
    if (obf & OBF_SPLIT_BLOCKS)
        msg("  - Split basic blocks\n");
    if (obf & OBF_FUNC_WRAPPER)
        msg("  - Hikari function wrappers\n");
    if (obf & OBF_IDENTITY_CALL)
        msg("  - Identity function call obfuscation\n");
    if (obf & OBF_STACK_STRING)
        msg("  - Stack string construction\n");
    if (obf & OBF_SAVEDREGS)
        msg("  - Register demotion (savedregs patterns)\n");
    if (obf & OBF_OBJC_OBFUSC)
        msg("  - Obfuscated ObjC method calls\n");
    if (obf & OBF_GLOBAL_CONST)
        msg("  - Inlinable global constants\n");
    if (obf & OBF_PTR_INDIRECT)
        msg("  - Indirect pointer references\n");
    if (obf & OBF_INDIRECT_CALL)
        msg("  - Indirect call obfuscation (Hikari)\n");
    if (obf & OBF_VM_MBA)
        msg("  - VM-family MBA handler\n");
    if (obf & OBF_SELECT_CHAIN)
        msg("  - Long select/cmov chain\n");
    if (obf == OBF_NONE)
        msg("  - No obfuscation detected\n");
}

//--------------------------------------------------------------------------
// Detection functions
//--------------------------------------------------------------------------
uint32_t chernobog_t::detect_obfuscations(mbl_array_t *mba)
{
    if (!mba)
        return OBF_NONE;

    uint32_t detected = OBF_NONE;
    deobf_ctx_t ctx;
    ctx.mba = mba;

    // Check for control flow flattening
    if (is_flattened(mba, &ctx))
        detected |= OBF_FLATTENED;

    // Check for bogus control flow
    if (has_bogus_cf(mba, &ctx))
        detected |= OBF_BOGUS_CF;

    if (has_encrypted_strings(mba))
        detected |= OBF_STRING_ENC;

    // Check for encrypted constants (XOR patterns)
    if (has_encrypted_consts(mba))
        detected |= OBF_CONST_ENC;

    // Check for indirect branches
    if (has_indirect_branches(mba))
        detected |= OBF_INDIRECT_BR;

    // Check for instruction substitution / MBA obfuscation patterns
    if (mba_simplify_handler_t::detect(mba))
        detected |= OBF_SUBSTITUTION;

    // Check for split blocks (many small blocks with unconditional jumps)
    if (block_merge_handler_t::detect_split_blocks(mba))
        detected |= OBF_SPLIT_BLOCKS;

    // Check for identity function call obfuscation
    if (identity_call_handler_t::detect(mba))
        detected |= OBF_IDENTITY_CALL;

    // Check for stack string construction
    if (stack_string_handler_t::detect(mba))
        detected |= OBF_STACK_STRING;

    // Check for Hikari function wrappers
    if (hikari_wrapper_handler_t::detect(mba))
        detected |= OBF_FUNC_WRAPPER;

    // Check for savedregs (register demotion) patterns
    if (savedregs_handler_t::detect(mba))
        detected |= OBF_SAVEDREGS;

    // Check for obfuscated ObjC method calls
    if (objc_resolve_handler_t::detect(mba))
        detected |= OBF_OBJC_OBFUSC;

    // Check for inlinable global constants
    if (global_const_handler_t::detect(mba))
        detected |= OBF_GLOBAL_CONST;

    // Check for indirect pointer references
    if (ptr_resolve_handler_t::detect(mba))
        detected |= OBF_PTR_INDIRECT;

    // Check for indirect call obfuscation (Hikari IndirectCall)
    if (indirect_call_handler_t::detect(mba))
        detected |= OBF_INDIRECT_CALL;

    if (vm_mba_handler_t::detect(mba))
        detected |= OBF_VM_MBA;

    if (select_chain_handler_t::detect(mba))
        detected |= OBF_SELECT_CHAIN;

    return detected;
}

bool chernobog_t::is_flattened(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return deflatten_handler_t::detect(mba, ctx);
}

bool chernobog_t::has_bogus_cf(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return bogus_cf_handler_t::detect(mba, ctx);
}

bool chernobog_t::has_encrypted_strings(mbl_array_t *mba)
{
    return string_decrypt_handler_t::detect(mba);
}

bool chernobog_t::has_encrypted_consts(mbl_array_t *mba)
{
    return const_decrypt_handler_t::detect(mba);
}

bool chernobog_t::has_indirect_branches(mbl_array_t *mba)
{
    return indirect_branch_handler_t::detect(mba);
}

//--------------------------------------------------------------------------
// Deobfuscation pass wrappers
//--------------------------------------------------------------------------
int chernobog_t::deflatten(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return deflatten_handler_t::run(mba, ctx);
}

int chernobog_t::remove_bogus_cf(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return bogus_cf_handler_t::run(mba, ctx);
}

int chernobog_t::decrypt_strings(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return string_decrypt_handler_t::run(mba, ctx);
}

int chernobog_t::decrypt_consts(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return const_decrypt_handler_t::run(mba, ctx);
}

int chernobog_t::resolve_indirect_branches(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return indirect_branch_handler_t::run(mba, ctx);
}

int chernobog_t::merge_blocks(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return block_merge_handler_t::run(mba, ctx);
}

int chernobog_t::simplify_substitutions(mbl_array_t *mba, deobf_ctx_t *ctx)
{
    return mba_simplify_handler_t::run(mba, ctx);
}

//--------------------------------------------------------------------------
// Component registration
//--------------------------------------------------------------------------
bool deobf_avail()
{
    // Available on all platforms with Hex-Rays
    return true;
}

bool deobf_active()
{
    deobf_module_state_t *state = get_deobf_state();
    return state != nullptr && state->active;
}

void deobf_init()
{
    if (get_deobf_state() != nullptr)
        return;

    deobf_module_state_t *state = new deobf_module_state_t();
    set_module_data(&s_deobf_data_id, state);

    // Initialize MBA simplification (pattern matching rules)
    mba_simplify_handler_t::initialize();

    // Install instruction-level optimizer
    state->deobf = new chernobog_t();
    install_optinsn_handler(state->deobf);

    // Install block-level optimizer for CFG modifications (deflattening)
    state->optblock = new chernobog_optblock_t();
    install_optblock_handler(state->optblock);

    register_deobf_actions();

    state->active = true;
    msg("[chernobog] Deobfuscator initialized (optinsn + optblock handlers, active=true)\n");
}

void deobf_done()
{
    deobf_module_state_t *state = get_deobf_state();
    if (state == nullptr)
        return;

    state->active = false;
    unregister_deobf_actions();

    // Remove instruction-level optimizer
    if (state->deobf)
    {
        remove_optinsn_handler(state->deobf);
        delete state->deobf;
        state->deobf = nullptr;
    }

    // Remove block-level optimizer
    if (state->optblock)
    {
        remove_optblock_handler(state->optblock);
        delete state->optblock;
        state->optblock = nullptr;
    }

    // Clear any pending analysis
    deflatten_handler_t::clear_cache();
    identity_call_handler_t::clear_caches();
    vm_mba_handler_t::dump_statistics();
    vm_mba_handler_t::clear();
    global_const_handler_t::clear_cache();
    state->optblock_processed.clear();
    state->mba_maturity_processed.clear();
    state->mba_generations.clear();

    // NOTE: Do NOT call RuleRegistry::instance().clear() here!
    // The RuleRegistry singleton intentionally leaks to avoid crashes from
    // mop_t destructors calling IDA functions that are unavailable at shutdown.

    deobf::log("[chernobog] Deobfuscator terminated\n");

    deobf_module_state_t *removed =
        static_cast<deobf_module_state_t *>(clr_module_data(s_deobf_data_id));
    delete removed;
}

//--------------------------------------------------------------------------
// Action handlers for popup menu
//--------------------------------------------------------------------------
struct deobf_action_handler_t : public action_handler_t
{
    int (*action_func)(vdui_t *);

    deobf_action_handler_t(int (*f)(vdui_t *)) : action_func(f) {}

    virtual int idaapi activate(action_activation_ctx_t *ctx) override
    {
        // Check if hexrays is available before using its API
        if (!get_hexdsp())
            return 0;
        vdui_t *vu = get_widget_vdui(ctx->widget);
        if (vu)
            return action_func(vu);
        return 0;
    }

    virtual action_state_t idaapi update(action_update_ctx_t *ctx) override
    {
        // Check if hexrays is available before using its API
        if (!get_hexdsp())
            return AST_DISABLE_FOR_WIDGET;
        if (!ctx || !ctx->widget)
            return AST_DISABLE_FOR_WIDGET;
        vdui_t *vu = get_widget_vdui(ctx->widget);
        return vu ? AST_ENABLE_FOR_WIDGET : AST_DISABLE_FOR_WIDGET;
    }
};

static int do_deobfuscate(vdui_t *vu)
{
    if (!vu || !vu->cfunc)
        return 0;

    chernobog_request_function_deobfuscation(vu->cfunc->entry_ea);
    const bool redo_mba = chernobog_function_requires_deobfuscation(vu->cfunc->entry_ea);
    chernobog_t::deobfuscate_function(vu->cfunc);
    if (redo_mba)
        vu->refresh_view(true);
    else
        vu->refresh_ctext();
    chernobog_simplify_mba_calls(vu);
    return 1;
}

static int do_analyze(vdui_t *vu)
{
    if (!vu || !vu->cfunc)
        return 0;

    chernobog_t::analyze_function(vu->cfunc->entry_ea);
    return 1;
}

static int do_deep_deobfuscate(vdui_t *vu)
{
    if (!vu || !vu->cfunc)
        return 0;
    const auto ea = vu->cfunc->entry_ea;
    deep_profile_t profile(ea);
    chernobog_request_function_deobfuscation(ea);
    chernobog_clear_function_tracking(ea);
    mark_cfunc_dirty(ea, false);
    vu->refresh_view(true);
    chernobog_simplify_mba_calls(vu);
    return 1;
}

static deobf_action_handler_t ah_deobf(do_deobfuscate);
static deobf_action_handler_t ah_analyze(do_analyze);
static deobf_action_handler_t ah_deep(do_deep_deobfuscate);
static deobf_action_handler_t
    ah_settings([](vdui_t *view) { return chernobog::runtime_settings::show(view) ? 1 : 0; });

static const action_desc_t actions[] = {
    ACTION_DESC_LITERAL("chernobog:settings", "Runtime settings... (Chernobog)", &ah_settings,
                        nullptr, "Configure deobfuscation for this IDA process", -1),
    ACTION_DESC_LITERAL("chernobog:deobfuscate", "Deobfuscate (Chernobog)", &ah_deobf,
                        "Ctrl+Shift+D", nullptr, -1),
    ACTION_DESC_LITERAL("chernobog:analyze", "Analyze obfuscation (Chernobog)", &ah_analyze,
                        "Ctrl+Shift+A", nullptr, -1),
    ACTION_DESC_LITERAL("chernobog:deep_deobfuscate", "Deep deobfuscation (Chernobog)", &ah_deep,
                        nullptr, "Semantic MBA analysis with a 30 second budget", -1),
};

void deobf_attach_popup(TWidget *widget, TPopupMenu *popup, vdui_t *vu)
{
    if (!vu)
        return;

    for (const auto &act : actions)
    {
        attach_action_to_popup(widget, popup, act.name);
    }
}

static bool s_actions_registered = false;
static size_t s_action_users = 0;

static void register_deobf_actions()
{
    ++s_action_users;
    if (s_action_users > 1)
        return;
    bool registered_any = false;
    for (const auto &act : actions)
    {
        registered_any |= register_action(act);
    }
    s_actions_registered = registered_any;
}

static void unregister_deobf_actions()
{
    if (s_action_users == 0)
        return;
    --s_action_users;
    if (s_action_users != 0 || !s_actions_registered)
        return;
    for (const auto &act : actions)
    {
        unregister_action(act.name);
    }
    s_actions_registered = false;
}

// Register component
REGISTER_COMPONENT(deobf_avail, deobf_active, deobf_init, deobf_done, deobf_attach_popup,
                   "Chernobog", chernobog, chernobog)
