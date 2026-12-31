#include "recurrent_switch.h"

#include "../analysis/z3_solver.h"
#include "../../common/compat.h"
#include "../../trace/ida/conclusions.hpp"

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace recurrent_switch
{
namespace
{

constexpr std::size_t k_max_path_blocks = 32;
constexpr std::size_t k_max_paths_per_case = 256;
constexpr std::size_t k_max_total_paths = 4096;
constexpr std::size_t k_max_work_items_per_case = 4096;
constexpr std::size_t k_max_entry_work_items = 4096;
// A few converged/type-refined paths in the reference recurrent dispatcher
// require slightly more than 100 ms for Z3's uniqueness counterexample check.
// Keep both a per-query bound and a hard wall-clock bound so those paths are
// deterministic without allowing decompilation-time solver runaway.
constexpr unsigned k_solver_query_budget_ms = 1000;
constexpr unsigned k_solver_total_budget_ms = 30000;

class scoped_solver_timeout_t
{
  public:
    scoped_solver_timeout_t() : previous_(z3_solver::get_global_timeout()) {}
    ~scoped_solver_timeout_t() { z3_solver::set_global_timeout(previous_); }

  private:
    unsigned previous_;
};

bool apply_remaining_solver_budget(const std::chrono::steady_clock::time_point &deadline)
{
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline - std::chrono::steady_clock::now())
                               .count();
    if (remaining <= 0)
        return false;
    z3_solver::set_global_timeout(
        static_cast<unsigned>(std::min<int64_t>(remaining, k_solver_query_budget_ms)));
    return true;
}

struct storage_key_t
{
    mopt_t type = mop_z;
    uint64_t id = 0;
    int size = 0;

    bool operator<(const storage_key_t &other) const
    {
        if (type != other.type)
            return type < other.type;
        if (id != other.id)
            return id < other.id;
        return size < other.size;
    }
};

struct edge_key_t
{
    int source = -1;
    int destination = -1;

    bool operator<(const edge_key_t &other) const
    {
        return source < other.source || (source == other.source && destination < other.destination);
    }
};

struct case_path_t
{
    uint64_t state = 0;
    std::vector<int> blocks;
    std::vector<edge_key_t> edges;
    std::optional<int> resolved_target;
    bool infeasible = false;
};

enum class selector_resolution_kind_t
{
    resolved,
    infeasible,
    unresolved,
};

struct selector_resolution_t
{
    selector_resolution_kind_t kind = selector_resolution_kind_t::unresolved;
    int target = -1;
};

struct edge_proof_t
{
    std::set<int> targets;
    bool unresolved = false;
    bool suffix_safe = true;
};

// A branch-selecting case can converge through a shared block that performs
// real program updates as well as assigning the next encoded state.  Such a
// block cannot be skipped.  Preserve it on both arms by retaining the
// original for the direct arm and cloning it into the one-way arm.
struct split_rewrite_t
{
    uint64_t state = 0;
    int branch = -1;
    int alternate = -1;
    std::vector<int> suffix;
    int direct_target = -1;
    int alternate_target = -1;
};

struct specialization_rewrite_t
{
    uint64_t state = 0;
    int predecessor = -1;
    int frontier = -1;
    int target = -1;
};

std::optional<storage_key_t> storage_key(const mop_t &operand)
{
    switch (operand.t)
    {
    case mop_S:
        if (operand.s)
            return storage_key_t{mop_S, static_cast<uint64_t>(operand.s->off), operand.size};
        break;
    case mop_l:
        if (operand.l)
            return storage_key_t{mop_l, static_cast<uint64_t>(operand.l->idx), operand.size};
        break;
    case mop_v:
        return storage_key_t{mop_v, operand.g, operand.size};
    default:
        break;
    }
    return std::nullopt;
}

bool same_storage(const storage_key_t &left, const storage_key_t &right)
{
    if (left.type != right.type)
        return false;
    if (left.type == mop_l)
        return left.id == right.id;
    if (left.size <= 0 || right.size <= 0)
        return left.id == right.id;
    if (left.type == mop_S)
    {
        const int64_t left_offset = static_cast<int64_t>(left.id);
        const int64_t right_offset = static_cast<int64_t>(right.id);
        if (left_offset > INT64_MAX - left.size || right_offset > INT64_MAX - right.size)
            return true;
        return left_offset < right_offset + right.size && right_offset < left_offset + left.size;
    }
    if (left.id > UINT64_MAX - static_cast<uint64_t>(left.size) ||
        right.id > UINT64_MAX - static_cast<uint64_t>(right.size))
        return true;
    return left.id < right.id + static_cast<uint64_t>(right.size) &&
           right.id < left.id + static_cast<uint64_t>(left.size);
}

uint64_t normalize_scalar(uint64_t value, int size)
{
    if (size <= 0 || size >= 8)
        return value;
    return value & ((uint64_t(1) << (size * 8)) - 1);
}

bool is_state_storage(const mop_t &operand, const std::set<storage_key_t> &state_storage)
{
    const std::optional<storage_key_t> key = storage_key(operand);
    if (!key)
        return false;
    return std::any_of(state_storage.begin(), state_storage.end(),
                       [&](const storage_key_t &candidate)
                       { return same_storage(*key, candidate); });
}

struct operand_collector_t : public mop_visitor_t
{
    std::vector<mop_t> source_registers;
    std::vector<mop_t> target_registers;
    std::set<storage_key_t> source_storage;
    std::vector<mop_t> source_storage_operands;

    int idaapi visit_mop(mop_t *operand, const tinfo_t *, bool is_target) override
    {
        if (!operand)
            return 0;
        if (operand->t == mop_r)
        {
            (is_target ? target_registers : source_registers).push_back(*operand);
        }
        else if (!is_target)
        {
            const std::optional<storage_key_t> key = storage_key(*operand);
            if (key)
            {
                source_storage.insert(*key);
                source_storage_operands.push_back(*operand);
            }
        }
        return 0;
    }
};

bool register_aliases(const mop_t &left, const mop_t &right)
{
    if (left.t != mop_r || right.t != mop_r)
        return false;
    const int left_size = std::max(left.size, 1);
    const int right_size = std::max(right.size, 1);
    return left.r < right.r + right_size && right.r < left.r + left_size;
}

bool register_is_defined(const mop_t &operand, const std::vector<mop_t> &definitions)
{
    return std::any_of(definitions.begin(), definitions.end(),
                       [&](const mop_t &defined) { return register_aliases(operand, defined); });
}

std::string register_name(const mop_t &operand)
{
    if (operand.t != mop_r || operand.size <= 0)
        return {};
    qstring name;
    if (get_mreg_name(&name, operand.r, operand.size) <= 0)
        return {};
    std::string result = name.c_str();
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return result;
}

bool is_stack_pointer_name(const std::string &name)
{
    return name == "sp" || name == "esp" || name == "rsp";
}

void add_register_unique(std::vector<mop_t> *registers, const mop_t &candidate)
{
    if (!registers || candidate.t != mop_r)
        return;
    auto existing = std::find_if(registers->begin(), registers->end(),
                                 [&](const mop_t &value) { return value.r == candidate.r; });
    if (existing == registers->end())
    {
        registers->push_back(candidate);
    }
    else if (candidate.size > existing->size)
    {
        *existing = candidate;
    }
}

bool build_dispatcher_path(mbl_array_t *mba, const pattern_match::flatten_info_t &pattern,
                           std::vector<int> *path)
{
    if (!mba || !path || pattern.dispatcher_block < 0 || pattern.switch_block < 0)
        return false;
    path->clear();
    std::set<int> seen;
    int current = pattern.dispatcher_block;
    while (current != pattern.switch_block)
    {
        if (current < 0 || current >= mba->qty || path->size() >= k_max_path_blocks ||
            !seen.insert(current).second)
            return false;
        path->push_back(current);
        const mblock_t *block = mba->get_mblock(current);
        if (!block)
            return false;
        if (block->nsucc() == 1)
        {
            if (block->tail && block->tail->opcode != m_goto &&
                must_mcode_close_block(block->tail->opcode, true))
                return false;
            current = block->succ(0);
        }
        else
        {
            // Admit a range guard structurally, without claiming that its
            // continuation is feasible. Every actual entry/return must later
            // prove this unsigned self-edge impossible before bypassing it.
            const minsn_t *tail = block->tail;
            if (block->nsucc() != 2 || !tail || tail->opcode != m_ja || tail->is_fpinsn() ||
                tail->d.t != mop_b || tail->d.b != current || !block->succset.has(current) ||
                tail->l.t != mop_r || tail->r.t != mop_n || tail->l.size != tail->r.size ||
                (tail->l.size != 1 && tail->l.size != 2 && tail->l.size != 4 && tail->l.size != 8))
            {
                return false;
            }
            const int continuation = block->succ(0) == current ? block->succ(1) : block->succ(0);
            if (continuation == current)
                return false;
            current = continuation;
        }
        if (pattern.dispatcher_blocks.count(current) == 0)
            return false;
    }
    if (path->empty() || path->size() >= k_max_path_blocks)
        return false;
    // The jtbl selector may be captured by an instruction in this block.
    // Its complete prelude also carries live register and memory effects.
    path->push_back(pattern.switch_block);
    return true;
}

bool collect_selector_inputs(mbl_array_t *mba, const std::vector<int> &dispatcher_path,
                             const mop_t &selector, std::vector<mop_t> *live_registers,
                             std::vector<mop_t> *state_operands,
                             std::set<storage_key_t> *state_storage)
{
    if (!mba || !live_registers || !state_operands || !state_storage)
        return false;
    std::vector<mop_t> required_registers;
    std::set<storage_key_t> required_storage;
    const auto add_inputs = [&](const operand_collector_t &collector)
    {
        for (const mop_t &source : collector.source_registers)
            add_register_unique(&required_registers, source);
        required_storage.insert(collector.source_storage.begin(), collector.source_storage.end());
        state_storage->insert(collector.source_storage.begin(), collector.source_storage.end());
        for (const mop_t &operand : collector.source_storage_operands)
        {
            const auto candidate = storage_key(operand);
            const bool duplicate =
                candidate && std::any_of(state_operands->begin(), state_operands->end(),
                                         [&](const mop_t &existing)
                                         {
                                             const auto key = storage_key(existing);
                                             return key && same_storage(*key, *candidate);
                                         });
            if (candidate && !duplicate)
                state_operands->push_back(operand);
        }
    };
    minsn_t selector_read(BADADDR);
    selector_read.opcode = m_mov;
    selector_read.l = selector;
    operand_collector_t selector_inputs;
    selector_read.for_all_ops(selector_inputs);
    add_inputs(selector_inputs);

    // Backward dependency collection excludes unrelated switch setup (for
    // example a table read after the selector was captured) from synthetic
    // private state. That setup is still executed and copied in full below.
    for (auto block_index = dispatcher_path.rbegin(); block_index != dispatcher_path.rend();
         ++block_index)
    {
        mblock_t *block = mba->get_mblock(*block_index);
        if (!block)
            return false;
        for (minsn_t *instruction = block->tail; instruction; instruction = instruction->prev)
        {
            operand_collector_t collector;
            instruction->for_all_ops(collector);
            bool relevant = instruction == block->tail && block->nsucc() == 2 &&
                            instruction->opcode == m_ja && instruction->d.t == mop_b &&
                            instruction->d.b == block->serial;
            for (const mop_t &target : collector.target_registers)
            {
                relevant = relevant || register_is_defined(target, required_registers);
            }
            const auto destination = storage_key(instruction->d);
            if (destination)
            {
                relevant = relevant || std::any_of(required_storage.begin(), required_storage.end(),
                                                   [&](const storage_key_t &needed)
                                                   { return same_storage(*destination, needed); });
            }
            if (!relevant)
                continue;
            for (const mop_t &target : collector.target_registers)
            {
                required_registers.erase(
                    std::remove_if(required_registers.begin(), required_registers.end(),
                                   [&](const mop_t &needed)
                                   {
                                       return target.r <= needed.r && target.size > 0 &&
                                              needed.size > 0 &&
                                              int64_t(target.r) + target.size >=
                                                  int64_t(needed.r) + needed.size;
                                   }),
                    required_registers.end());
            }
            add_inputs(collector);
        }
    }
    *live_registers = std::move(required_registers);
    return !state_storage->empty();
}

struct escaped_state_visitor_t : public mop_visitor_t
{
    const std::set<storage_key_t> &state_storage;
    bool escaped = false;

    explicit escaped_state_visitor_t(const std::set<storage_key_t> &storage)
        : state_storage(storage)
    {
    }

    int idaapi visit_mop(mop_t *operand, const tinfo_t *, bool) override
    {
        if (operand && operand->t == mop_a && operand->a &&
            is_state_storage(*operand->a, state_storage))
        {
            escaped = true;
            return 1;
        }
        return 0;
    }
};

bool state_storage_is_private(mbl_array_t *mba, const std::set<storage_key_t> &state_storage)
{
    if (!mba || state_storage.empty())
        return false;
    for (const storage_key_t &key : state_storage)
    {
        if (key.type != mop_S && key.type != mop_l)
            return false;
    }
    escaped_state_visitor_t visitor(state_storage);
    mba->for_all_ops(visitor);
    return !visitor.escaped;
}

bool is_pure_rotate_call(const minsn_t *instruction)
{
    if (!instruction || instruction->opcode != m_call || instruction->d.t != mop_f ||
        !instruction->d.f)
        return false;
    if (instruction->d.f->role == ROLE_ROL || instruction->d.f->role == ROLE_ROR)
        return true;
    const char *helper = instruction->l.t == mop_h ? instruction->l.helper : nullptr;
    if (!helper)
        return false;
    const std::string name(helper);
    return name.find("ROL") != std::string::npos || name.find("ROR") != std::string::npos;
}

struct dispatcher_copy_visitor_t : public minsn_visitor_t
{
    bool supported = true;

    int idaapi visit_minsn() override
    {
        if (curins && is_mcode_call(curins->opcode) && !is_pure_rotate_call(curins))
        {
            // Later Hex-Rays stages enforce MBA2_NO_DUP_CALLS. Duplicating a
            // real call with the same EA needs separate call-site handling;
            // modeled pure rotate expressions do not.
            supported = false;
            return 1;
        }
        return 0;
    }
};

bool block_chain_is_copyable(mbl_array_t *mba, const std::vector<int> &dispatcher_path)
{
    for (int block_index : dispatcher_path)
    {
        mblock_t *block = mba ? mba->get_mblock(block_index) : nullptr;
        if (!block)
            return false;
        dispatcher_copy_visitor_t visitor;
        block->for_all_insns(visitor);
        if (!visitor.supported)
            return false;
    }
    return true;
}

bool is_supported_proof_opcode(const minsn_t *instruction)
{
    if (!instruction)
        return false;
    if (is_mcode_call(instruction->opcode))
    {
        // Pure rotate helpers have an exact bit-vector model. Every other call
        // is a proof barrier: the executor applies explicit Hex-Rays spoils or,
        // when callinfo is absent, invalidates all register and memory state.
        // A selector proved unique after that over-approximation is safe.
        return true;
    }
    switch (instruction->opcode)
    {
    case m_nop:
    case m_und:
    case m_ldc:
    case m_mov:
    case m_ldx:
    case m_stx:
    case m_neg:
    case m_lnot:
    case m_bnot:
    case m_xds:
    case m_xdu:
    case m_low:
    case m_high:
    case m_add:
    case m_sub:
    case m_mul:
    case m_udiv:
    case m_sdiv:
    case m_umod:
    case m_smod:
    case m_or:
    case m_and:
    case m_xor:
    case m_shl:
    case m_shr:
    case m_sar:
    // Pure flag-result instructions are admitted with the translator's
    // conservative fresh-bitvector semantics.  This is an over-
    // approximation: a uniqueness proof that survives an unconstrained
    // result also holds for the instruction's concrete flag value.
    case m_cfadd:
    case m_ofadd:
    case m_cfshl:
    case m_cfshr:
    case m_sets:
    case m_seto:
    case m_setp:
    case m_setnz:
    case m_setz:
    case m_setae:
    case m_setb:
    case m_seta:
    case m_setbe:
    case m_setg:
    case m_setge:
    case m_setl:
    case m_setle:
    case m_jcnd:
    case m_jnz:
    case m_jz:
    case m_jae:
    case m_jb:
    case m_ja:
    case m_jbe:
    case m_jg:
    case m_jge:
    case m_jl:
    case m_jle:
    case m_goto:
    case m_jtbl:
    // Floating conversion/arithmetic instructions expose a single
    // explicit destination. The translator models them as fresh values,
    // an over-approximation that is sufficient for uniqueness proofs.
    case m_f2i:
    case m_f2u:
    case m_i2f:
    case m_u2f:
    case m_f2f:
    case m_fneg:
    case m_fadd:
    case m_fsub:
    case m_fmul:
    case m_fdiv:
        return true;
    default:
        return false;
    }
}

struct proof_semantics_visitor_t : public minsn_visitor_t
{
    bool supported = true;
    mcode_t rejected_opcode = m_nop;

    int idaapi visit_minsn() override
    {
        if (!is_supported_proof_opcode(curins))
        {
            supported = false;
            rejected_opcode = curins ? curins->opcode : m_nop;
            return 1;
        }
        return 0;
    }
};

bool validate_proof_semantics(mbl_array_t *mba, const std::set<int> &blocks, int *rejected_block,
                              mcode_t *rejected_opcode)
{
    if (!mba)
        return false;
    for (int block_index : blocks)
    {
        if (block_index < 0 || block_index >= mba->qty)
            return false;
        mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            return false;
        proof_semantics_visitor_t visitor;
        block->for_all_insns(visitor);
        if (!visitor.supported)
        {
            if (rejected_block)
                *rejected_block = block_index;
            if (rejected_opcode)
                *rejected_opcode = visitor.rejected_opcode;
            return false;
        }
    }
    return true;
}

struct suffix_effect_visitor_t : public minsn_visitor_t
{
    const std::set<storage_key_t> &state_storage;
    bool safe = true;

    explicit suffix_effect_visitor_t(const std::set<storage_key_t> &storage)
        : state_storage(storage)
    {
    }

    int idaapi visit_minsn() override
    {
        if (!curins)
            return 0;
        switch (curins->opcode)
        {
        case m_nop:
        case m_ldc:
        case m_mov:
        case m_neg:
        case m_lnot:
        case m_bnot:
        case m_xds:
        case m_xdu:
        case m_low:
        case m_high:
        case m_add:
        case m_sub:
        case m_mul:
        case m_or:
        case m_and:
        case m_xor:
        case m_shl:
        case m_shr:
        case m_sar:
        case m_setnz:
        case m_setz:
        case m_setae:
        case m_setb:
        case m_seta:
        case m_setbe:
        case m_setg:
        case m_setge:
        case m_setl:
        case m_setle:
        case m_jcnd:
        case m_jnz:
        case m_jz:
        case m_jae:
        case m_jb:
        case m_ja:
        case m_jbe:
        case m_jg:
        case m_jge:
        case m_jl:
        case m_jle:
        case m_goto:
        case m_und:
            break;
        case m_call:
            if (is_pure_rotate_call(curins))
                break;
            [[fallthrough]];
        default:
            safe = false;
            return 1;
        }

        const std::optional<storage_key_t> destination = storage_key(curins->d);
        if (destination && !is_state_storage(curins->d, state_storage))
        {
            safe = false;
            return 1;
        }
        return 0;
    }
};

bool block_is_safe_suffix(mblock_t *block, const std::set<storage_key_t> &state_storage)
{
    if (!block)
        return false;
    suffix_effect_visitor_t visitor(state_storage);
    block->for_all_insns(visitor);
    return visitor.safe;
}

bool decode_microcode_switch(mbl_array_t *mba, int switch_block_index,
                             std::map<uint64_t, int> *state_to_block, mop_t *selector)
{
    if (!mba || !state_to_block || !selector || switch_block_index < 0 ||
        switch_block_index >= mba->qty)
        return false;
    const mblock_t *block = mba->get_mblock(switch_block_index);
    const minsn_t *tail = block ? block->tail : nullptr;
    if (!tail || tail->opcode != m_jtbl || tail->r.t != mop_c || !tail->r.c || tail->l.t != mop_r)
        return false;
    const mcases_t &cases = *tail->r.c;
    if (cases.values.size() != cases.targets.size())
        return false;
    *selector = tail->l;
    if (selector->size != 1 && selector->size != 2 && selector->size != 4 && selector->size != 8)
        return false;
    state_to_block->clear();
    for (std::size_t index = 0; index < cases.targets.size(); ++index)
    {
        const int target = cases.targets[index];
        if (target < 0 || target >= mba->qty)
            return false;
        for (sval_t value : cases.values[index])
        {
            const uint64_t normalized =
                normalize_scalar(static_cast<uint64_t>(value), selector->size);
            const auto inserted = state_to_block->emplace(normalized, target);
            if (!inserted.second && inserted.first->second != target)
                return false;
        }
    }
    return state_to_block->size() >= 8;
}

void append_edge(std::vector<edge_key_t> *edges, int source, int destination)
{
    if (edges)
        edges->push_back(edge_key_t{source, destination});
}

bool enumerate_case_paths(mbl_array_t *mba, uint64_t state, int origin,
                          const std::set<int> &case_targets, const std::set<int> &dispatcher_blocks,
                          std::vector<case_path_t> *paths,
                          std::set<edge_key_t> *terminal_path_edges,
                          bool *terminated_without_dispatch)
{
    if (!mba || !paths || !terminal_path_edges || !terminated_without_dispatch)
        return false;
    struct work_t
    {
        std::vector<int> blocks;
    };
    std::vector<work_t> worklist{{std::vector<int>{origin}}};
    std::size_t completed = 0;
    std::size_t explored = 0;
    *terminated_without_dispatch = false;

    while (!worklist.empty())
    {
        if (++explored > k_max_work_items_per_case || worklist.size() > k_max_work_items_per_case)
            return false;
        work_t work = std::move(worklist.back());
        worklist.pop_back();
        if (work.blocks.empty() || work.blocks.size() > k_max_path_blocks)
            return false;
        const int current = work.blocks.back();
        const mblock_t *block = mba->get_mblock(current);
        if (!block)
            return false;
        if (block->nsucc() == 0)
        {
            *terminated_without_dispatch = true;
            // A returning path may share a prefix with a terminal path.
            // Rewriting that prefix based only on returning-path targets
            // would remove the terminal behavior, even with a unique target.
            for (std::size_t index = 1; index < work.blocks.size(); ++index)
                terminal_path_edges->insert(edge_key_t{work.blocks[index - 1], work.blocks[index]});
            continue;
        }
        for (int successor : block->succset)
        {
            if (dispatcher_blocks.count(successor) != 0)
            {
                case_path_t path;
                path.state = state;
                path.blocks = work.blocks;
                for (std::size_t index = 1; index < path.blocks.size(); ++index)
                    append_edge(&path.edges, path.blocks[index - 1], path.blocks[index]);
                append_edge(&path.edges, current, successor);
                paths->push_back(std::move(path));
                if (++completed > k_max_paths_per_case || paths->size() > k_max_total_paths)
                    return false;
                continue;
            }
            if (successor < 0 || successor >= mba->qty ||
                (case_targets.count(successor) != 0 && successor != origin) ||
                std::find(work.blocks.begin(), work.blocks.end(), successor) != work.blocks.end())
                return false;
            work_t next = work;
            next.blocks.push_back(successor);
            worklist.push_back(std::move(next));
        }
    }
    return true;
}

bool find_unique_entry_path(mbl_array_t *mba, int destination, const std::set<int> &case_targets,
                            const std::set<int> &dispatcher_blocks, std::vector<int> *result)
{
    if (!mba || !result || destination < 0 || destination >= mba->qty)
        return false;
    std::vector<std::vector<int>> worklist{{0}};
    std::vector<std::vector<int>> matches;
    std::size_t explored = 0;
    while (!worklist.empty())
    {
        if (++explored > k_max_entry_work_items || worklist.size() > k_max_entry_work_items)
            return false;
        std::vector<int> path = std::move(worklist.back());
        worklist.pop_back();
        if (path.size() > k_max_path_blocks)
            return false;
        const int current = path.back();
        if (current == destination)
        {
            matches.push_back(std::move(path));
            if (matches.size() > 1)
                return false;
            continue;
        }
        const mblock_t *block = mba->get_mblock(current);
        if (!block)
            return false;
        for (int successor : block->succset)
        {
            if (successor < 0 || successor >= mba->qty || dispatcher_blocks.count(successor) != 0 ||
                case_targets.count(successor) != 0)
                continue;
            // One acyclic route does not establish entry provenance when a
            // loop can change values before taking the same dispatcher edge.
            if (std::find(path.begin(), path.end(), successor) != path.end())
                return false;
            std::vector<int> next = path;
            next.push_back(successor);
            worklist.push_back(std::move(next));
        }
    }
    if (matches.size() != 1)
        return false;
    *result = std::move(matches.front());
    return true;
}

void collect_stack_pointer_operands(mbl_array_t *mba, const std::vector<int> &blocks,
                                    std::vector<mop_t> *stack_pointers)
{
    for (int block_index : blocks)
    {
        mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            continue;
        for (minsn_t *instruction = block->head; instruction; instruction = instruction->next)
        {
            operand_collector_t collector;
            instruction->for_all_ops(collector);
            for (const mop_t &operand : collector.source_registers)
            {
                if (is_stack_pointer_name(register_name(operand)))
                    add_register_unique(stack_pointers, operand);
            }
        }
    }
}

void collect_register_operands(mbl_array_t *mba, const std::set<int> &blocks,
                               std::vector<mop_t> *registers)
{
    if (!mba || !registers)
        return;
    for (int block_index : blocks)
    {
        if (block_index < 0 || block_index >= mba->qty)
            continue;
        mblock_t *block = mba->get_mblock(block_index);
        for (minsn_t *instruction = block ? block->head : nullptr; instruction;
             instruction = instruction->next)
        {
            operand_collector_t collector;
            instruction->for_all_ops(collector);
            for (const mop_t &operand : collector.source_registers)
                add_register_unique(registers, operand);
            for (const mop_t &operand : collector.target_registers)
                add_register_unique(registers, operand);
        }
    }
}

struct call_preservation_visitor_t : public minsn_visitor_t
{
    mbl_array_t *mba;
    const mop_t &candidate;
    bool preserved = true;

    call_preservation_visitor_t(mbl_array_t *array, const mop_t &operand)
        : mba(array), candidate(operand)
    {
    }

    bool inferred_spoils(const minsn_t *call, mlist_t *spoiled) const
    {
        if (!mba || !call || !spoiled)
            return false;

        tinfo_t type;
        bool have_type = false;
        if (call->l.t == mop_v && call->l.g != BADADDR)
        {
            have_type =
                get_tinfo(&type, call->l.g) || guess_tinfo(&type, call->l.g) > GUESS_FUNC_FAILED;
            if (have_type && type.is_funcptr())
                type = type.get_pointed_object();
            have_type = have_type && type.is_func();
        }
        if (!have_type)
        {
            // A call with no mcallinfo_t is represented at this maturity using
            // the database's effective calling convention. Ask Hex-Rays to
            // derive the standard return/spoil lists instead of naming ABI
            // registers in the plugin.
            func_type_data_t details;
            details.rettype.create_simple_type(BT_VOID);
            details.set_cc(CM_CC_UNKNOWN);
            if (!type.create_func(details))
                return false;
        }

        mlist_t return_registers;
        mba->get_func_output_lists(&return_registers, spoiled, type, call->ea, false);
        return true;
    }

    int idaapi visit_minsn() override
    {
        if (!curins || !is_mcode_call(curins->opcode) || is_pure_rotate_call(curins))
            return 0;
        const mcallinfo_t *call_info = curins->d.t == mop_f ? curins->d.f : nullptr;
        if (candidate.t != mop_r || candidate.size <= 0)
        {
            preserved = false;
            return 1;
        }
        if (call_info)
        {
            if (!call_info->spoiled.reg.has_any(candidate.r, candidate.size))
                return 0;
        }
        else
        {
            mlist_t spoiled;
            if (inferred_spoils(curins, &spoiled) &&
                !spoiled.reg.has_any(candidate.r, candidate.size))
                return 0;
        }
        preserved = false;
        return 1;
    }
};

bool register_preserved_across_calls(mbl_array_t *mba, const std::set<int> &blocks,
                                     const mop_t &candidate)
{
    if (!mba || candidate.t != mop_r || candidate.size <= 0)
        return false;
    if (is_stack_pointer_name(register_name(candidate)))
        return true;
    for (int block_index : blocks)
    {
        if (block_index < 0 || block_index >= mba->qty)
            return false;
        mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            return false;
        call_preservation_visitor_t visitor(mba, candidate);
        block->for_all_insns(visitor);
        if (!visitor.preserved)
            return false;
    }
    return true;
}

bool register_is_recurrence_invariant(mbl_array_t *mba, const std::set<int> &recurrence_blocks,
                                      const mop_t &candidate)
{
    if (!register_preserved_across_calls(mba, recurrence_blocks, candidate))
        return false;
    for (int block_index : recurrence_blocks)
    {
        const mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            return false;
        for (minsn_t *instruction = block->head; instruction; instruction = instruction->next)
        {
            operand_collector_t collector;
            instruction->for_all_ops(collector);
            for (const mop_t &target : collector.target_registers)
            {
                if (register_aliases(candidate, target))
                    return false;
            }
        }
    }
    return true;
}

bool constrain_selected_edge(const mblock_t *block, int destination,
                             z3_solver::symbolic_executor_t *executor)
{
    if (!block || !executor || destination < 0 || !block->succset.has(destination))
        return false;
    if (block->nsucc() == 1)
        return true;
    const minsn_t *tail = block->tail;
    if (block->nsucc() != 2 || !tail || !is_mcode_jcond(tail->opcode) || tail->d.t != mop_b)
        return false;
    const z3::expr condition = executor->evaluate_jcc_condition(tail);
    return executor->assume(tail->d.b == destination ? condition : !condition);
}

bool execute_path(mbl_array_t *mba, const std::vector<int> &blocks,
                  std::optional<int> final_destination, z3_solver::symbolic_executor_t *executor)
{
    if (!mba || !executor)
        return false;
    for (std::size_t index = 0; index < blocks.size(); ++index)
    {
        const int block_index = blocks[index];
        if (block_index < 0 || block_index >= mba->qty)
            return false;
        const mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            return false;
        executor->execute_block(block);
        const std::optional<int> destination =
            index + 1 < blocks.size() ? std::optional<int>(blocks[index + 1]) : final_destination;
        if (destination && !constrain_selected_edge(block, *destination, executor))
            return false;
    }
    return true;
}

z3::expr simplify_proof_expression(const z3::expr &expression)
{
    // Sort associative/commutative BV operands before extraction propagation
    // expands them. Encoded state updates repeatedly XOR identical terms;
    // cancelling those terms first avoids unnecessary nonlinear bit-blasting.
    z3::params parameters(expression.ctx());
    parameters.set("bv_sort_ac", true);
    return expression.simplify(parameters);
}

std::optional<uint64_t> prove_unique_value(z3_solver::symbolic_executor_t *executor,
                                           const z3::expr &expression)
{
    if (!executor)
        return std::nullopt;
    const z3::expr simplified = simplify_proof_expression(expression);
    uint64_t value = 0;
    if (simplified.is_numeral_u64(value))
        return value;
    return executor->solve_for_value(simplified);
}

enum class dispatcher_execution_t
{
    completed,
    infeasible,
    unresolved
};
enum class dispatcher_execution_mode_t
{
    actual_return,
    hypothetical_case,
    unconstrained_case,
};

struct proof_profile_stats_t
{
    std::size_t remaining_logs = 8;
    double phase_ms[6] = {};
};

struct resolution_profile_t
{
    const case_path_t *path;
    dispatcher_execution_mode_t mode;
    proof_profile_stats_t *statistics;
    std::chrono::steady_clock::time_point stamp = std::chrono::steady_clock::now();
    double phase_ms[6] = {};
    std::size_t phase = 0;

    void next()
    {
        const auto now = std::chrono::steady_clock::now();
        if (phase < 6)
            phase_ms[phase] += std::chrono::duration<double, std::milli>(now - stamp).count();
        stamp = now;
        ++phase;
    }

    ~resolution_profile_t()
    {
        next();
        double total = 0;
        for (std::size_t index = 0; index < 6; ++index)
        {
            total += phase_ms[index];
            if (statistics)
                statistics->phase_ms[index] += phase_ms[index];
        }
        if (!statistics || statistics->remaining_logs == 0 || total < 20)
            return;
        --statistics->remaining_logs;
        deobf::log_verbose(
            "[deflatten][cff-switch] slow proof state=0x%llx mode=%s "
            "total_ms=%.2f entry=%.2f incoming=%.2f case=%.2f "
            "dispatcher=%.2f feasible=%.2f unique=%.2f\n",
            static_cast<unsigned long long>(path ? path->state : 0),
            !path                                                     ? "entry"
            : mode == dispatcher_execution_mode_t::unconstrained_case ? "unconditioned"
                                                                      : "conditioned",
            total, phase_ms[0], phase_ms[1], phase_ms[2], phase_ms[3], phase_ms[4], phase_ms[5]);
    }
};

dispatcher_execution_t execute_dispatcher(mbl_array_t *mba, const std::vector<int> &dispatcher_path,
                                          z3_solver::symbolic_executor_t *executor,
                                          dispatcher_execution_mode_t mode,
                                          const std::chrono::steady_clock::time_point &deadline)
{
    using feasibility_t = z3_solver::symbolic_executor_t::feasibility_t;
    if (!mba || !executor || dispatcher_path.empty())
        return dispatcher_execution_t::unresolved;
    for (std::size_t index = 0; index < dispatcher_path.size(); ++index)
    {
        const mblock_t *block = mba->get_mblock(dispatcher_path[index]);
        if (!block)
            return dispatcher_execution_t::unresolved;
        for (const minsn_t *instruction = block->head; instruction; instruction = instruction->next)
        {
            if (instruction == block->tail &&
                (instruction->opcode == m_goto || instruction->opcode == m_ja ||
                 instruction->opcode == m_jtbl))
                break;
            executor->execute_insn(instruction);
        }
        if (index + 1 == dispatcher_path.size())
        {
            if (!block->tail || block->tail->opcode != m_jtbl)
                return dispatcher_execution_t::unresolved;
            continue;
        }
        if (block->nsucc() == 1)
        {
            if (block->succ(0) != dispatcher_path[index + 1])
                return dispatcher_execution_t::unresolved;
            continue;
        }
        const minsn_t *guard = block->tail;
        if (block->nsucc() != 2 || !guard || guard->opcode != m_ja || guard->d.t != mop_b ||
            guard->d.b != block->serial || !block->succset.has(dispatcher_path[index + 1]))
            return dispatcher_execution_t::unresolved;
        // Omitting incoming edge assumptions is a stronger overapproximation
        // of states reaching a case. Its actual return still uses the strict
        // guard proof below; only an unresolved proof needs the tighter model.
        if (mode == dispatcher_execution_mode_t::unconstrained_case)
            continue;
        const z3::expr self_edge =
            simplify_proof_expression(executor->evaluate_jcc_condition(guard));
        if (mode == dispatcher_execution_mode_t::actual_return && !self_edge.is_false())
        {
            // Do not assume the exit on an actual return: that would erase
            // feasible out-of-range executions before checking the guard.
            if (!apply_remaining_solver_budget(deadline))
                return dispatcher_execution_t::unresolved;
            const feasibility_t feasible = executor->check_feasibility();
            if (feasible == feasibility_t::infeasible)
                return dispatcher_execution_t::infeasible;
            if (feasible != feasibility_t::feasible || !apply_remaining_solver_budget(deadline))
                return dispatcher_execution_t::unresolved;
            const feasibility_t self_feasible = executor->check_feasibility_with(self_edge);
            if (self_feasible != feasibility_t::infeasible)
            {
                deobf::log_verbose("[deflatten][cff-switch] self-edge proof block=%d result=%s\n",
                                   block->serial,
                                   self_feasible == feasibility_t::feasible ? "SAT" : "UNKNOWN");
                return dispatcher_execution_t::unresolved;
            }
        }
        // An incoming case models only executions that reached that case.
        // Actual entries reach here only after proving their self-edge UNSAT.
        if (!executor->assume(!self_edge))
            return dispatcher_execution_t::unresolved;
    }
    return dispatcher_execution_t::completed;
}

bool prove_recurrence_register(mbl_array_t *mba, const mop_t &candidate,
                               const std::vector<int> &dispatcher_path,
                               const std::vector<case_path_t> &paths,
                               const std::vector<mop_t> &preserved_registers,
                               const std::vector<mop_t> &private_state_operands,
                               const mop_t &selector,
                               const std::chrono::steady_clock::time_point &deadline)
{
    using feasibility_t = z3_solver::symbolic_executor_t::feasibility_t;
    for (const case_path_t &path : paths)
    {
        if (!apply_remaining_solver_budget(deadline))
            return false;
        std::set<int> blocks(dispatcher_path.begin(), dispatcher_path.end());
        blocks.insert(path.blocks.begin(), path.blocks.end());
        if (register_is_recurrence_invariant(mba, blocks, candidate))
            continue;

        // This induction step starts from arbitrary values, without replaying
        // entry code or assuming the candidate already equals an entry value.
        z3_solver::symbolic_executor_t executor(z3_solver::get_global_context());
        for (const mop_t &operand : preserved_registers)
            executor.preserve_across_calls(operand);
        for (const mop_t &operand : private_state_operands)
            executor.preserve_across_calls(operand);
        const z3::expr before = executor.evaluate_operand(candidate);
        if (execute_dispatcher(mba, dispatcher_path, &executor,
                               dispatcher_execution_mode_t::hypothetical_case,
                               deadline) != dispatcher_execution_t::completed)
            return false;
        const z3::expr incoming = executor.evaluate_operand(selector);
        if (!executor.assume(incoming ==
                             incoming.ctx().bv_val(normalize_scalar(path.state, selector.size),
                                                   selector.size * 8)) ||
            path.edges.empty() ||
            !execute_path(mba, path.blocks, path.edges.back().destination, &executor))
            return false;
        const z3::expr changed = (executor.evaluate_operand(candidate) != before).simplify();
        if (changed.is_false())
            continue;
        if (!apply_remaining_solver_budget(deadline) ||
            executor.check_feasibility_with(changed) != feasibility_t::infeasible)
            return false;
    }
    return true;
}

selector_resolution_t resolve_selector_target(
    mbl_array_t *mba, const std::vector<int> &entry_path, int entry_destination,
    const std::vector<int> &dispatcher_path, const case_path_t *case_path,
    const std::vector<mop_t> &preserved_registers, const std::vector<mop_t> &invariant_registers,
    const std::vector<mop_t> &private_state_operands, const mop_t &selector,
    const std::map<uint64_t, int> &state_to_block, dispatcher_execution_mode_t incoming_mode,
    proof_profile_stats_t *proof_statistics, const std::chrono::steady_clock::time_point &deadline)
{
    resolution_profile_t profile{case_path, incoming_mode, proof_statistics};
    z3_solver::symbolic_executor_t executor(z3_solver::get_global_context());
    for (const mop_t &operand : private_state_operands)
        executor.preserve_across_calls(operand);
    if (!execute_path(mba, entry_path, entry_destination, &executor))
        return {};
    for (const mop_t &operand : preserved_registers)
        executor.preserve_across_calls(operand);
    profile.next();

    if (case_path)
    {
        if (incoming_mode == dispatcher_execution_mode_t::actual_return)
            return {};
        std::vector<std::pair<mop_t, z3::expr>> invariants;
        for (const mop_t &operand : invariant_registers)
            invariants.emplace_back(operand, executor.evaluate_operand(operand));
        // A return can occur after arbitrarily many cases. Entry values of
        // mutable registers and storage are not loop invariants.
        executor.invalidate_all_values();
        for (const auto &invariant : invariants)
            executor.set_value(invariant.first, invariant.second, true);
        if (execute_dispatcher(mba, dispatcher_path, &executor, incoming_mode, deadline) !=
            dispatcher_execution_t::completed)
            return {};
        if (incoming_mode == dispatcher_execution_mode_t::hypothetical_case)
        {
            const z3::expr incoming_selector = executor.evaluate_operand(selector);
            const uint64_t normalized = normalize_scalar(case_path->state, selector.size);
            if (!executor.assume(incoming_selector ==
                                 incoming_selector.ctx().bv_val(normalized, selector.size * 8)))
                return {};
        }
    }
    profile.next();
    if (case_path)
    {
        const int final_destination =
            case_path->edges.empty() ? -1 : case_path->edges.back().destination;
        if (final_destination < 0 ||
            !execute_path(mba, case_path->blocks, final_destination, &executor))
            return {};
    }
    profile.next();
    const dispatcher_execution_t dispatch = execute_dispatcher(
        mba, dispatcher_path, &executor, dispatcher_execution_mode_t::actual_return, deadline);
    if (dispatch == dispatcher_execution_t::infeasible)
        return {selector_resolution_kind_t::infeasible, -1};
    if (dispatch != dispatcher_execution_t::completed || !apply_remaining_solver_budget(deadline))
        return {};
    profile.next();

    const auto feasibility = executor.check_feasibility();
    if (feasibility == z3_solver::symbolic_executor_t::feasibility_t::infeasible)
        return {selector_resolution_kind_t::infeasible, -1};
    if (feasibility != z3_solver::symbolic_executor_t::feasibility_t::feasible)
        return {};
    profile.next();
    if (!apply_remaining_solver_budget(deadline))
        return {};
    const z3::expr outgoing_selector = executor.evaluate_operand(selector);
    if (case_path && case_path->state == 0 &&
        incoming_mode == dispatcher_execution_mode_t::unconstrained_case)
    {
        const std::string expression = simplify_proof_expression(outgoing_selector).to_string();
        deobf::log_verbose("[deflatten][cff-switch] state-zero selector (%zu chars): %s\n",
                           expression.size(), expression.substr(0, 4000).c_str());
    }
    const std::optional<uint64_t> state = prove_unique_value(&executor, outgoing_selector);
    if (!state)
    {
        deobf::log_verbose("[deflatten][cff-switch] selector uniqueness proof failed%s\n",
                           case_path ? " after case return" : " at entry");
        return {};
    }
    const auto target = state_to_block.find(normalize_scalar(*state, selector.size));
    return target == state_to_block.end()
               ? selector_resolution_t{}
               : selector_resolution_t{selector_resolution_kind_t::resolved, target->second};
}

bool edge_is_rewriteable(mbl_array_t *mba, const edge_key_t &edge)
{
    if (!mba || edge.source < 0 || edge.source >= mba->qty || edge.destination < 0 ||
        edge.destination >= mba->qty)
        return false;
    const mblock_t *source = mba->get_mblock(edge.source);
    if (!source || !source->tail)
        return false;
    if (source->nsucc() == 1 && source->succ(0) == edge.destination)
    {
        if (source->tail->opcode == m_goto)
            return source->tail->l.t == mop_b;
        return !must_mcode_close_block(source->tail->opcode, true);
    }
    return source->tail->d.t == mop_b && is_mcode_jcond(source->tail->opcode) &&
           source->tail->d.b == edge.destination;
}

void append_goto(mblock_t *block, int destination)
{
    minsn_t *instruction = block->tail ? new minsn_t(*block->tail) : new minsn_t(block->start);
    instruction->opcode = m_goto;
    instruction->clr_fpinsn();
    instruction->clr_assert();
    instruction->l.make_blkref(destination);
    instruction->r.erase();
    instruction->d.erase();
    block->insert_into_block(instruction, block->tail);
}

bool apply_edge_rewrite(mbl_array_t *mba, const edge_key_t &edge, int target)
{
    if (!edge_is_rewriteable(mba, edge) || target < 0 || target >= mba->qty)
        return false;
    mblock_t *source = mba->get_mblock(edge.source);
    mblock_t *old_destination = mba->get_mblock(edge.destination);
    mblock_t *new_destination = mba->get_mblock(target);
    if (!source || !old_destination || !new_destination)
        return false;

    if (source->nsucc() == 1)
    {
        if (source->tail->opcode == m_goto)
            source->tail->l.make_blkref(target);
        else
            append_goto(source, target);
    }
    else
    {
        source->tail->d.make_blkref(target);
    }

    source->succset.del(edge.destination);
    source->succset.add(target);
    old_destination->predset.del(edge.source);
    new_destination->predset.add(edge.source);
    source->mark_lists_dirty();
    old_destination->mark_lists_dirty();
    new_destination->mark_lists_dirty();
    return true;
}

bool can_append_dispatcher(mbl_array_t *mba, const edge_key_t &edge)
{
    const mblock_t *block =
        mba && edge.source >= 0 && edge.source < mba->qty ? mba->get_mblock(edge.source) : nullptr;
    return block && block->nsucc() == 1 && edge_is_rewriteable(mba, edge);
}

bool append_dispatcher_prelude(mbl_array_t *mba, const std::vector<int> &dispatcher_path,
                               mblock_t *destination, std::vector<minsn_t *> *copied_roots)
{
    if (!mba || !destination || !copied_roots || destination->nsucc() != 1)
        return false;
    minsn_t *anchor = destination->tail;
    if (anchor && anchor->opcode == m_goto)
        anchor = anchor->prev;
    else if (anchor && must_mcode_close_block(anchor->opcode, true))
        return false;
    for (int block_index : dispatcher_path)
    {
        const mblock_t *source = mba->get_mblock(block_index);
        if (!source)
            return false;
        destination->maxbsp = std::max(destination->maxbsp, source->maxbsp);
        destination->minbstkref = std::min(destination->minbstkref, source->minbstkref);
        destination->minbargref = std::min(destination->minbargref, source->minbargref);
        for (const minsn_t *instruction = source->head; instruction;
             instruction = instruction->next)
        {
            if (instruction == source->tail &&
                (instruction->opcode == m_goto || instruction->opcode == m_ja ||
                 instruction->opcode == m_jtbl))
                break;
            minsn_t *copy = new minsn_t(*instruction);
            if (!is_mcode_fpu(copy->opcode))
                copy->clr_fpinsn();
            copy->clr_assert();
            destination->insert_into_block(copy, anchor);
            copied_roots->push_back(copy);
            anchor = copy;
        }
    }
    destination->mark_lists_dirty();
    return true;
}

bool apply_dispatcher_rewrite(mbl_array_t *mba, const edge_key_t &edge, int target,
                              const std::vector<int> &dispatcher_path,
                              std::vector<minsn_t *> *copied_roots)
{
    return can_append_dispatcher(mba, edge) &&
           append_dispatcher_prelude(mba, dispatcher_path, mba->get_mblock(edge.source),
                                     copied_roots) &&
           apply_edge_rewrite(mba, edge, target);
}

bool retire_unreachable_dispatcher(mbl_array_t *mba, const std::set<int> &dispatcher_blocks,
                                   std::size_t *retired_blocks)
{
    if (!mba || mba->qty < 2 || !retired_blocks)
        return false;
    *retired_blocks = 0;
    mblock_t *exit = mba->get_mblock(mba->qty - 1);
    if (!exit || exit->nsucc() != 0)
        return false;
    std::set<int> reachable;
    std::vector<int> pending{0};
    while (!pending.empty())
    {
        const int current = pending.back();
        pending.pop_back();
        if (current < 0 || current >= mba->qty)
            return false;
        if (!reachable.insert(current).second)
            continue;
        const mblock_t *block = mba->get_mblock(current);
        if (!block)
            return false;
        for (int successor : block->succset)
            pending.push_back(successor);
    }
    for (int index : dispatcher_blocks)
    {
        if (reachable.count(index) != 0)
            continue;
        mblock_t *block = mba->get_mblock(index);
        if (!block || block == exit || (block->flags & MBL_KEEP) != 0)
            return false;
        for (int successor : block->succset)
        {
            mblock_t *destination = mba->get_mblock(successor);
            if (!destination)
                return false;
            destination->predset.del(index);
            destination->mark_lists_dirty();
        }
        block->succset.clear();
        for (minsn_t *instruction = block->head; instruction;)
        {
            minsn_t *next = block->remove_from_block(instruction);
            delete instruction;
            instruction = next;
        }
        append_goto(block, exit->serial);
        block->type = BLT_1WAY;
        block->flags &= ~(MBL_NORET | MBL_TCAL | MBL_CALL | MBL_PUSH);
        block->succset.add(exit->serial);
        exit->predset.add(index);
        block->mark_lists_dirty();
        ++*retired_blocks;
    }
    exit->mark_lists_dirty();
    return true;
}

struct copied_address_visitor_t : public minsn_visitor_t
{
    mbl_array_t *mba;

    explicit copied_address_visitor_t(mbl_array_t *array) : mba(array) {}

    int idaapi visit_minsn() override
    {
        if (curins)
            curins->ea = mba->alloc_fict_ea(mba->map_fict_ea(curins->ea));
        return 0;
    }
};

void assign_copied_instruction_addresses(mbl_array_t *mba,
                                         const std::vector<minsn_t *> &copied_roots)
{
    // Distinct copied definitions need distinct lvar locations. The SDK's
    // fictional addresses retain reverse mappings to their native provenance.
    copied_address_visitor_t visitor(mba);
    for (minsn_t *root : copied_roots)
        root->for_all_insns(visitor);
}

bool path_uses_edge(const case_path_t &path, const edge_key_t &edge)
{
    return std::find_if(path.edges.begin(), path.edges.end(),
                        [&](const edge_key_t &candidate)
                        {
                            return candidate.source == edge.source &&
                                   candidate.destination == edge.destination;
                        }) != path.edges.end();
}

void log_cut_diagnostics(mbl_array_t *mba, uint64_t state,
                         const std::vector<const case_path_t *> &state_paths,
                         const std::map<edge_key_t, edge_proof_t> &proofs)
{
    for (const case_path_t *path : state_paths)
    {
        if (!path)
            continue;
        qstring route;
        for (int block : path->blocks)
        {
            if (!route.empty())
                route.append(',');
            route.cat_sprnt("%d", block);
        }
        deobf::log_verbose("[deflatten][cff-switch] no-cut path state=0x%llx "
                           "target=%d blocks=%s\n",
                           static_cast<unsigned long long>(state),
                           path->resolved_target.value_or(-1), route.c_str());
        for (auto edge = path->edges.rbegin(); edge != path->edges.rend(); ++edge)
        {
            const auto proof = proofs.find(*edge);
            deobf::log_verbose("[deflatten][cff-switch] no-cut edge=%d->%d proof=%s "
                               "targets=%zu unresolved=%d suffix-safe=%d rewriteable=%d\n",
                               edge->source, edge->destination,
                               proof == proofs.end() ? "missing" : "present",
                               proof == proofs.end() ? 0U : proof->second.targets.size(),
                               proof != proofs.end() && proof->second.unresolved ? 1 : 0,
                               proof != proofs.end() && proof->second.suffix_safe ? 1 : 0,
                               edge_is_rewriteable(mba, *edge) ? 1 : 0);
        }
    }
}

bool try_build_frontier_specializations(mbl_array_t *mba,
                                        const std::vector<const case_path_t *> &state_paths,
                                        const std::map<edge_key_t, edge_proof_t> &proofs,
                                        const std::set<int> &dispatcher_blocks,
                                        const std::set<edge_key_t> &terminal_path_edges,
                                        std::vector<specialization_rewrite_t> *result)
{
    if (!mba || !result || state_paths.empty())
        return false;
    result->clear();

    const case_path_t *first_path = state_paths.front();
    if (!first_path || first_path->blocks.size() < 2)
        return false;
    const int frontier_index = first_path->blocks.back();
    mblock_t *frontier = mba->get_mblock(frontier_index);
    if (!frontier || frontier->nsucc() != 1 || dispatcher_blocks.count(frontier->succ(0)) == 0 ||
        !edge_is_rewriteable(mba, edge_key_t{frontier_index, frontier->succ(0)}))
        return false;

    std::map<edge_key_t, int> incoming_targets;
    for (const case_path_t *path : state_paths)
    {
        if (!path || path->blocks.size() < 2 || path->blocks.back() != frontier_index ||
            !path->resolved_target)
            return false;
        const int predecessor_index = path->blocks[path->blocks.size() - 2];
        const edge_key_t incoming{predecessor_index, frontier_index};
        mblock_t *predecessor = mba->get_mblock(predecessor_index);
        const auto proof = proofs.find(incoming);
        if (terminal_path_edges.count(incoming) != 0 || !predecessor || predecessor->nsucc() != 1 ||
            predecessor->succ(0) != frontier_index ||
            (predecessor->tail && predecessor->tail->opcode != m_goto &&
             must_mcode_close_block(predecessor->tail->opcode, true)) ||
            proof == proofs.end() || proof->second.unresolved || proof->second.targets.size() != 1)
            return false;
        const int target = *proof->second.targets.begin();
        const auto inserted = incoming_targets.emplace(incoming, target);
        if (!inserted.second && inserted.first->second != target)
            return false;
    }

    for (const auto &incoming : incoming_targets)
    {
        result->push_back(specialization_rewrite_t{first_path->state, incoming.first.source,
                                                   frontier_index, incoming.second});
    }
    return !result->empty();
}

bool try_build_split_rewrite(mbl_array_t *mba, const std::vector<const case_path_t *> &state_paths,
                             const std::set<int> &dispatcher_blocks,
                             const std::set<edge_key_t> &terminal_path_edges,
                             split_rewrite_t *result)
{
    if (!mba || !result || state_paths.empty())
        return false;

    const case_path_t *first_path = state_paths.front();
    if (!first_path || first_path->blocks.empty() || !first_path->resolved_target)
        return false;

    std::size_t common_suffix_size = 0;
    while (common_suffix_size < first_path->blocks.size())
    {
        const int candidate =
            first_path->blocks[first_path->blocks.size() - common_suffix_size - 1];
        bool common = true;
        for (const case_path_t *path : state_paths)
        {
            if (!path || path->blocks.size() <= common_suffix_size ||
                path->blocks[path->blocks.size() - common_suffix_size - 1] != candidate)
            {
                common = false;
                break;
            }
        }
        if (!common)
            break;
        ++common_suffix_size;
    }
    if (common_suffix_size == 0)
        return false;

    std::vector<int> suffix(first_path->blocks.end() - common_suffix_size,
                            first_path->blocks.end());
    for (const case_path_t *path : state_paths)
    {
        if (!path || path->blocks.empty() || !path->resolved_target ||
            path->blocks.size() <= suffix.size())
            return false;
    }

    for (std::size_t index = 0; index < suffix.size(); ++index)
    {
        mblock_t *block = mba->get_mblock(suffix[index]);
        if (!block || block->nsucc() != 1)
            return false;
        if (index + 1 < suffix.size())
        {
            if (block->succ(0) != suffix[index + 1])
                return false;
            if (block->tail && block->tail->opcode != m_goto &&
                must_mcode_close_block(block->tail->opcode, true))
                return false;
        }
        else if (dispatcher_blocks.count(block->succ(0)) == 0 ||
                 !edge_is_rewriteable(mba, edge_key_t{block->serial, block->succ(0)}))
        {
            return false;
        }
    }

    const int suffix_entry = suffix.front();
    mblock_t *entry = mba->get_mblock(suffix_entry);
    if (!entry || entry->npred() < 2)
        return false;

    mblock_t *branch = nullptr;
    mblock_t *alternate = nullptr;
    const auto classify = [&](mblock_t *conditional, mblock_t *one_way)
    {
        if (!conditional || !one_way || !conditional->tail ||
            !is_mcode_jcond(conditional->tail->opcode) || conditional->tail->d.t != mop_b ||
            conditional->nsucc() != 2 || !conditional->succset.has(suffix_entry) ||
            !conditional->succset.has(one_way->serial) || one_way->npred() != 1 ||
            one_way->pred(0) != conditional->serial || one_way->nsucc() != 1 ||
            one_way->succ(0) != suffix_entry)
            return false;
        // A closing instruction cannot be followed by the cloned frontier.
        // A goto is handled separately by retaining it as the final branch.
        if (one_way->tail && one_way->tail->opcode != m_goto &&
            must_mcode_close_block(one_way->tail->opcode, true))
            return false;
        return true;
    };
    std::vector<std::pair<mblock_t *, mblock_t *>> candidates;
    for (int conditional_index : entry->predset)
    {
        for (int one_way_index : entry->predset)
        {
            if (conditional_index == one_way_index)
                continue;
            mblock_t *conditional = mba->get_mblock(conditional_index);
            mblock_t *one_way = mba->get_mblock(one_way_index);
            if (classify(conditional, one_way))
                candidates.emplace_back(conditional, one_way);
        }
    }
    if (candidates.size() != 1)
        return false;
    branch = candidates.front().first;
    alternate = candidates.front().second;

    const edge_key_t direct_edge{branch->serial, suffix_entry};
    const edge_key_t alternate_edge{alternate->serial, suffix_entry};
    if (terminal_path_edges.count(direct_edge) != 0 ||
        terminal_path_edges.count(alternate_edge) != 0)
        return false;
    std::set<int> direct_targets;
    std::set<int> alternate_targets;
    for (const case_path_t *path : state_paths)
    {
        const bool direct = path_uses_edge(*path, direct_edge);
        const bool indirect = path_uses_edge(*path, alternate_edge);
        if (direct == indirect)
            return false;
        (direct ? direct_targets : alternate_targets).insert(*path->resolved_target);
    }
    if (direct_targets.size() != 1 || alternate_targets.size() != 1)
        return false;

    // The original frontier edge is retained for the direct arm.  The
    // alternate edge becomes rewriteable after the frontier is cloned into
    // the alternate block, even when that block is currently empty.
    mblock_t *terminal = mba->get_mblock(suffix.back());
    const edge_key_t frontier_edge{suffix.back(), terminal->succ(0)};
    if (!edge_is_rewriteable(mba, frontier_edge))
        return false;

    result->state = first_path->state;
    result->branch = branch->serial;
    result->alternate = alternate->serial;
    result->suffix = std::move(suffix);
    result->direct_target = *direct_targets.begin();
    result->alternate_target = *alternate_targets.begin();
    return true;
}

bool validate_split_rewrite(mbl_array_t *mba, const split_rewrite_t &rewrite,
                            const std::set<int> &dispatcher_blocks,
                            const std::set<edge_key_t> &bypassed_inputs)
{
    if (!mba || rewrite.branch < 0 || rewrite.branch >= mba->qty || rewrite.alternate < 0 ||
        rewrite.alternate >= mba->qty || rewrite.suffix.empty() || rewrite.direct_target < 0 ||
        rewrite.direct_target >= mba->qty || rewrite.alternate_target < 0 ||
        rewrite.alternate_target >= mba->qty)
        return false;
    const mblock_t *branch = mba->get_mblock(rewrite.branch);
    const mblock_t *alternate = mba->get_mblock(rewrite.alternate);
    const int suffix_entry = rewrite.suffix.front();
    if (suffix_entry < 0 || suffix_entry >= mba->qty)
        return false;
    const mblock_t *entry = mba->get_mblock(suffix_entry);
    if (!branch || !alternate || !entry || !branch->tail || !is_mcode_jcond(branch->tail->opcode) ||
        !branch->succset.has(suffix_entry) || !branch->succset.has(rewrite.alternate) ||
        alternate->npred() != 1 || alternate->pred(0) != rewrite.branch ||
        alternate->nsucc() != 1 || alternate->succ(0) != suffix_entry || entry->npred() < 2)
        return false;
    if (alternate->tail && alternate->tail->opcode != m_goto &&
        must_mcode_close_block(alternate->tail->opcode, true))
        return false;
    for (std::size_t index = 0; index < rewrite.suffix.size(); ++index)
    {
        const int block_index = rewrite.suffix[index];
        if (block_index < 0 || block_index >= mba->qty)
            return false;
        const mblock_t *block = mba->get_mblock(block_index);
        if (!block || block->nsucc() != 1)
            return false;
        if (index + 1 < rewrite.suffix.size())
        {
            if (block->succ(0) != rewrite.suffix[index + 1])
                return false;
        }
        else if (dispatcher_blocks.count(block->succ(0)) == 0 ||
                 !edge_is_rewriteable(mba, edge_key_t{block_index, block->succ(0)}))
        {
            return false;
        }

        // Only the suffix entry is specialized in-place. Remaining suffix
        // blocks stay untouched for unrelated predecessors: their bodies are
        // copied into the entry/alternate arms before those arms bypass them.
        if (index != 0)
            continue;
        for (int predecessor : block->predset)
        {
            const bool expected_entry =
                index == 0 && (predecessor == rewrite.branch || predecessor == rewrite.alternate);
            const bool expected_chain = index > 0 && predecessor == rewrite.suffix[index - 1];
            if (!expected_entry && !expected_chain &&
                bypassed_inputs.count(edge_key_t{predecessor, block_index}) == 0)
                return false;
        }
    }
    return true;
}

bool clone_block_chain_into(mbl_array_t *mba, const std::vector<int> &suffix, mblock_t *destination,
                            std::vector<minsn_t *> *copied_roots)
{
    if (!mba || !destination || !copied_roots || suffix.empty())
        return false;
    mblock_t *terminal_block = mba->get_mblock(suffix.back());
    if (!terminal_block || terminal_block->nsucc() != 1 ||
        !edge_is_rewriteable(mba, edge_key_t{terminal_block->serial, terminal_block->succ(0)}))
        return false;

    // If the alternate already has an explicit goto to the frontier, retain
    // it as the terminal instruction and insert the frontier body before it.
    // Otherwise append the entire frontier, including its dispatcher goto.
    minsn_t *anchor = destination->tail;
    const bool retain_existing_goto = anchor && anchor->opcode == m_goto;
    if (retain_existing_goto)
        anchor = anchor->prev;

    for (int block_index : suffix)
    {
        mblock_t *block = mba->get_mblock(block_index);
        if (!block)
            return false;
        // We are merging the copied instructions into an existing block, so
        // carry over the same stack-range metadata that Hex-Rays updates in
        // mba_t::copy_block(CPBLK_MINREF) and block combination.
        destination->maxbsp = std::max(destination->maxbsp, block->maxbsp);
        destination->minbstkref = std::min(destination->minbstkref, block->minbstkref);
        destination->minbargref = std::min(destination->minbargref, block->minbargref);
        for (const minsn_t *instruction = block->head; instruction; instruction = instruction->next)
        {
            if (instruction == block->tail && instruction->opcode == m_goto)
                continue;
            minsn_t *copy = new minsn_t(*instruction);
            // These properties are invalid on copied non-FPU/control-flow
            // instructions and cause Hex-Rays INTERR 50801/52123 if retained.
            if (!is_mcode_fpu(copy->opcode))
                copy->clr_fpinsn();
            copy->clr_assert();
            destination->insert_into_block(copy, anchor);
            copied_roots->push_back(copy);
            anchor = copy;
        }
    }
    if (!retain_existing_goto)
    {
        if (terminal_block->tail && terminal_block->tail->opcode == m_goto)
        {
            minsn_t *terminal = new minsn_t(*terminal_block->tail);
            terminal->clr_fpinsn();
            terminal->clr_assert();
            destination->insert_into_block(terminal, anchor);
            copied_roots->push_back(terminal);
        }
        else
        {
            append_goto(destination, terminal_block->succ(0));
        }
    }
    destination->mark_lists_dirty();
    return destination->tail && destination->tail->opcode == m_goto;
}

bool validate_specialization_rewrite(mbl_array_t *mba, const specialization_rewrite_t &rewrite,
                                     const std::set<int> &dispatcher_blocks)
{
    if (!mba || rewrite.predecessor < 0 || rewrite.predecessor >= mba->qty ||
        rewrite.frontier < 0 || rewrite.frontier >= mba->qty || rewrite.target < 0 ||
        rewrite.target >= mba->qty)
        return false;
    const mblock_t *predecessor = mba->get_mblock(rewrite.predecessor);
    const mblock_t *frontier = mba->get_mblock(rewrite.frontier);
    return predecessor && frontier && predecessor->nsucc() == 1 &&
           predecessor->succ(0) == rewrite.frontier &&
           (!predecessor->tail || predecessor->tail->opcode == m_goto ||
            !must_mcode_close_block(predecessor->tail->opcode, true)) &&
           frontier->nsucc() == 1 && dispatcher_blocks.count(frontier->succ(0)) != 0 &&
           edge_is_rewriteable(mba, edge_key_t{rewrite.frontier, frontier->succ(0)});
}

bool apply_specialization_rewrite(mbl_array_t *mba, const specialization_rewrite_t &rewrite,
                                  const std::vector<int> &dispatcher_path,
                                  std::vector<minsn_t *> *copied_roots)
{
    mblock_t *predecessor = mba->get_mblock(rewrite.predecessor);
    mblock_t *frontier = mba->get_mblock(rewrite.frontier);
    if (!predecessor || !frontier ||
        !clone_block_chain_into(mba, std::vector<int>{rewrite.frontier}, predecessor, copied_roots))
        return false;
    return apply_dispatcher_rewrite(mba, edge_key_t{rewrite.predecessor, rewrite.frontier},
                                    rewrite.target, dispatcher_path, copied_roots);
}

bool apply_split_rewrite(mbl_array_t *mba, const split_rewrite_t &rewrite,
                         const std::vector<int> &dispatcher_path,
                         std::vector<minsn_t *> *copied_roots)
{
    mblock_t *alternate = mba->get_mblock(rewrite.alternate);
    mblock_t *direct = rewrite.suffix.empty() ? nullptr : mba->get_mblock(rewrite.suffix.front());
    if (!alternate || !direct ||
        !clone_block_chain_into(mba, rewrite.suffix, alternate, copied_roots))
        return false;

    edge_key_t direct_edge;
    if (rewrite.suffix.size() == 1)
    {
        if (direct->nsucc() != 1)
            return false;
        direct_edge = edge_key_t{direct->serial, direct->succ(0)};
    }
    else
    {
        const std::vector<int> tail(rewrite.suffix.begin() + 1, rewrite.suffix.end());
        if (!clone_block_chain_into(mba, tail, direct, copied_roots))
            return false;
        direct_edge = edge_key_t{direct->serial, rewrite.suffix[1]};
    }
    if (!apply_dispatcher_rewrite(mba, direct_edge, rewrite.direct_target, dispatcher_path,
                                  copied_roots))
        return false;
    if (!apply_dispatcher_rewrite(mba, edge_key_t{rewrite.alternate, rewrite.suffix.front()},
                                  rewrite.alternate_target, dispatcher_path, copied_roots))
        return false;
    return true;
}

struct block_snapshot_t
{
    int serial = -1;
    uint32 flags = 0;
    ea_t start = BADADDR;
    ea_t end = BADADDR;
    mblock_type_t type = BLT_NONE;
    sval_t maxbsp = 0;
    sval_t minbstkref = 0;
    sval_t minbargref = 0;
    intvec_t predecessors;
    intvec_t successors;
    std::vector<std::unique_ptr<minsn_t>> instructions;
};

class mba_rewrite_transaction_t
{
  public:
    mba_rewrite_transaction_t(mbl_array_t *mba, const std::set<int> &blocks) : mba_(mba)
    {
        if (!mba_)
            return;
        snapshots_.reserve(blocks.size());
        for (int serial : blocks)
        {
            if (serial < 0 || serial >= mba_->qty)
                continue;
            const mblock_t *block = mba_->get_mblock(serial);
            if (!block)
                continue;
            block_snapshot_t snapshot;
            snapshot.serial = serial;
            snapshot.flags = block->flags;
            snapshot.start = block->start;
            snapshot.end = block->end;
            snapshot.type = block->type;
            snapshot.maxbsp = block->maxbsp;
            snapshot.minbstkref = block->minbstkref;
            snapshot.minbargref = block->minbargref;
            snapshot.predecessors = block->predset;
            snapshot.successors = block->succset;
            for (const minsn_t *instruction = block->head; instruction;
                 instruction = instruction->next)
            {
                snapshot.instructions.emplace_back(new minsn_t(*instruction));
            }
            snapshots_.push_back(std::move(snapshot));
        }
    }

    ~mba_rewrite_transaction_t()
    {
        if (!committed_)
            rollback();
    }

    void commit() { committed_ = true; }

  private:
    void rollback()
    {
        if (!mba_)
            return;
        for (const block_snapshot_t &snapshot : snapshots_)
        {
            if (snapshot.serial < 0 || snapshot.serial >= mba_->qty)
                continue;
            mblock_t *block = mba_->get_mblock(snapshot.serial);
            if (!block)
                continue;
            for (minsn_t *instruction = block->head; instruction != nullptr;)
            {
                minsn_t *next = block->remove_from_block(instruction);
                delete instruction;
                instruction = next;
            }
            minsn_t *anchor = nullptr;
            for (const auto &instruction : snapshot.instructions)
            {
                anchor = block->insert_into_block(new minsn_t(*instruction), anchor);
            }
            block->start = snapshot.start;
            block->end = snapshot.end;
            block->type = snapshot.type;
            block->maxbsp = snapshot.maxbsp;
            block->minbstkref = snapshot.minbstkref;
            block->minbargref = snapshot.minbargref;
            block->predset = snapshot.predecessors;
            block->succset = snapshot.successors;
            block->flags = snapshot.flags;
        }
        mba_->mark_chains_dirty();
    }

    mbl_array_t *mba_ = nullptr;
    std::vector<block_snapshot_t> snapshots_;
    bool committed_ = false;
};

} // namespace

int run(mbl_array_t *mba, const pattern_match::flatten_info_t &pattern, deobf_ctx_t *ctx)
{
    if (!mba || !ctx || mba->maturity != MMAT_LOCOPT ||
        pattern.kind != pattern_match::flatten_pattern_kind_t::recurrent_switch)
        return 0;

    std::vector<int> dispatcher_path;
    if (!build_dispatcher_path(mba, pattern, &dispatcher_path))
    {
        deobf::log("[deflatten][cff-switch] rejected: unsupported dispatcher route\n");
        return 0;
    }
    if (!block_chain_is_copyable(mba, dispatcher_path))
    {
        deobf::log("[deflatten][cff-switch] rejected: dispatcher contains a non-duplicable call\n");
        return 0;
    }

    std::map<uint64_t, int> state_to_block;
    mop_t selector;
    if (!decode_microcode_switch(mba, pattern.switch_block, &state_to_block, &selector))
    {
        deobf::log("[deflatten][cff-switch] rejected: no stable microcode switch map\n");
        return 0;
    }

    std::vector<mop_t> selector_live_registers;
    std::vector<mop_t> private_state_operands;
    std::set<storage_key_t> state_storage;
    if (!collect_selector_inputs(mba, dispatcher_path, selector, &selector_live_registers,
                                 &private_state_operands, &state_storage) ||
        !state_storage_is_private(mba, state_storage))
    {
        deobf::log("[deflatten][cff-switch] rejected: selector state storage is not private\n");
        return 0;
    }

    std::set<int> dispatcher_blocks = pattern.dispatcher_blocks;
    dispatcher_blocks.insert(pattern.dispatcher_block);
    dispatcher_blocks.insert(pattern.switch_block);
    std::set<int> case_targets;
    for (const auto &mapping : state_to_block)
        case_targets.insert(mapping.second);

    std::vector<case_path_t> paths;
    std::set<edge_key_t> terminal_case_edges;
    std::set<edge_key_t> terminal_path_edges;
    std::size_t terminal_cases = 0;
    for (const auto &mapping : state_to_block)
    {
        const std::size_t before = paths.size();
        bool terminated_without_dispatch = false;
        if (!enumerate_case_paths(mba, mapping.first, mapping.second, case_targets,
                                  dispatcher_blocks, &paths, &terminal_path_edges,
                                  &terminated_without_dispatch))
        {
            deobf::log(
                "[deflatten][cff-switch] rejected: path enumeration exceeded proof bounds\n");
            return 0;
        }
        if (paths.size() == before)
        {
            if (!terminated_without_dispatch)
            {
                deobf::log("[deflatten][cff-switch] rejected: state 0x%llx has no complete exit\n",
                           static_cast<unsigned long long>(mapping.first));
                return 0;
            }
            ++terminal_cases;
        }
        for (std::size_t index = before; index < paths.size(); ++index)
            terminal_case_edges.insert(paths[index].edges.back());
    }

    // The non-case incoming edge seeds invariant selector registers and the
    // initial encoded state. It must be unique before any transformation.
    std::set<edge_key_t> entry_edges;
    for (int dispatcher_block : dispatcher_blocks)
    {
        const mblock_t *block = mba->get_mblock(dispatcher_block);
        for (int predecessor : block->predset)
        {
            const edge_key_t edge{predecessor, dispatcher_block};
            if (dispatcher_blocks.count(predecessor) == 0 && terminal_case_edges.count(edge) == 0)
                entry_edges.insert(edge);
        }
    }
    if (entry_edges.size() != 1)
    {
        deobf::log("[deflatten][cff-switch] rejected: expected one entry edge, found %zu\n",
                   entry_edges.size());
        return 0;
    }
    const edge_key_t entry_edge = *entry_edges.begin();
    if (entry_edge.destination != dispatcher_path.front() ||
        std::any_of(terminal_case_edges.begin(), terminal_case_edges.end(),
                    [&](const edge_key_t &edge)
                    { return edge.destination != dispatcher_path.front(); }))
    {
        deobf::log("[deflatten][cff-switch] rejected: entry bypasses dispatcher prefix\n");
        return 0;
    }
    std::vector<int> entry_path;
    if (!find_unique_entry_path(mba, entry_edge.source, case_targets, dispatcher_blocks,
                                &entry_path))
    {
        deobf::log("[deflatten][cff-switch] rejected: entry provenance is ambiguous\n");
        return 0;
    }

    std::vector<mop_t> stack_pointers;
    collect_stack_pointer_operands(mba, entry_path, &stack_pointers);
    for (case_path_t &path : paths)
        collect_stack_pointer_operands(mba, path.blocks, &stack_pointers);

    std::set<int> executed_blocks(entry_path.begin(), entry_path.end());
    executed_blocks.insert(dispatcher_path.begin(), dispatcher_path.end());
    for (const case_path_t &path : paths)
        executed_blocks.insert(path.blocks.begin(), path.blocks.end());
    std::set<int> recurrence_blocks(dispatcher_path.begin(), dispatcher_path.end());
    for (const case_path_t &path : paths)
        recurrence_blocks.insert(path.blocks.begin(), path.blocks.end());

    int rejected_block = -1;
    mcode_t rejected_opcode = m_nop;
    if (!validate_proof_semantics(mba, executed_blocks, &rejected_block, &rejected_opcode))
    {
        deobf::log("[deflatten][cff-switch] rejected: unsupported proof semantics "
                   "opcode=%d block=%d\n",
                   static_cast<int>(rejected_opcode), rejected_block);
        return 0;
    }

    std::vector<mop_t> preservation_candidates = selector_live_registers;
    collect_register_operands(mba, executed_blocks, &preservation_candidates);
    for (const mop_t &operand : stack_pointers)
        add_register_unique(&preservation_candidates, operand);
    std::vector<mop_t> preserved_registers;
    std::vector<mop_t> invariant_registers;
    for (const mop_t &operand : preservation_candidates)
    {
        if (register_preserved_across_calls(mba, executed_blocks, operand))
            add_register_unique(&preserved_registers, operand);
        if (register_is_recurrence_invariant(mba, recurrence_blocks, operand))
            add_register_unique(&invariant_registers, operand);
    }
    scoped_solver_timeout_t restore_solver_timeout;
    z3_solver::reset_global_context();
    const auto solver_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(k_solver_total_budget_ms);
    proof_profile_stats_t proof_statistics;
    for (const mop_t &operand : selector_live_registers)
    {
        if (register_is_defined(operand, invariant_registers) ||
            !register_preserved_across_calls(mba, recurrence_blocks, operand))
            continue;
        if (prove_recurrence_register(mba, operand, dispatcher_path, paths, preserved_registers,
                                      private_state_operands, selector, solver_deadline))
        {
            add_register_unique(&invariant_registers, operand);
            deobf::log_verbose("[deflatten][cff-switch] proved recurrence identity for %s.%d\n",
                               register_name(operand).c_str(), operand.size);
        }
    }

    qstring invariant_names;
    for (const mop_t &operand : invariant_registers)
    {
        if (!invariant_names.empty())
            invariant_names.append(',');
        invariant_names.cat_sprnt("%s.%d", register_name(operand).c_str(), operand.size);
    }
    deobf::log_verbose("[deflatten][cff-switch] recurrence-invariant registers=%s\n",
                       invariant_names.c_str());

    if (!apply_remaining_solver_budget(solver_deadline))
    {
        deobf::log(
            "[deflatten][cff-switch] rejected: solver budget exhausted before initial proof\n");
        return 0;
    }
    const selector_resolution_t initial_resolution = resolve_selector_target(
        mba, entry_path, entry_edge.destination, dispatcher_path, nullptr, preserved_registers,
        invariant_registers, private_state_operands, selector, state_to_block,
        dispatcher_execution_mode_t::hypothetical_case, &proof_statistics, solver_deadline);
    if (std::chrono::steady_clock::now() >= solver_deadline)
    {
        deobf::log("[deflatten][cff-switch] rejected: total solver deadline exceeded "
                   "during initial proof\n");
        return 0;
    }
    if (initial_resolution.kind != selector_resolution_kind_t::resolved)
    {
        deobf::log("[deflatten][cff-switch] rejected: initial selector is %s\n",
                   initial_resolution.kind == selector_resolution_kind_t::infeasible
                       ? "infeasible"
                       : "not unique");
        return 0;
    }

    std::map<edge_key_t, edge_proof_t> proofs;
    using transition_key_t = std::pair<uint64_t, std::vector<edge_key_t>>;
    std::map<transition_key_t, selector_resolution_t> transition_cache;
    std::map<uint64_t, std::size_t> syntactic_paths_by_state;
    std::map<uint64_t, std::size_t> feasible_paths_by_state;
    std::size_t resolved_paths = 0;
    std::size_t infeasible_paths = 0;
    std::size_t unresolved_paths = 0;
    std::size_t cache_hits = 0;
    std::size_t unconditioned_proofs = 0;
    std::size_t conditioned_fallbacks = 0;
    for (case_path_t &path : paths)
    {
        ++syntactic_paths_by_state[path.state];
        const transition_key_t cache_key{path.state, path.edges};
        const auto cached = transition_cache.find(cache_key);
        selector_resolution_t resolution;
        if (cached != transition_cache.end())
        {
            resolution = cached->second;
            ++cache_hits;
        }
        else
        {
            if (!apply_remaining_solver_budget(solver_deadline))
            {
                deobf::log("[deflatten][cff-switch] rejected: total solver deadline "
                           "exceeded after %zu/%zu paths\n",
                           resolved_paths, paths.size());
                return 0;
            }
            resolution = resolve_selector_target(
                mba, entry_path, entry_edge.destination, dispatcher_path, &path,
                preserved_registers, invariant_registers, private_state_operands, selector,
                state_to_block, dispatcher_execution_mode_t::unconstrained_case, &proof_statistics,
                solver_deadline);
            if (resolution.kind == selector_resolution_kind_t::unresolved)
            {
                ++conditioned_fallbacks;
                resolution = resolve_selector_target(
                    mba, entry_path, entry_edge.destination, dispatcher_path, &path,
                    preserved_registers, invariant_registers, private_state_operands, selector,
                    state_to_block, dispatcher_execution_mode_t::hypothetical_case,
                    &proof_statistics, solver_deadline);
            }
            else
            {
                ++unconditioned_proofs;
            }
            transition_cache.emplace(cache_key, resolution);
            if (std::chrono::steady_clock::now() >= solver_deadline)
            {
                deobf::log("[deflatten][cff-switch] rejected: total solver deadline "
                           "exceeded while proving path %zu/%zu "
                           "(unconditioned=%zu fallback=%zu infeasible=%zu); "
                           "cumulative_ms entry=%.2f incoming=%.2f case=%.2f "
                           "dispatcher=%.2f feasible=%.2f unique=%.2f\n",
                           resolved_paths + 1, paths.size(), unconditioned_proofs,
                           conditioned_fallbacks, infeasible_paths, proof_statistics.phase_ms[0],
                           proof_statistics.phase_ms[1], proof_statistics.phase_ms[2],
                           proof_statistics.phase_ms[3], proof_statistics.phase_ms[4],
                           proof_statistics.phase_ms[5]);
                return 0;
            }
        }
        if (resolution.kind == selector_resolution_kind_t::resolved)
        {
            path.resolved_target = resolution.target;
            ++resolved_paths;
            ++feasible_paths_by_state[path.state];
        }
        else if (resolution.kind == selector_resolution_kind_t::infeasible)
        {
            path.infeasible = true;
            ++infeasible_paths;
            deobf::log_verbose("[deflatten][cff-switch] excluded infeasible path "
                               "state=0x%llx\n",
                               static_cast<unsigned long long>(path.state));
            continue;
        }
        else
        {
            ++unresolved_paths;
            ++feasible_paths_by_state[path.state];
            qstring route;
            for (int block_index : path.blocks)
            {
                if (!route.empty())
                    route.append(',');
                route.cat_sprnt("%d", block_index);
            }
            deobf::log("[deflatten][cff-switch] unresolved path state=0x%llx blocks=%s\n",
                       static_cast<unsigned long long>(path.state), route.c_str());
        }

        for (std::size_t edge_index = 0; edge_index < path.edges.size(); ++edge_index)
        {
            edge_proof_t &proof = proofs[path.edges[edge_index]];
            if (path.resolved_target)
                proof.targets.insert(*path.resolved_target);
            else
                proof.unresolved = true;
            for (std::size_t block_index = edge_index + 1; block_index < path.blocks.size();
                 ++block_index)
            {
                if (!block_is_safe_suffix(mba->get_mblock(path.blocks[block_index]), state_storage))
                {
                    proof.suffix_safe = false;
                    break;
                }
            }
        }
    }

    if (unresolved_paths != 0)
    {
        deobf::log("[deflatten][cff-switch] rejected: proved %zu/%zu feasible "
                   "transition paths (%zu infeasible excluded)\n",
                   resolved_paths, resolved_paths + unresolved_paths, infeasible_paths);
        return 0;
    }
    for (const auto &state_paths : syntactic_paths_by_state)
    {
        if (state_paths.second != 0 && feasible_paths_by_state[state_paths.first] == 0)
        {
            deobf::log("[deflatten][cff-switch] rejected: state 0x%llx has no "
                       "feasible transition path\n",
                       static_cast<unsigned long long>(state_paths.first));
            return 0;
        }
    }
    deobf::log_verbose("[deflatten][cff-switch] transition paths=%zu feasible=%zu "
                       "infeasible=%zu unique-proofs=%zu cache-hits=%zu "
                       "unconditioned-proofs=%zu conditioned-fallbacks=%zu\n",
                       paths.size(), resolved_paths, infeasible_paths, transition_cache.size(),
                       cache_hits, unconditioned_proofs, conditioned_fallbacks);

    std::map<edge_key_t, int> rewrite_plan;
    std::map<edge_key_t, specialization_rewrite_t> specialization_plan;
    std::vector<split_rewrite_t> split_plan;
    rewrite_plan[entry_edge] = initial_resolution.target;
    std::map<uint64_t, std::vector<const case_path_t *>> paths_by_state;
    for (const case_path_t &path : paths)
    {
        if (!path.infeasible)
            paths_by_state[path.state].push_back(&path);
    }

    for (const auto &state_group : paths_by_state)
    {
        std::map<edge_key_t, int> state_rewrites;
        bool all_paths_have_safe_cut = true;
        for (const case_path_t *path : state_group.second)
        {
            bool selected = false;
            for (auto edge = path->edges.rbegin(); edge != path->edges.rend(); ++edge)
            {
                // Copy the dispatcher only after the complete case body,
                // including its final state definitions, has executed.
                if (edge != path->edges.rbegin())
                    break;
                const auto proof = proofs.find(*edge);
                if (proof == proofs.end() || proof->second.unresolved ||
                    terminal_path_edges.count(*edge) != 0 || !proof->second.suffix_safe ||
                    proof->second.targets.size() != 1 || !can_append_dispatcher(mba, *edge))
                    continue;
                state_rewrites[*edge] = *proof->second.targets.begin();
                selected = true;
                break;
            }
            if (!selected)
            {
                all_paths_have_safe_cut = false;
                break;
            }
        }
        if (all_paths_have_safe_cut)
        {
            rewrite_plan.insert(state_rewrites.begin(), state_rewrites.end());
            continue;
        }

        std::vector<specialization_rewrite_t> specializations;
        if (try_build_frontier_specializations(mba, state_group.second, proofs, dispatcher_blocks,
                                               terminal_path_edges, &specializations))
        {
            for (const specialization_rewrite_t &specialization : specializations)
            {
                const edge_key_t edge{specialization.predecessor, specialization.frontier};
                const auto inserted = specialization_plan.emplace(edge, specialization);
                if (!inserted.second && inserted.first->second.target != specialization.target)
                {
                    deobf::log("[deflatten][cff-switch] rejected: conflicting "
                               "specializations at edge %d->%d\n",
                               edge.source, edge.destination);
                    return 0;
                }
            }
            continue;
        }

        split_rewrite_t split;
        if (!try_build_split_rewrite(mba, state_group.second, dispatcher_blocks,
                                     terminal_path_edges, &split))
        {
            log_cut_diagnostics(mba, state_group.first, state_group.second, proofs);
            deobf::log("[deflatten][cff-switch] rejected: no semantics-preserving cut "
                       "for state 0x%llx\n",
                       static_cast<unsigned long long>(state_group.first));
            return 0;
        }
        split_plan.push_back(split);
    }

    // Validate the complete plan against the unmodified graph. No partial
    // mutation is allowed if any planned edge is no longer representable.
    for (const auto &rewrite : rewrite_plan)
    {
        if (terminal_path_edges.count(rewrite.first) != 0 ||
            !can_append_dispatcher(mba, rewrite.first))
        {
            deobf::log("[deflatten][cff-switch] rejected: rewrite plan became stale\n");
            return 0;
        }
    }
    std::set<edge_key_t> bypassed_inputs;
    for (const auto &rewrite : rewrite_plan)
        bypassed_inputs.insert(rewrite.first);
    for (const auto &planned : specialization_plan)
        bypassed_inputs.insert(planned.first);
    for (const split_rewrite_t &rewrite : split_plan)
    {
        if (!block_chain_is_copyable(mba, rewrite.suffix))
        {
            deobf::log(
                "[deflatten][cff-switch] rejected: split suffix contains a non-duplicable call\n");
            return 0;
        }
        if (!validate_split_rewrite(mba, rewrite, dispatcher_blocks, bypassed_inputs))
        {
            deobf::log("[deflatten][cff-switch] rejected: split plan became stale\n");
            return 0;
        }
    }
    for (const auto &planned : specialization_plan)
    {
        if (!block_chain_is_copyable(mba, {planned.second.frontier}))
        {
            deobf::log(
                "[deflatten][cff-switch] rejected: frontier contains a non-duplicable call\n");
            return 0;
        }
        if (!validate_specialization_rewrite(mba, planned.second, dispatcher_blocks))
        {
            deobf::log("[deflatten][cff-switch] rejected: specialization plan became stale\n");
            return 0;
        }
    }

    // Clones must observe the original body, and a body may be rewritten
    // only once. Check the actual application order: copying a frontier
    // before a later split specializes it in-place is intentional.
    std::set<int> modified_blocks;
    const auto reserve_operation =
        [&](const std::vector<int> &reads, const std::vector<int> &writes)
    {
        for (int block : reads)
        {
            if (modified_blocks.count(block) != 0)
                return false;
        }
        for (int block : dispatcher_path)
        {
            if (modified_blocks.count(block) != 0)
                return false;
        }
        for (int block : writes)
        {
            if (!modified_blocks.insert(block).second)
                return false;
        }
        return true;
    };
    for (const auto &planned : specialization_plan)
    {
        const specialization_rewrite_t &rewrite = planned.second;
        if (!reserve_operation({rewrite.frontier}, {rewrite.predecessor}))
        {
            deobf::log("[deflatten][cff-switch] rejected: overlapping specialization bodies\n");
            return 0;
        }
    }
    for (const split_rewrite_t &rewrite : split_plan)
    {
        if (!reserve_operation(rewrite.suffix, {rewrite.alternate, rewrite.suffix.front()}))
        {
            deobf::log("[deflatten][cff-switch] rejected: overlapping split bodies\n");
            return 0;
        }
    }
    for (const auto &rewrite : rewrite_plan)
    {
        if (!reserve_operation({}, {rewrite.first.source}))
        {
            deobf::log("[deflatten][cff-switch] rejected: overlapping edge bodies\n");
            return 0;
        }
    }

    std::set<int> transaction_blocks;
    const auto include_edge = [&](const edge_key_t &edge, int target)
    {
        transaction_blocks.insert(edge.source);
        transaction_blocks.insert(edge.destination);
        transaction_blocks.insert(target);
    };
    for (const auto &rewrite : rewrite_plan)
        include_edge(rewrite.first, rewrite.second);
    for (const auto &planned : specialization_plan)
    {
        const specialization_rewrite_t &rewrite = planned.second;
        include_edge(edge_key_t{rewrite.predecessor, rewrite.frontier}, rewrite.target);
        transaction_blocks.insert(rewrite.frontier);
    }
    for (const split_rewrite_t &rewrite : split_plan)
    {
        transaction_blocks.insert(rewrite.branch);
        transaction_blocks.insert(rewrite.alternate);
        transaction_blocks.insert(rewrite.direct_target);
        transaction_blocks.insert(rewrite.alternate_target);
        transaction_blocks.insert(rewrite.suffix.begin(), rewrite.suffix.end());
        if (!rewrite.suffix.empty())
        {
            const mblock_t *terminal = mba->get_mblock(rewrite.suffix.back());
            if (terminal && terminal->nsucc() == 1)
                transaction_blocks.insert(terminal->succ(0));
        }
    }

    // Retiring an unreachable dispatcher updates its old successors' input
    // lists and the exit's input list without deleting or renumbering blocks.
    transaction_blocks.insert(mba->qty - 1);
    for (int index : dispatcher_blocks)
    {
        const mblock_t *block = mba->get_mblock(index);
        if (!block)
            return 0;
        transaction_blocks.insert(index);
        for (int successor : block->succset)
            transaction_blocks.insert(successor);
    }

    mba_rewrite_transaction_t transaction(mba, transaction_blocks);
    std::vector<minsn_t *> copied_roots;
    int changes = 0;
    for (const auto &planned : specialization_plan)
    {
        const specialization_rewrite_t &rewrite = planned.second;
        if (!apply_specialization_rewrite(mba, rewrite, dispatcher_path, &copied_roots))
        {
            deobf::log("[deflatten][cff-switch] internal rejection while specializing "
                       "state 0x%llx at edge %d->%d\n",
                       static_cast<unsigned long long>(rewrite.state), rewrite.predecessor,
                       rewrite.frontier);
            return 0;
        }
        ++changes;
    }
    for (const split_rewrite_t &rewrite : split_plan)
    {
        if (!apply_split_rewrite(mba, rewrite, dispatcher_path, &copied_roots))
        {
            deobf::log("[deflatten][cff-switch] internal rejection while splitting "
                       "state 0x%llx\n",
                       static_cast<unsigned long long>(rewrite.state));
            return 0;
        }
        changes += 2;
    }
    for (const auto &rewrite : rewrite_plan)
    {
        if (!apply_dispatcher_rewrite(mba, rewrite.first, rewrite.second, dispatcher_path,
                                      &copied_roots))
        {
            deobf::log("[deflatten][cff-switch] internal rejection while applying edge %d->%d\n",
                       rewrite.first.source, rewrite.first.destination);
            return 0;
        }
        ++changes;
    }

    if (changes > 0)
    {
        std::size_t retired_dispatcher_blocks = 0;
        if (!retire_unreachable_dispatcher(mba, dispatcher_blocks, &retired_dispatcher_blocks))
        {
            deobf::log("[deflatten][cff-switch] internal rejection while retiring dispatcher\n");
            return 0;
        }
        mba->mark_chains_dirty();
        mba->verify(true);
        // Delay fictional-address allocation until the complete structural
        // rewrite has verified. Rollback restores all graph/instruction state;
        // the SDK's private monotonic address pool has no undo API and may
        // retain unreferenced entries after an exceptional allocation failure.
        assign_copied_instruction_addresses(mba, copied_roots);
        mba->mark_chains_dirty();
        mba->verify(true);
        ctx->branches_simplified += changes;
        transaction.commit();
        chernobog::trace::ida::conclusions::specialize(mba->entry_ea);
        // Return the exact mutation count to the owning optblock pass. Hex-
        // Rays will rebuild chains and prune the retired acyclic blocks in
        // its normal lifecycle. An unreachable dispatcher SCC left intact can
        // stall that optimizer; calling the optimizer here is re-entrant.
        deobf::log("[deflatten][cff-switch] rewrote %d proven edges across %zu paths "
                   "(%zu specialized edges, %zu split frontiers, %zu terminal cases); "
                   "unreachable dispatcher blocks retired=%zu\n",
                   changes, paths.size(), specialization_plan.size(), split_plan.size(),
                   terminal_cases, retired_dispatcher_blocks);
    }
    return changes;
}

} // namespace recurrent_switch
