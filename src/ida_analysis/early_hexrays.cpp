#include "early_hexrays.hpp"
#include "arm64e_hexrays.hpp"
#include "../common/quiet_microcode.hpp"
#include "../deobf/handlers/indirect_branch.h"
#include "../deobf/handlers/mba_smt_generated.hpp"

#include "analysis_config.hpp"
#include "get_pc_ida.hpp"
#include "ida_sdk_compat.hpp"
#include "x86_analysis.hpp"
#include "x86_stream.hpp"

#include "../common/warn_off.h"
#include <bytes.hpp>
#include <funcs.hpp>
#include <gdl.hpp>
#include <hexrays.hpp>
#include <idp.hpp>
#include <intel.hpp>
#include <kernwin.hpp>
#include <nalt.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include "../common/warn_on.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <utility>

namespace chernobog::ida_analysis
{
namespace
{

bool is_x86_database() { return PH.id == PLFM_386; }

bool is_return_instruction(const insn_t &instruction)
{
    return instruction.itype == NN_retn || instruction.itype == NN_retf;
}

bool executable_code(ea_t address)
{
    const segment_t *segment = getseg(address);
    return address != BADADDR &&
           segment != nullptr
           // Older/packed inputs can leave segment permissions unspecified (0).
           && (segment->perm == 0 || (segment->perm & SEGPERM_EXEC) != 0) && is_mapped(address) &&
           is_code(get_flags(address));
}

bool add_signed_delta(ea_t base, sval_t delta, ea_t &result)
{
    if (delta >= 0)
    {
        const uint64 amount = uint64(delta);
        if (uint64(base) > uint64(BADADDR) - amount)
            return false;
        result = ea_t(uint64(base) + amount);
    }
    else
    {
        const uint64 amount = uint64(-(delta + 1)) + 1;
        if (uint64(base) < amount)
            return false;
        result = ea_t(uint64(base) - amount);
    }
    return result != BADADDR;
}

bool is_marked_get_pc_call(ea_t address)
{
    insn_t instruction;
    if (decode_insn(&instruction, address) <= 0 || instruction.itype != NN_call ||
        instruction.Op1.type != o_near)
    {
        return false;
    }
    xrefblk_t xref;
    for (bool ok = xref.first_from(address, XREF_FLOW); ok; ok = xref.next_from())
    {
        if ((int(xref.type) & XREF_MASK) == fl_JN)
            return true;
    }
    return false;
}

// Only a uniquely entered, current CALL context contained in this function
// justifies replacing a return's control target. Cross-function metadata does
// not by itself admit the missing body into the decompiler's execution region.
std::optional<classifier::get_pc_candidate_t> resolve_gadget_return_summary(ea_t return_ea,
                                                                            int scan_depth)
{
    if (!is_x86_database() || !executable_code(return_ea))
        return std::nullopt;

    const segment_t *segment = getseg(return_ea);
    func_t *function = get_func(return_ea);
    if (function == nullptr)
        return std::nullopt;
    // A function tail can precede its entry address. The classifier below checks
    // actual containment and sequence topology; the entry EA is not a lower
    // bound on all instructions owned by the function.
    const ea_t lower_bound = segment != nullptr ? segment->start_ea : 0;
    ea_t cursor = return_ea;
    for (int index = 0; index < scan_depth; ++index)
    {
        const ea_t previous = prev_head(cursor, lower_bound);
        if (previous == BADADDR || previous >= cursor)
            break;
        cursor = previous;

        std::optional<classifier::get_pc_candidate_t> found;
        size_t references = 0;
        xrefblk_t xref;
        for (bool ok = xref.first_to(previous, XREF_FLOW); ok; ok = xref.next_to())
        {
            if (++references > 64)
                return std::nullopt;
            if ((int(xref.type) & XREF_MASK) != fl_JN)
                continue;
            insn_t call;
            if (decode_insn(&call, xref.from) <= 0 || call.itype != NN_call ||
                call.Op1.type != o_near || call.Op1.addr != previous ||
                !func_contains(function, call.ea))
            {
                continue;
            }
            const auto candidate = classify_ida_get_pc_call(call, size_t(scan_depth), true);
            if (!candidate || !candidate->resumed_at.has_value() ||
                candidate->return_instruction != uint64_t(return_ea))
            {
                continue;
            }
            const ea_t target = ea_t(*candidate->resumed_at);
            if (!executable_code(target) || !func_contains(function, target))
                continue;
            if (found)
                return std::nullopt;
            found = candidate;
        }
        if (found)
            return found;
    }
    return std::nullopt;
}

ea_t resolve_gadget_return(ea_t return_ea, int scan_depth)
{
    const auto summary = resolve_gadget_return_summary(return_ea, scan_depth);
    return summary ? ea_t(*summary->resumed_at) : BADADDR;
}

std::optional<classifier::stack_stub_t> resolve_stack_stub_return(ea_t return_ea)
{
    const auto summary = find_ida_stack_stub32(return_ea);
    auto *owner = get_func(return_ea);
    if (!summary || owner == nullptr || !executable_code(summary->handler) ||
        !func_contains(owner, summary->handler))
        return std::nullopt;
    for (const auto &[address, size] : summary->instructions)
        if (!func_contains(owner, ea_t(address)) || !func_contains(owner, ea_t(address + size - 1)))
            return std::nullopt;
    return summary;
}

ea_t resolve_early_return(ea_t return_ea, int scan_depth)
{
    if (const auto stub = resolve_stack_stub_return(return_ea))
        return ea_t(stub->handler);
    return resolve_gadget_return(return_ea, scan_depth);
}

template <class Flowchart> std::map<ea_t, int> index_blocks_by_start(const Flowchart &flowchart)
{
    std::map<ea_t, int> result;
    for (size_t index = 0; index < flowchart.blocks.size(); ++index)
        result.emplace(flowchart.blocks[index].start_ea, int(index));
    return result;
}

template <class Flowchart>
int block_containing(const Flowchart &flowchart, const std::map<ea_t, int> &blocks_by_start,
                     ea_t address)
{
    auto found = blocks_by_start.upper_bound(address);
    if (found == blocks_by_start.begin())
        return -1;
    --found;
    const qbasic_block_t &block = flowchart.blocks[found->second];
    if (block.start_ea <= address && address < block.end_ea)
        return found->second;
    return -1;
}

bool contains_index(const intvec_t &indices, int value)
{
    return std::find(indices.begin(), indices.end(), value) != indices.end();
}

template <class Flowchart>
void propagate_reachability(const Flowchart &flowchart, bitset_t &reachable)
{
    qvector<int> worklist;
    for (size_t index = 0; index < flowchart.blocks.size(); ++index)
    {
        if (reachable.has(int(index)))
            worklist.push_back(int(index));
    }
    for (size_t cursor = 0; cursor < worklist.size(); ++cursor)
    {
        const int index = worklist[cursor];
        for (int successor : flowchart.blocks[index].succ)
        {
            if (successor >= 0 && successor < int(flowchart.blocks.size()) &&
                !reachable.has(successor))
            {
                reachable.add(successor);
                worklist.push_back(successor);
            }
        }
    }
}

template <class Flowchart>
int repair_flowchart(Flowchart &flowchart, bitset_t *reachable, const EarlyHexRaysConfig &config,
                     bool &bounded)
{
    bounded = false;
    if (!is_x86_database() || flowchart.blocks.size() > config.maximum_blocks)
    {
        bounded = flowchart.blocks.size() > config.maximum_blocks;
        return 0;
    }

    size_t scanned = 0;
    int changes = 0;
    const std::map<ea_t, int> blocks_by_start = index_blocks_by_start(flowchart);
    for (size_t index = 0; index < flowchart.blocks.size(); ++index)
    {
        qbasic_block_t &block = flowchart.blocks[index];
        for (ea_t address = block.start_ea; address != BADADDR && address < block.end_ea;)
        {
            if (++scanned > config.maximum_instructions)
            {
                bounded = true;
                if (changes > 0 && reachable != nullptr)
                    propagate_reachability(flowchart, *reachable);
                return changes;
            }

            insn_t call;
            if (decode_insn(&call, address) > 0 && call.itype == NN_retn)
            {
                const auto stub = resolve_stack_stub_return(address);
                const auto target =
                    stub ? blocks_by_start.find(ea_t(stub->handler)) : blocks_by_start.end();
                if (target != blocks_by_start.end() && target->second != int(index) &&
                    !contains_index(block.succ, target->second))
                {
                    block.succ.push_back(target->second);
                    auto &destination = flowchart.blocks[target->second];
                    if (!contains_index(destination.pred, int(index)))
                        destination.pred.push_back(int(index));
                    ++changes;
                }
            }
            if (is_marked_get_pc_call(address) && decode_insn(&call, address) > 0)
            {
                const auto gadget =
                    classify_ida_get_pc_call(call, size_t(config.gadget_scan_depth), true);
                if (gadget && gadget->resumed_at.has_value() &&
                    gadget->return_instruction != classifier::k_bad_address)
                {
                    const ea_t target = ea_t(*gadget->resumed_at);
                    const auto exact_target = blocks_by_start.find(target);
                    const int return_block = block_containing(flowchart, blocks_by_start,
                                                              ea_t(gadget->return_instruction));
                    if (exact_target != blocks_by_start.end() && return_block >= 0)
                    {
                        const int target_block = exact_target->second;
                        qbasic_block_t &source = flowchart.blocks[return_block];
                        if (target_block != return_block &&
                            !contains_index(source.succ, target_block))
                        {
                            source.succ.push_back(target_block);
                            qbasic_block_t &destination = flowchart.blocks[target_block];
                            if (!contains_index(destination.pred, return_block))
                                destination.pred.push_back(return_block);
                            if (reachable != nullptr)
                                reachable->add(target_block);
                            ++changes;
                        }
                    }
                }
            }

            const ea_t next = next_head(address, block.end_ea);
            if (next == BADADDR || next <= address)
                break;
            address = next;
        }
    }

    if (changes > 0 && reachable != nullptr)
        propagate_reachability(flowchart, *reachable);
    return changes;
}

bool mba_within_bounds(const mba_t &mba, const EarlyHexRaysConfig &config)
{
    if (mba.qty < 0 || size_t(mba.qty) > config.maximum_blocks)
        return false;
    size_t count = 0;
    for (int index = 0; index < mba.qty; ++index)
    {
        const mblock_t *block = mba.get_mblock(index);
        for (const minsn_t *instruction = block->head; instruction != nullptr;
             instruction = instruction->next)
        {
            if (++count > config.maximum_instructions)
                return false;
        }
    }
    return true;
}

void erase_predecessor(intvec_t &predecessors, int serial)
{
    for (auto iterator = predecessors.begin(); iterator != predecessors.end();)
    {
        if (*iterator == serial)
            iterator = predecessors.erase(iterator);
        else
            ++iterator;
    }
}

int convert_resolved_returns(mba_t &mba, const EarlyHexRaysConfig &config)
{
    if (!is_x86_database() || !mba_within_bounds(mba, config))
        return 0;

    std::map<ea_t, int> blocks_by_start;
    for (int index = 0; index < mba.qty; ++index)
        blocks_by_start.emplace(mba.get_mblock(index)->start, index);

    int changes = 0;
    for (int index = 0; index < mba.qty; ++index)
    {
        mblock_t *block = mba.get_mblock(index);
        // An initial indirect jump has explicit preceding stack effects from the
        // standard generator. A high-level m_ret can encode an implicit function
        // return contract; replacing that opcode alone would discard the contract.
        if (block->tail == nullptr || block->tail->opcode != m_ijmp)
        {
            continue;
        }
        const ea_t target = resolve_early_return(block->tail->ea, config.gadget_scan_depth);
        if (target == BADADDR)
            continue;

        const auto found = blocks_by_start.find(target);
        if (found == blocks_by_start.end())
            continue;
        const int target_block = found->second;
        const mblock_t *target_range = mba.get_mblock(target_block);
        if (target < target_range->start || target >= target_range->end || target_block == index)
        {
            continue;
        }

        const intvec_t old_successors(block->succset);
        for (int successor : old_successors)
        {
            if (successor >= 0 && successor < mba.qty)
                erase_predecessor(mba.get_mblock(successor)->predset, index);
        }

        block->tail->opcode = m_goto;
        block->tail->l.make_blkref(target_block);
        block->tail->r.erase();
        block->tail->d.erase();
        block->succset.clear();
        block->succset.push_back(target_block);

        mblock_t *destination = mba.get_mblock(target_block);
        if (!contains_index(destination->predset, index))
            destination->predset.push_back(index);
        block->mark_lists_dirty();
        destination->mark_lists_dirty();
        ++changes;
    }
    if (changes > 0)
        mba.mark_chains_dirty();
    return changes;
}

} // namespace

namespace
{

uint64 truncate_to_size(uint64 value, int size);

struct RegisterKey
{
    mreg_t start = mr_none;
    int size = 0;

    bool operator<(const RegisterKey &other) const
    {
        return start < other.start || (start == other.start && size < other.size);
    }
};

struct SlotAddress
{
    mreg_t base = mr_none;
    sval_t offset = 0;
};

struct SlotKey
{
    mreg_t base = mr_none;
    sval_t offset = 0;
    int size = 0;

    bool operator<(const SlotKey &other) const
    {
        if (base != other.base)
            return base < other.base;
        if (offset != other.offset)
            return offset < other.offset;
        return size < other.size;
    }
};

struct ConstantValue
{
    uint64 value = 0;
    ea_t operand_ea = BADADDR;
    int operand_number = -1;
};

struct ForwardState
{
    std::map<RegisterKey, ConstantValue> registers;
    std::map<SlotKey, ConstantValue> slots;
    std::optional<mreg_t> slot_base;
};

constexpr size_t maximum_forward_register_constants = 256;

struct ForwardEffect
{
    mlist_t definitions;
    std::optional<RegisterKey> result_register;
    std::optional<ConstantValue> result;
    std::optional<SlotKey> stored_slot;
    std::optional<ConstantValue> stored_value;
    bool call = false;
    bool writes_memory = false;
};

bool evaluate_forward_operand(const ForwardState &state, const minsn_t *current,
                              const mop_t &operand, ConstantValue &value, int depth = 0);

ForwardEffect analyze_forward_effect(const mblock_t &block, const minsn_t &instruction,
                                     const ForwardState &state);

void apply_forward_effect(ForwardState &state, const ForwardEffect &effect);

struct CharacterCandidate
{
    ea_t target = BADADDR;
    uint8 value = 0;
    ea_t operand_ea = BADADDR;
    int operand_number = -1;
};

ea_t instruction_write_target(ea_t instruction_ea)
{
    ea_t result = BADADDR;
    xrefblk_t xref;
    for (bool ok = xref.first_from(instruction_ea, XREF_DATA); ok; ok = xref.next_from())
    {
        if ((int(xref.type) & XREF_MASK) != dr_W)
            continue;
        if (result != BADADDR && result != xref.to)
            return BADADDR;
        result = xref.to;
    }
    return result;
}

bool character_byte(uint8 value) { return value == 0 || (value >= 0x20 && value <= 0x7E); }

uint8 stored_byte(uint64 value, int size, int offset)
{
    const int scalar_index = inf_is_be() ? size - offset - 1 : offset;
    return uint8(value >> (8 * scalar_index));
}

bool safe_character_target(ea_t base, int size)
{
    ea_t last = BADADDR;
    if (!add_signed_delta(base, size - 1, last) || !is_mapped(base) || !is_mapped(last))
    {
        return false;
    }
    const segment_t *segment = getseg(base);
    if (segment == nullptr || getseg(last) != segment)
        return false;
    for (int offset = 0; offset < size; ++offset)
    {
        const ea_t address = base + offset;
        if (!is_loaded(address))
            return false;
        const flags64_t flags = get_flags(address);
        if (is_strlit(flags) || has_user_name(flags))
            return false;
    }
    return true;
}

void collect_character_store(qvector<CharacterCandidate> &candidates, const minsn_t &instruction,
                             const ForwardState &state)
{
    const int size = instruction.l.size;
    if (instruction.opcode != m_stx || (size != 1 && size != 2 && size != 4 && size != 8))
    {
        return;
    }

    ConstantValue source;
    if (!evaluate_forward_operand(state, &instruction, instruction.l, source) ||
        source.operand_ea == BADADDR || source.operand_number < 0)
    {
        return;
    }
    const uint64 value = truncate_to_size(source.value, size);
    for (int offset = 0; offset < size; ++offset)
    {
        if (!character_byte(stored_byte(value, size, offset)))
            return;
    }

    const ea_t base = instruction_write_target(instruction.ea);
    if (base == BADADDR || !safe_character_target(base, size))
        return;
    for (int offset = 0; offset < size; ++offset)
    {
        CharacterCandidate candidate;
        candidate.target = base + offset;
        candidate.value = stored_byte(value, size, offset);
        candidate.operand_ea = source.operand_ea;
        candidate.operand_number = source.operand_number;
        candidates.push_back(candidate);
    }
}

int mark_character_runs(mba_t &mba, qvector<CharacterCandidate> &candidates)
{
    if (candidates.empty())
        return 0;
    std::sort(candidates.begin(), candidates.end(),
              [](const CharacterCandidate &lhs, const CharacterCandidate &rhs)
              {
                  if (lhs.target != rhs.target)
                      return lhs.target < rhs.target;
                  if (lhs.value != rhs.value)
                      return lhs.value < rhs.value;
                  if (lhs.operand_ea != rhs.operand_ea)
                      return lhs.operand_ea < rhs.operand_ea;
                  return lhs.operand_number < rhs.operand_number;
              });

    // Reject addresses assigned conflicting bytes. Retain one representative
    // for repeated identical stores so branch duplication does not fragment a
    // contiguous run.
    qvector<CharacterCandidate> unique;
    std::map<ea_t, std::set<std::pair<ea_t, int>>> operand_keys;
    for (size_t index = 0; index < candidates.size();)
    {
        size_t end = index + 1;
        bool conflict = false;
        while (end < candidates.size() && candidates[end].target == candidates[index].target)
        {
            if (candidates[end].value != candidates[index].value)
                conflict = true;
            ++end;
        }
        if (!conflict)
        {
            unique.push_back(candidates[index]);
            auto &keys = operand_keys[candidates[index].target];
            for (size_t candidate = index; candidate < end; ++candidate)
            {
                if (candidates[candidate].operand_ea != BADADDR &&
                    candidates[candidate].operand_number >= 0)
                {
                    keys.emplace(candidates[candidate].operand_ea,
                                 candidates[candidate].operand_number);
                }
            }
        }
        index = end;
    }
    if (unique.empty())
        return 0;

    user_numforms_t *formats = restore_user_numforms(mba.entry_ea);
    if (formats == nullptr)
        formats = user_numforms_new();
    if (formats == nullptr)
        return 0;

    int marked = 0;
    size_t begin = 0;
    while (begin < unique.size())
    {
        size_t end = begin;
        while (end + 1 < unique.size() && unique[end + 1].target == unique[end].target + 1)
        {
            ++end;
        }
        const size_t length = end - begin + 1;
        const bool nul_terminated = unique[end].value == 0;
        bool interior_nul = false;
        for (size_t index = begin; index < end; ++index)
            interior_nul |= unique[index].value == 0;
        if (!interior_nul && (length >= 4 || (nul_terminated && length >= 2)))
        {
            std::set<std::pair<ea_t, int>> seen_operands;
            for (size_t index = begin; index <= end; ++index)
            {
                const auto found_keys = operand_keys.find(unique[index].target);
                if (found_keys == operand_keys.end())
                    continue;
                for (const auto &key_pair : found_keys->second)
                {
                    if (!seen_operands.insert(key_pair).second)
                        continue;
                    const operand_locator_t key(key_pair.first, key_pair.second);
                    if (user_numforms_find(formats, key) != user_numforms_end(formats))
                    {
                        continue; // preserve an existing user-selected representation
                    }
                    number_format_t format(key_pair.second);
                    format.flags = char_flag();
                    format.props = NF_FIXED;
#if IDA_SDK_VERSION >= 940
                    mba.set_numform(key, format);
#endif
                    user_numforms_insert(formats, key, format);
                    ++marked;
                }
            }
        }
        begin = end + 1;
    }

    if (marked > 0)
        save_user_numforms(mba.entry_ea, formats);
    user_numforms_free(formats);
    return marked;
}

int force_character_strings(mba_t &mba, const EarlyHexRaysConfig &config)
{
    if (!mba_within_bounds(mba, config))
        return -1;
    qvector<CharacterCandidate> candidates;
    for (int index = 0; index < mba.qty; ++index)
    {
        mblock_t *block = mba.get_mblock(index);
        ForwardState state;
        for (minsn_t *instruction = block->head; instruction != nullptr;
             instruction = instruction->next)
        {
            collect_character_store(candidates, *instruction, state);
            const ForwardEffect effect = analyze_forward_effect(*block, *instruction, state);
            apply_forward_effect(state, effect);
        }
    }
    return mark_character_runs(mba, candidates);
}

} // namespace

namespace
{

bool read_constant_memory(ea_t address, int size, uint64 &value)
{
    if (size != 1 && size != 2 && size != 4 && size != 8)
        return false;
    ea_t last = BADADDR;
    if (!add_signed_delta(address, size - 1, last) || !is_mapped(address) || !is_mapped(last))
    {
        return false;
    }
    const segment_t *first_segment = getseg(address);
    if (first_segment == nullptr || getseg(last) != first_segment ||
        first_segment->type == SEG_XTRN || (first_segment->perm & SEGPERM_READ) == 0 ||
        (first_segment->perm & SEGPERM_WRITE) != 0)
    {
        return false;
    }

    // Database bytes in writable storage are initial values. Missing write
    // xrefs do not exclude aliasing stores, calls, or earlier invocations.
    // Require positive read permission and nonwritable storage before treating
    // the bytes as constants; retain the loaded-byte and known-write checks.
    for (int offset = 0; offset < size; ++offset)
    {
        const ea_t current = address + offset;
        if (!is_loaded(current))
            return false;
        xrefblk_t xref;
        for (bool ok = xref.first_to(current, XREF_DATA); ok; ok = xref.next_to())
        {
            if ((int(xref.type) & XREF_MASK) == dr_W)
                return false;
        }
    }

    switch (size)
    {
    case 1:
        value = get_byte(address);
        return true;
    case 2:
        value = get_word(address);
        return true;
    case 4:
        value = get_dword(address);
        return true;
    case 8:
        value = get_qword(address);
        return true;
    default:
        return false;
    }
}

bool evaluate_binary(mcode_t opcode, uint64 lhs, uint64 rhs, uint64 &value)
{
    switch (opcode)
    {
    case m_xor:
        value = lhs ^ rhs;
        return true;
    case m_or:
        value = lhs | rhs;
        return true;
    case m_and:
        value = lhs & rhs;
        return true;
    case m_add:
        value = lhs + rhs;
        return true;
    case m_sub:
        value = lhs - rhs;
        return true;
    case m_mul:
        value = lhs * rhs;
        return true;
    case m_shl:
        if (rhs >= 64)
            return false;
        value = lhs << rhs;
        return true;
    case m_shr:
        if (rhs >= 64)
            return false;
        value = lhs >> rhs;
        return true;
    default:
        return false;
    }
}

bool valid_scalar_size(int size) { return size == 1 || size == 2 || size == 4 || size == 8; }

bool stable_frame_base(mreg_t reg)
{
    static constexpr const char *names[] = {
        "rsp", "rbp", "esp", "ebp", "SP", "X29",
    };
    for (const char *name : names)
    {
        const int processor_reg = str2reg(name);
        if (processor_reg >= 0 && reg2mreg(processor_reg) == reg)
            return true;
    }
    return false;
}

bool extract_slot_address(const mop_t &memory, SlotAddress &address)
{
    if (memory.t == mop_r)
    {
        address = {memory.r, 0};
        return true;
    }
    if (memory.t != mop_d || memory.d == nullptr)
        return false;
    const minsn_t &inner = *memory.d;
    if (inner.opcode != m_add && inner.opcode != m_sub)
        return false;

    uint64 immediate = 0;
    if (inner.l.t == mop_r && inner.r.is_constant(&immediate, false))
    {
        address = {
            inner.l.r,
            inner.opcode == m_sub ? -sval_t(immediate) : sval_t(immediate),
        };
        return true;
    }
    if (inner.opcode == m_add && inner.l.is_constant(&immediate, false) && inner.r.t == mop_r)
    {
        address = {inner.r.r, sval_t(immediate)};
        return true;
    }
    return false;
}

uint64 truncate_to_size(uint64 value, int size)
{
    if (size <= 0 || size >= 8)
        return value;
    return value & ((uint64(1) << (size * 8)) - 1);
}

bool register_ranges_overlap(const RegisterKey &left, const RegisterKey &right)
{
    if (left.size <= 0 || right.size <= 0)
        return true;
    const int64 left_start = int64(left.start);
    const int64 right_start = int64(right.start);
    return left_start < right_start + int64(right.size) &&
           right_start < left_start + int64(left.size);
}

bool register_list_overlaps(const rlist_t &list, const RegisterKey &key)
{
    if (key.start == mr_none || key.size <= 0)
        return true;
    for (int offset = 0; offset < key.size; ++offset)
    {
        if (list.has(key.start + offset))
            return true;
    }
    return false;
}

bool slot_ranges_overlap(const SlotKey &left, const SlotKey &right)
{
    if (left.base != right.base)
        return false;
    if (left.size <= 0 || right.size <= 0)
        return true;
    const sval_t maximum = std::numeric_limits<sval_t>::max();
    if (left.offset > maximum - (left.size - 1) || right.offset > maximum - (right.size - 1))
    {
        return true;
    }
    const sval_t left_last = left.offset + left.size - 1;
    const sval_t right_last = right.offset + right.size - 1;
    return left.offset <= right_last && right.offset <= left_last;
}

bool slot_base_is_defined(const rlist_t &definitions, mreg_t base)
{
    const int pointer_size = inf_is_64bit() ? 8 : 4;
    return register_list_overlaps(definitions, RegisterKey{base, pointer_size});
}

void erase_register_range(std::map<RegisterKey, ConstantValue> &registers, const RegisterKey &range)
{
    auto iterator = registers.lower_bound(RegisterKey{range.start, 0});
    if (iterator != registers.begin())
    {
        auto previous = iterator;
        --previous;
        if (register_ranges_overlap(previous->first, range))
            registers.erase(previous);
    }
    const int64 end = int64(range.start) + int64(std::max(range.size, 1));
    while (iterator != registers.end() && int64(iterator->first.start) < end)
    {
        if (register_ranges_overlap(iterator->first, range))
            iterator = registers.erase(iterator);
        else
            ++iterator;
    }
}

void erase_overlapping_slots(std::map<SlotKey, ConstantValue> &slots, const SlotKey &range)
{
    auto iterator = slots.lower_bound(SlotKey{range.base, range.offset, 0});
    if (iterator != slots.begin())
    {
        auto previous = iterator;
        --previous;
        if (slot_ranges_overlap(previous->first, range))
            slots.erase(previous);
    }
    const sval_t maximum = std::numeric_limits<sval_t>::max();
    const sval_t last =
        range.offset > maximum - (range.size - 1) ? maximum : range.offset + range.size - 1;
    while (iterator != slots.end() && iterator->first.base == range.base &&
           iterator->first.offset <= last)
    {
        if (slot_ranges_overlap(iterator->first, range))
            iterator = slots.erase(iterator);
        else
            ++iterator;
    }
}

uint64 sign_extend_value(uint64 value, int source_bits)
{
    if (source_bits <= 0 || source_bits >= 64)
        return value;
    const uint64 sign = uint64(1) << (source_bits - 1);
    const uint64 mask = (uint64(1) << source_bits) - 1;
    value &= mask;
    return (value ^ sign) - sign;
}

bool evaluate_unary(mcode_t opcode, uint64 operand, int source_bits, uint64 &value)
{
    switch (opcode)
    {
    case m_ldc:
    case m_mov:
    case m_xdu:
    case m_low:
        value = operand;
        return true;
    case m_xds:
        value = sign_extend_value(operand, source_bits);
        return true;
    case m_bnot:
        value = ~operand;
        return true;
    case m_neg:
        value = uint64(0) - operand;
        return true;
    case m_lnot:
        value = operand == 0 ? 1 : 0;
        return true;
    default:
        return false;
    }
}

bool evaluate_forward_instruction(const ForwardState &state, const minsn_t *instruction,
                                  ConstantValue &value, int depth)
{
    if (instruction == nullptr || depth > 16 || instruction->is_fpinsn())
        return false;

    if (instruction->opcode != m_ldx)
    {
        ConstantValue lhs;
        if (!evaluate_forward_operand(state, instruction, instruction->l, lhs, depth + 1))
        {
            return false;
        }
        uint64 result = 0;
        if (evaluate_unary(instruction->opcode, lhs.value, 8 * instruction->l.size, result))
        {
            value.value = truncate_to_size(result, instruction->d.size);
            if (instruction->opcode == m_ldc || instruction->opcode == m_mov)
            {
                value.operand_ea = lhs.operand_ea;
                value.operand_number = lhs.operand_number;
            }
            return true;
        }

        ConstantValue rhs;
        if (!evaluate_forward_operand(state, instruction, instruction->r, rhs, depth + 1) ||
            !evaluate_binary(instruction->opcode, lhs.value, rhs.value, result))
        {
            return false;
        }
        if (is_mcode_shift(instruction->opcode))
        {
            if (instruction->l.size <= 0 || rhs.value > uint64(8 * instruction->l.size - 1))
            {
                return false;
            }
        }
        value.value = truncate_to_size(result, instruction->d.size);
        return true;
    }

    const int size = instruction->d.size;
    if (!valid_scalar_size(size))
        return false;

    SlotAddress slot_address;
    if (extract_slot_address(instruction->r, slot_address) && stable_frame_base(slot_address.base))
    {
        const SlotKey key{slot_address.base, slot_address.offset, size};
        const auto found = state.slots.find(key);
        if (found != state.slots.end())
        {
            value = found->second;
            value.value = truncate_to_size(value.value, size);
            return true;
        }
    }

    ConstantValue address_value;
    // A data-read xref can name the base of an indexed object rather than the
    // effective address of this load. Only the actual microcode address, proved
    // constant in this block, can justify substituting bytes from the database.
    // In particular, a switch-table xref must not collapse a dynamic table read
    // to the first entry and destroy the decompiler's m_jtbl successor map.
    if (!evaluate_forward_operand(state, instruction, instruction->r, address_value, depth + 1))
    {
        return false;
    }
    return read_constant_memory(ea_t(address_value.value), size, value.value);
}

bool evaluate_forward_operand(const ForwardState &state, const minsn_t *current,
                              const mop_t &operand, ConstantValue &value, int depth)
{
    if (current == nullptr || depth > 16)
        return false;
    if (operand.t == mop_n && operand.nnn != nullptr)
    {
        value.value = truncate_to_size(operand.nnn->value, operand.size);
        value.operand_ea = operand.nnn->ea;
        value.operand_number = operand.nnn->opnum;
        return true;
    }
    if (operand.t == mop_a && operand.a != nullptr && operand.a->t == mop_v &&
        operand.a->g != BADADDR && !operand.is_lowaddr() && !operand.a->is_lowaddr() &&
        !operand.is_undef_val() && !operand.a->is_undef_val() && valid_scalar_size(operand.size))
    {
        // &global is an address constant, whereas a bare mop_v denotes the
        // global's contents. Keep that distinction when deriving load addresses.
        value.value = truncate_to_size(uint64(operand.a->g), operand.size);
        return true;
    }
    if (operand.t == mop_r && operand.size > 0)
    {
        const auto found = state.registers.find(RegisterKey{operand.r, operand.size});
        if (found == state.registers.end())
            return false;
        value = found->second;
        value.value = truncate_to_size(value.value, operand.size);
        return true;
    }
    if (operand.t == mop_d && operand.d != nullptr)
    {
        return evaluate_forward_instruction(state, operand.d, value, depth + 1);
    }
    return false;
}

ForwardEffect analyze_forward_effect(const mblock_t &block, const minsn_t &instruction,
                                     const ForwardState &state)
{
    ForwardEffect effect;
    effect.call = is_mcode_call(instruction.opcode);
    effect.definitions =
        block.build_def_list(instruction, MAY_ACCESS | INCLUDE_SPOILED_REGS | INCLUDE_DEAD_RETREGS);
    effect.writes_memory = !effect.definitions.mem.empty();

    if (instruction.modifies_d() && instruction.d.t == mop_r && instruction.d.size > 0)
    {
        effect.result_register = RegisterKey{
            instruction.d.r,
            instruction.d.size,
        };
        ConstantValue result;
        if (valid_scalar_size(instruction.d.size) &&
            evaluate_forward_instruction(state, &instruction, result, 0))
        {
            effect.result = result;
        }
    }

    if (instruction.opcode == m_stx && valid_scalar_size(instruction.l.size))
    {
        SlotAddress address;
        if (extract_slot_address(instruction.d, address) && stable_frame_base(address.base))
        {
            effect.stored_slot = SlotKey{
                address.base,
                address.offset,
                instruction.l.size,
            };
            ConstantValue stored;
            if (evaluate_forward_operand(state, &instruction, instruction.l, stored))
            {
                stored.value = truncate_to_size(stored.value, instruction.l.size);
                effect.stored_value = stored;
            }
        }
    }
    return effect;
}

void apply_forward_effect(ForwardState &state, const ForwardEffect &effect)
{
    // Unknown and ordinary calls are hard barriers. This deliberately does not
    // borrow regfinder facts from after a call: an incomplete prototype or call
    // model must reduce optimization, never manufacture a constant.
    if (effect.call)
    {
        state.registers.clear();
        state.slots.clear();
        state.slot_base.reset();
        return;
    }

    // Keep the abstract domain explicitly bounded. Scanning at most 256 exact
    // byte ranges per instruction is O(I) with a fixed constant and avoids the
    // previous unbounded backward searches.
    for (auto iterator = state.registers.begin(); iterator != state.registers.end();)
    {
        if (register_list_overlaps(effect.definitions.reg, iterator->first))
            iterator = state.registers.erase(iterator);
        else
            ++iterator;
    }
    if (effect.result_register)
        erase_register_range(state.registers, *effect.result_register);

    if (state.slot_base && slot_base_is_defined(effect.definitions.reg, *state.slot_base))
    {
        state.slots.clear();
        state.slot_base.reset();
    }

    if (effect.writes_memory)
    {
        if (!effect.stored_slot)
        {
            state.slots.clear();
            state.slot_base.reset();
        }
        else
        {
            if (state.slot_base && *state.slot_base != effect.stored_slot->base)
            {
                state.slots.clear();
                state.slot_base.reset();
            }
            erase_overlapping_slots(state.slots, *effect.stored_slot);
        }
    }

    if (effect.stored_slot && effect.stored_value)
    {
        state.slot_base = effect.stored_slot->base;
        state.slots[*effect.stored_slot] = *effect.stored_value;
    }
    if (effect.result_register && effect.result)
    {
        state.registers[*effect.result_register] = *effect.result;
        if (state.registers.size() > maximum_forward_register_constants)
            state.registers.clear();
    }
}

bool flatten_forward_operand(const ForwardState &state, minsn_t *current, mop_t &operand)
{
    if (operand.t == mop_n || operand.t == mop_a)
        return false;
    ConstantValue value;
    if (operand.size > 0 && operand.size <= 8 &&
        evaluate_forward_operand(state, current, operand, value, 0))
    {
        if (is_mcode_shift(current->opcode) && &operand == &current->r)
        {
            if (current->l.size <= 0)
                return false;
            const uint64 maximum = uint64(8 * current->l.size - 1);
            if (value.value > maximum)
                return false;
        }
        operand.make_number(truncate_to_size(value.value, operand.size), operand.size, current->ea);
        return true;
    }
    if (operand.t != mop_d || operand.d == nullptr)
        return false;
    minsn_t *inner = operand.d;
    bool changed = flatten_forward_operand(state, inner, inner->l);
    if (inner->r.t != mop_z)
        changed = flatten_forward_operand(state, inner, inner->r) || changed;
    return changed;
}

bool fold_instruction(minsn_t *instruction, const ForwardEffect &effect)
{
    const int size = instruction->d.size;
    if (!valid_scalar_size(size) || !effect.result || !effect.result_register ||
        instruction->d.t != mop_r || instruction->is_fpinsn() || instruction->opcode == m_mov ||
        instruction->opcode == m_ldc)
    {
        return false;
    }
    instruction->opcode = m_mov;
    instruction->clr_fpinsn();
    instruction->clr_assert();
    instruction->l.make_number(truncate_to_size(effect.result->value, size), size, instruction->ea);
    instruction->r.erase();
    return true;
}

int fold_constants(mba_t &mba, const EarlyHexRaysConfig &config)
{
    if (!mba_within_bounds(mba, config))
        return -1;
    int changes = 0;
    for (int index = 0; index < mba.qty; ++index)
    {
        mblock_t *block = mba.get_mblock(index);
        ForwardState state;
        bool dirty = false;
        for (minsn_t *instruction = block->head; instruction != nullptr;
             instruction = instruction->next)
        {
            const ForwardEffect effect = analyze_forward_effect(*block, *instruction, state);
            bool changed = false;
            if (!effect.call && !instruction->is_fpinsn())
            {
                changed = flatten_forward_operand(state, instruction, instruction->l);
                if (instruction->r.t != mop_z)
                {
                    changed =
                        flatten_forward_operand(state, instruction, instruction->r) || changed;
                }
                changed = fold_instruction(instruction, effect) || changed;
            }
            apply_forward_effect(state, effect);
            if (changed)
            {
                ++changes;
                dirty = true;
            }
        }
        if (dirty)
            block->mark_lists_dirty();
    }
    return changes;
}

} // namespace

struct EarlyHexRaysAnalysis::Impl final : microcode_filter_t
{
    const ssize_t owner_database = get_dbctx_id();
    EarlyHexRaysConfig config = load_early_hexrays_config();
    EarlyHexRaysStats statistics;
    bool installed = false;

    std::optional<bool> known_condition(const codegen_t &codegen) const
    {
        if (!config.condition_codegen || codegen.mba == nullptr || codegen.mb == nullptr ||
            codegen.mba->is_snippet() || !executable_code(codegen.insn.ea))
            return std::nullopt;
        const auto condition = x86_condition(codegen.insn.itype);
        if (!condition || condition->use == X86ConditionUse::branch ||
            (!mode32(codegen.insn) && !mode64(codegen.insn)) ||
            !x86_condition_prefix_supported(codegen.insn))
            return std::nullopt;
        const auto *owner = get_func(codegen.insn.ea);
        if (owner == nullptr || owner->start_ea != codegen.mba->entry_ea)
            return std::nullopt;
        const auto &destination = codegen.insn.Op1;
        if (condition->use == X86ConditionUse::set_byte)
        {
            if (get_dtype_size(destination.dtype) != 1 || !natad(codegen.insn) ||
                codegen.insn.segpref != 0 ||
                (destination.type != o_reg && destination.type != o_mem &&
                 destination.type != o_phrase && destination.type != o_displ))
                return std::nullopt;
        }
        else
        {
            const auto &source = codegen.insn.Op2;
            const size_t width = get_dtype_size(destination.dtype);
            const bool memory =
                source.type == o_phrase || source.type == o_displ || source.type == o_mem;
            if (destination.type != o_reg || (source.type != o_reg && !memory) ||
                (memory && (!natad(codegen.insn) || codegen.insn.segpref != 0)) ||
                (width != 2 && width != 4 && width != 8) || (width == 8 && !mode64(codegen.insn)) ||
                get_dtype_size(source.dtype) != width)
                return std::nullopt;
        }
        // Recompute from the current IDB on every generation. Persisted comments
        // and value facts are neither an authority nor a cache for this filter.
        const auto fact = analyze_x86_condition_before(codegen.insn, config.condition_scan_depth);
        for (const auto address : fact.support)
        {
            insn_t supporting;
            if (!executable_code(ea_t(address)) || decode_insn(&supporting, ea_t(address)) <= 0 ||
                !codegen.mba->range_contains(supporting.ea) ||
                !codegen.mba->range_contains(supporting.ea + supporting.size - 1) ||
                (supporting.auxpref & (aux_lock | aux_rep | aux_repne)) != 0)
                return std::nullopt;
        }
        return fact.value;
    }

    merror_t apply_condition(codegen_t &codegen, bool value)
    {
        // MERR_INSN requests standard generation. Do not leave a partial custom
        // operand load/store in the block when an SDK operation declines.
        struct Emission
        {
            mblock_t *block;
            minsn_t *before;
            bool committed = false;
            ~Emission()
            {
                if (committed)
                    return;
                auto *instruction = before != nullptr ? before->next : block->head;
                while (instruction != nullptr)
                {
                    auto *next = instruction->next;
                    block->remove_from_block(instruction);
                    delete instruction;
                    instruction = next;
                }
            }
        } emission{codegen.mb, codegen.mb->tail};
        const auto condition = x86_condition(codegen.insn.itype);
        if (!condition)
            return MERR_INSN;
        mop_t result;
        if (condition->use == X86ConditionUse::set_byte)
        {
            result.make_number(value ? 1 : 0, 1, codegen.insn.ea);
            if (!codegen.store_operand(0, result))
                return MERR_INSN;
            ++statistics.codegen_setcc;
        }
        else
        {
            const int width = int(get_dtype_size(codegen.insn.Op1.dtype));
            const bool memory = codegen.insn.Op2.type != o_reg;
            mreg_t input = mr_none;
            if (memory)
            {
                const int address_width = mode64(codegen.insn) ? 8 : 4;
                const mreg_t address = codegen.load_effective_address(1);
                if (address == mr_none)
                    return MERR_INSN;
                input = codegen.mba->alloc_kreg(size_t(width));
                if (input == mr_none)
                    return MERR_INSN;
                const type_t type = width == 2 ? BTF_UINT16 : width == 4 ? BTF_UINT32 : BTF_UINT64;
                tinfo_t return_type(type), pointee(type), pointer;
                pointee.set_const();
                pointee.set_volatile();
                if (!pointer.create_ptr(pointee))
                    return MERR_INSN;
                mcallargs_t arguments;
                arguments.resize(1);
                arguments[0].set_regarg(address, address_width, pointer);
                mop_t loaded;
                loaded.make_reg(input, width);
                const char *helper = width == 2   ? "__chernobog_read_u16"
                                     : width == 4 ? "__chernobog_read_u32"
                                                  : "__chernobog_read_u64";
                std::unique_ptr<minsn_t> read(codegen.mba->create_helper_call(
                    codegen.insn.ea, helper, &return_type, &arguments, &loaded));
                if (read == nullptr)
                    return MERR_INSN;
                minsn_t *call = read->find_call(true);
                if (call == nullptr || call->d.t != mop_f || call->d.f == nullptr)
                    return MERR_INSN;
                // Flat-memory contract: one little-endian read of WIDTH bytes; an
                // inaccessible source faults before any architectural destination
                // write. This intrinsic is not an ABI call, and spoils no registers.
                // Its observable read survives when false CMOV discards the result.
                call->d.f->flags &= ~(FCI_PURE | FCI_NOSIDE);
                call->d.f->flags |= FCI_FINAL | FCI_SPLOK;
                call->d.f->spoiled.clear();
                // The address is generally symbolic. Conservatively declare all
                // memory visible so a preceding possibly-aliased store stays live.
                call->d.f->visible_memory.set_all_values();
                call->set_mbarrier();
                read->set_mbarrier();
                codegen.mb->insert_into_block(read.release(), codegen.mb->tail);
                if (!value)
                    input = codegen.load_operand(0);
            }
            else
                input = codegen.load_operand(value ? 1 : 0);
            if (input == mr_none)
                return MERR_INSN;
            const mreg_t temporary = codegen.mba->alloc_kreg(size_t(width));
            if (temporary == mr_none)
                return MERR_INSN;
            mop_t source;
            source.make_reg(input, width);
            result.make_reg(temporary, width);
            codegen.emit(m_mov, &source, nullptr, &result);
            // Use the native operand writer, including architectural zero extension
            // for 32-bit destinations in 64-bit mode. Even a false CMOV writes its
            // old destination value at the instruction's width.
            if (!codegen.store_operand(0, result))
                return MERR_INSN;
            ++statistics.codegen_cmov;
            if (memory)
                ++statistics.codegen_cmov_memory;
        }
        emission.committed = true;
        return MERR_OK;
    }

    bool match(codegen_t &codegen) override
    {
        if (QuietMicrocode::is_active())
            return false;
        if (get_dbctx_id() == owner_database &&
            (matches_arm64e_primitive(codegen) ||
             indirect_branch_handler_t::is_projected_return(codegen)))
            return true;
        return get_dbctx_id() == owner_database && config.enabled && is_x86_database() &&
               (known_condition(codegen).has_value() ||
                (config.call_pop_codegen && is_return_instruction(codegen.insn) &&
                 resolve_early_return(codegen.insn.ea, config.gadget_scan_depth) != BADADDR));
    }

    merror_t apply(codegen_t &codegen) override
    {
        if (get_dbctx_id() != owner_database)
            return MERR_INSN;
        if (matches_arm64e_primitive(codegen))
            return emit_arm64e_primitive(codegen);
        if (indirect_branch_handler_t::is_projected_return(codegen))
        {
            // The standard generator treats a RET belonging to another IDB
            // function as an external block. Its proven shared-frame return
            // has the same IR form as a normal RET/RETAA/RETAB. Native bytes,
            // including authentication, remain intact.
            codegen.emit(m_ret, nullptr, nullptr, nullptr);
            return MERR_OK;
        }
        if (const auto condition = known_condition(codegen))
            return apply_condition(codegen, *condition);
        if (const auto stub = resolve_stack_stub_return(codegen.insn.ea))
        {
            if (codegen.mba == nullptr || codegen.mba->is_snippet())
                return MERR_INSN;
            for (const auto &[address, size] : stub->instructions)
                if (!codegen.mba->range_contains(ea_t(address)) ||
                    !codegen.mba->range_contains(ea_t(address + size - 1)))
                    return MERR_INSN;
            if (!codegen.mba->range_contains(ea_t(stub->handler)))
                return MERR_INSN;
            const mreg_t captured = codegen.mba->alloc_kreg(4);
            const mreg_t sp = reg2mreg(R_sp);
            if (captured == mr_none || sp == mr_none)
                return MERR_INSN;
            mop_t popped;
            popped.make_reg(captured, 4);
            codegen.emit(m_pop, nullptr, nullptr, &popped);
            if (stub->return_adjustment != 0)
            {
                // RET imm16 skips bytes without reading them. A second POP
                // would introduce an additional memory access and possible fault.
                mop_t stack, adjustment;
                stack.make_reg(sp, 4);
                adjustment.make_number(stub->return_adjustment, 4, codegen.insn.ea);
                codegen.emit(m_add, &stack, &adjustment, &stack);
            }
            codegen.emit(m_goto, 0, ea_t(stub->handler), 0, 0, 0);
            ++statistics.codegen_returns;
            return MERR_OK;
        }
        const auto summary =
            resolve_gadget_return_summary(codegen.insn.ea, config.gadget_scan_depth);
        if (!summary || codegen.mba == nullptr ||
            (summary->width_bits != 32 && summary->width_bits != 64))
            return MERR_INSN;
        const int width = int(summary->width_bits / 8);
        const mreg_t captured = codegen.mba->alloc_kreg(size_t(width));
        if (captured == mr_none)
            return MERR_INSN;
        // RET consumes one natural-width stack word before transferring control.
        // m_pop retains the standard generator's memory/SP semantics; only its
        // proven control target is substituted. Do not retype the decoded RET as
        // a JMP, which would suppress the POP and reuse unrelated operand fields.
        mop_t popped;
        popped.make_reg(captured, width);
        codegen.emit(m_pop, nullptr, nullptr, &popped);
        codegen.emit(m_goto, 0, ea_t(*summary->resumed_at), 0, 0, 0);
        ++statistics.codegen_returns;
        return MERR_OK;
    }

    bool install_filter()
    {
        if (installed)
            return true;
        installed = install_microcode_filter(this, true);
        return installed;
    }

    void uninstall_filter(bool dispatcher_available)
    {
        if (!installed)
            return;
        if (dispatcher_available && get_hexdsp() != nullptr)
            install_microcode_filter(this, false);
        installed = false;
    }

    template <class Flowchart> int flowchart(const Flowchart *input, bitset_t *reachable)
    {
        if (get_dbctx_id() != owner_database || !config.enabled || !config.call_pop_flowchart ||
            input == nullptr)
            return 0;
        bool bounded = false;
        Flowchart *mutable_flowchart = const_cast<Flowchart *>(input);
        const int changes = repair_flowchart(*mutable_flowchart, reachable, config, bounded);
        statistics.flowchart_edges += size_t(changes);
        if (bounded)
            ++statistics.bounded_skips;
        return changes;
    }

    int microcode(mba_t *mba)
    {
        if (get_dbctx_id() != owner_database || !config.enabled || mba == nullptr)
            return 0;
        if (!mba_within_bounds(*mba, config))
        {
            ++statistics.bounded_skips;
            return 0;
        }
        const int changes = config.generated_gotos ? convert_resolved_returns(*mba, config) : 0;
        statistics.generated_gotos += size_t(changes);
        if (config.condition_codegen && config.constant_folding)
            statistics.folded_instructions += size_t(simplify_stream_conditions(mba));
        if (config.constant_folding)
            statistics.folded_instructions +=
                size_t(mba_smt::simplify_generated(*mba, read_constant_memory));
        return changes;
    }

    int preoptimized(mba_t *mba)
    {
        if (get_dbctx_id() != owner_database || !config.enabled || mba == nullptr)
            return 0;
        if (!mba_within_bounds(*mba, config))
        {
            ++statistics.bounded_skips;
            return 0;
        }

        int total = 0;
        // Fold first so a proven store expression has one in-flight numeric
        // operand that can carry the character numform. Database-memory constants
        // require loaded, read-permitted, nonwritable bytes without known writes.
        // Exact stack-slot forwarding uses the separate in-flight store state.
        if (config.constant_folding)
        {
            const int changes = fold_constants(*mba, config);
            if (changes > 0)
            {
                statistics.folded_instructions += size_t(changes);
                total += changes;
            }
        }
        if (config.force_char_strings)
        {
            const int changes = force_character_strings(*mba, config);
            if (changes > 0)
            {
                statistics.character_operands += size_t(changes);
                total += changes;
            }
        }
        return total;
    }
};

EarlyHexRaysAnalysis::EarlyHexRaysAnalysis() : impl_(new Impl) {}

EarlyHexRaysAnalysis::~EarlyHexRaysAnalysis() { uninstall(get_hexdsp() != nullptr); }

bool EarlyHexRaysAnalysis::install() { return impl_ != nullptr && impl_->install_filter(); }

void EarlyHexRaysAnalysis::uninstall(bool dispatcher_available)
{
    if (impl_ != nullptr)
        impl_->uninstall_filter(dispatcher_available);
}

bool EarlyHexRaysAnalysis::enabled() const { return impl_ != nullptr && impl_->config.enabled; }

void EarlyHexRaysAnalysis::reset()
{
    if (impl_ != nullptr)
        impl_->statistics = EarlyHexRaysStats{};
}

int EarlyHexRaysAnalysis::on_flowchart(const qflow_chart_t *flowchart, bitset_t *reachable)
{
    return impl_ != nullptr ? impl_->flowchart(flowchart, reachable) : 0;
}

#if IDA_SDK_VERSION >= 940
int EarlyHexRaysAnalysis::on_flowchart(const qflow_chart_ea_t *flowchart, bitset_t *reachable)
{
    return impl_ != nullptr ? impl_->flowchart(flowchart, reachable) : 0;
}
#endif

int EarlyHexRaysAnalysis::on_microcode(mba_t *mba)
{
    return impl_ != nullptr ? impl_->microcode(mba) : 0;
}

int EarlyHexRaysAnalysis::on_preoptimized(mba_t *mba)
{
    return impl_ != nullptr ? impl_->preoptimized(mba) : 0;
}

namespace
{
bool frame_word_load(const insn_t &ins, int reg)
{
    return ins.itype == NN_mov && ins.Op1.type == o_reg && ins.Op1.reg == reg &&
           get_dtype_size(ins.Op1.dtype) == 8 && ins.Op2.type == o_displ &&
           get_dtype_size(ins.Op2.dtype) == 8 && natad(ins) && !ins.segpref &&
           x86_base_reg(ins, ins.Op2) == R_bp && x86_index_reg(ins, ins.Op2) == R_none &&
           sval_t(ins.Op2.addr) <= -8;
}

// Require adjacent word loads into RAX:RDX on the only returning path. Allow
// a stack check that branches over a single nonreturning failure call.
bool returns_frame_pair(ea_t entry)
{
    const func_t *fn = get_func(entry);
    if (!fn || fn->start_ea != entry || !(fn->flags & FUNC_FRAME) ||
        (fn->flags & (FUNC_LIB | FUNC_THUNK | FUNC_NORET)) || get_func_tail_qty(entry) ||
        fn->end_ea <= entry || fn->end_ea - entry > 2048)
        return false;
    bool pair = false;
    insn_t previous;
    size_t count = 0;
    for (ea_t ea = entry; ea < fn->end_ea;)
    {
        insn_t ins;
        if (++count > 256 || !is_code(get_flags(ea)) || !is_head(get_flags(ea)) ||
            decode_insn(&ins, ea) <= 0 || !ins.size || ins.size > fn->end_ea - ea)
            return false;
        ea += ins.size;
        if (ins.itype == NN_retn)
            return pair && ins.Op1.type == o_void && ea == fn->end_ea;
        if (pair && (ins.itype == NN_jz || ins.itype == NN_je) && ins.Op1.type == o_near)
        {
            insn_t failure;
            if (ea >= fn->end_ea || !is_code(get_flags(ea)) || !is_head(get_flags(ea)) ||
                decode_insn(&failure, ea) <= 0 || failure.itype != NN_call ||
                failure.Op1.type != o_near || ea + failure.size != ins.Op1.addr ||
                func_does_return(failure.Op1.addr))
                return false;
            ea = ins.Op1.addr;
            continue;
        }
        if (is_basic_block_end(ins, true) || is_call_insn(ins))
            return false;
        if (pair)
        {
            // No intervening writes to either result register, including
            // implicit or partial writes, are permitted in the epilogue.
            if (ins.itype == NN_leave || ins.itype == NN_nop)
                continue;
            if (ins.Op1.type != o_reg || get_dtype_size(ins.Op1.dtype) != 8 ||
                ins.Op1.reg > R_r15 || ins.Op1.reg == R_ax || ins.Op1.reg == R_dx ||
                (ins.itype != NN_mov && ins.itype != NN_sub && ins.itype != NN_pop &&
                 ins.itype != NN_add && ins.itype != NN_xor))
                return false;
        }
        else if (count > 1 && frame_word_load(previous, R_ax) && frame_word_load(ins, R_dx) &&
                 previous.Op2.addr + 8 == ins.Op2.addr)
            pair = true;
        previous = ins;
    }
    return false;
}
} // namespace

bool EarlyHexRaysAnalysis::recover_pair_return(mblock_t *block, tinfo_t *hint)
{
    if (!enabled() || get_dbctx_id() != impl_->owner_database || !is_x86_database() ||
        !inf_is_64bit() || inf_get_filetype() != f_ELF || !block || !block->mba || !block->tail ||
        !block->nextb || block->nextb->npred() != 1 || block->nextb->pred(0) != block->serial)
        return false;
    auto &tail = *block->tail;
    const mreg_t ax = reg2mreg(R_ax), dx = reg2mreg(R_dx);
    if (ax == mr_none || dx != ax + 8 || (hint && !hint->empty()))
        return false;
    if (!hint && (tail.opcode != m_mov || tail.d.t != mop_r || tail.d.r != ax || tail.d.size != 8 ||
                  tail.l.t != mop_d || tail.l.size != 8 || !tail.l.d))
        return false;
    auto &call = hint ? tail : *tail.l.d;
    if (call.opcode != m_call || call.l.t != mop_v || call.ea == BADADDR ||
        call.l.g == block->mba->entry_ea)
        return false;
    const auto spill = [&](const minsn_t *ins, mreg_t reg)
    {
        return ins && ins->opcode == m_mov && ins->l.t == mop_r && ins->l.r == reg &&
               ins->l.size == 8 && ins->d.t == mop_S && ins->d.size == 8 && ins->d.s &&
               ins->d.s->mba == block->mba;
    };
    const auto *first = block->nextb->head;
    if (!spill(first, ax) || !spill(first->next, dx) ||
        first->d.s->off + 8 != first->next->d.s->off)
        return false;

    insn_t native;
    if (decode_insn(&native, call.ea) <= 0 || native.itype != NN_call ||
        native.Op1.type != o_near || native.Op1.addr != call.l.g ||
        first->ea != call.ea + native.size)
        return false;

    tinfo_t type;
    if (is_userti(call.l.g) || is_userti(call.ea) || get_op_tinfo(&type, call.ea, 0))
        return false;
    if (hint)
    {
        // Decompiling the callee first can leave a scalar guess in the IDB.
        // Supply a local hint before that guess becomes a final call frame.
        func_type_data_t details;
        if (!is_type_guessed_by_hexrays(call.l.g) || !get_tinfo(&type, call.l.g) ||
            !type.get_func_details(&details) || details.get_cc() != CM_CC_FASTCALL ||
            (details.flags & ~FTI_ARGLOCS) || !details.rettype.is_integral() ||
            details.rettype.get_size() != 8 || !details.retloc.is_reg1() ||
            details.retloc.reg1() != R_ax || !returns_frame_pair(call.l.g))
            return false;
        details.flags &= ~FTI_ARGLOCS;
        details.retloc.set_badloc();
        details.rettype = tinfo_t(BTF_UINT128);
        if (!type.create_func(details))
            return false;
        *hint = type;
        return true;
    }

    if (call.d.t != mop_f || !call.d.f || call.d.size != 8)
        return false;
    auto &info = *call.d.f;
    if (info.flags != (FCI_PROP | FCI_DEAD) || info.cc != CM_CC_FASTCALL ||
        !info.return_type.is_integral() || info.return_type.get_size() != 8 ||
        !info.return_argloc.is_reg1() || info.return_argloc.reg1() != R_ax ||
        !info.retregs.empty() || !info.pass_regs.empty() || !info.spoiled.has_all(ax, 16) ||
        info.return_regs != mlist_t(ax, 8) || info.dead_regs != info.return_regs ||
        !returns_frame_pair(call.l.g))
        return false;

    // Keep the inferred arguments and call effects. The carrier represents
    // two machine words, not a claim about the original source-level type.
    info.return_type = tinfo_t(BTF_UINT128);
    info.return_argloc.set_reg2(R_ax, R_dx);
    info.return_regs.add(dx, 8);
    info.dead_regs.add(dx, 8);
    tail.d.size = tail.l.size = call.d.size = 16;
    block->mark_lists_dirty();
    return true;
}

const EarlyHexRaysStats &EarlyHexRaysAnalysis::stats() const
{
    static const EarlyHexRaysStats empty;
    return impl_ != nullptr ? impl_->statistics : empty;
}

} // namespace chernobog::ida_analysis
