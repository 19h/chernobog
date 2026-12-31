#include "instructions.hpp"
#include "database.hpp"
#include "../register_part.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <intel.hpp>
#include "../../common/warn_on.h"

namespace chernobog::trace::ida
{
namespace
{
// The processor module for ARM stores the condition of an instruction in its member `segpref`.
constexpr int always = 14;

ea_t next_of(const insn_t &instruction) { return instruction.ea + instruction.size; }

// The number of a register that is an operand, or -1.
int find_operand_register(const op_t &operand)
{
    if (operand.type == o_reg)
        return operand.reg;
    if (PH.id == PLFM_386 && operand.reg < 16)
    {
        if (operand.type == o_xmmreg)
            return R_xmm0 + operand.reg;
        if (operand.type == o_ymmreg)
            return R_ymm0 + operand.reg;
    }
    return -1;
}

bool is_memory(const op_t &operand)
{
    return operand.type == o_mem || operand.type == o_displ || operand.type == o_phrase;
}

std::optional<int> find_memory(const insn_t &instruction, size_t size, bool is_written)
{
    // These only compute an address.
    if (PH.id == PLFM_386 && instruction.itype == NN_lea)
        return std::nullopt;
    const uint32 features = instruction.get_canon_feature(PH);
    std::optional<int> found;
    for (int number = 0; number < UA_MAXOP && instruction.ops[number].type != o_void; ++number)
    {
        const op_t &operand = instruction.ops[number];
        if (!is_memory(operand))
            continue;
        const bool fits =
            is_written ? has_cf_chg(features, uint(number))
                       : has_cf_use(features, uint(number)) && !has_cf_chg(features, uint(number));
        if (found || !fits || get_dtype_size(operand.dtype) != size)
            return std::nullopt;
        found = number;
    }
    return found;
}
} // namespace

std::optional<insn_t> decode(ea_t address)
{
    insn_t instruction;
    if (address == BADADDR || !is_code(get_flags(address)) ||
        decode_insn(&instruction, address) <= 0)
        return std::nullopt;
    return instruction;
}

std::vector<ea_t> find_targets(const insn_t &instruction)
{
    std::vector<ea_t> targets;
    xrefblk_t reference;
    for (bool is_found = reference.first_from(instruction.ea, XREF_FAR); is_found;
         is_found = reference.next_from())
        if (reference.iscode)
            targets.push_back(reference.to);
    return targets;
}

bool goes_on(const insn_t &instruction)
{
    const flags64_t flags = get_flags(next_of(instruction));
    return is_code(flags) && is_flow(flags);
}

std::optional<ea_t> read_conditional_target(const insn_t &instruction)
{
    const uint16 type = instruction.itype;
    const bool is_conditional =
        PH.id == PLFM_386 ? insn_jcc(instruction)
        : PH.id == PLFM_ARM
            ? (type == ARM_b && (instruction.segpref & 15) < always) || type == ARM_cbz ||
                  type == ARM_cbnz || type == ARM_tbz || type == ARM_tbnz
            : PH.id == PLFM_RISCV && ((type >= RISCV_beq && type <= RISCV_bgeu) ||
                                      (type >= RISCV_beqz && type <= RISCV_bgtz));
    if (!is_conditional)
        return std::nullopt;
    for (const op_t &operand : instruction.ops)
        if (operand.type == o_near)
            return map_code_ea(instruction, operand);
    return std::nullopt;
}

std::optional<ConditionalJump> read_conditional_jump(const insn_t &instruction)
{
    if (is_call_insn(instruction) || !goes_on(instruction))
        return std::nullopt;
    const std::vector<ea_t> targets = find_targets(instruction);
    const ea_t next = next_of(instruction);
    if (targets.size() != 1 || targets.front() == next)
        return std::nullopt;
    return ConditionalJump{instruction.ea, targets.front(), next};
}

std::optional<ea_t> find_successor(const insn_t &instruction)
{
    const bool has_next = goes_on(instruction);
    ea_t successor = next_of(instruction);
    if (!is_call_insn(instruction))
    {
        const std::vector<ea_t> targets = find_targets(instruction);
        if (targets.size() != (has_next ? 0 : 1))
            return std::nullopt;
        if (!has_next)
            successor = targets.front();
    }
    else if (!has_next)
        return std::nullopt;
    func_t *function = get_func(instruction.ea);
    if (function == nullptr || !func_contains(function, successor))
        return std::nullopt;
    return successor;
}

bool is_predicated(const insn_t &instruction)
{
    return PH.id == PLFM_ARM && !inf_is_64bit() && (instruction.segpref & 15) != always;
}

bool is_conditional_move(const insn_t &instruction)
{
    const uint16 type = instruction.itype;
    if (PH.id == PLFM_386)
        return type >= NN_cmova && type <= NN_fcmovnu;
    if (PH.id == PLFM_ARM)
        return is_predicated(instruction) || (type >= ARM_csel && type <= ARM_cneg) ||
               type == ARM_fcsel;
    return false;
}

std::string name_register(int number, size_t size)
{
    return name_decompiler_register(reg2mreg(number), size);
}

std::string name_decompiler_register(int number, size_t size)
{
    const std::vector<rxt::Isa> isas = CurrentDatabase::instruction_sets();
    const int found = number < 0 ? -1 : mreg2reg(number, size);
    qstring name;
    if (found < 0 || isas.empty() || get_reg_name(&name, found, size) <= 0)
        return "";
    return name_first_bytes(isas.front(), name.c_str(), size);
}

bool sets_register(const insn_t &instruction, int number, size_t size)
{
    const uint32 features = instruction.get_canon_feature(PH);
    for (int at = 0; at < UA_MAXOP && instruction.ops[at].type != o_void; ++at)
    {
        const op_t &operand = instruction.ops[at];
        const int found = find_operand_register(operand);
        if (found < 0 || !has_cf_chg(features, uint(at)) || reg2mreg(found) != number)
            continue;
        // Only an element of a vector.
        if (PH.id == PLFM_ARM && operand.specflag3)
            continue;
        const size_t changed = get_dtype_size(operand.dtype);
        if (changed >= size ||
            (operand.type == o_reg && inf_is_64bit() && changed == 4 && size == 8))
            return true;
    }
    return false;
}

std::optional<int> find_written_memory(const insn_t &instruction, size_t size)
{
    return find_memory(instruction, size, true);
}

std::optional<int> find_read_memory(const insn_t &instruction, size_t size)
{
    return find_memory(instruction, size, false);
}
} // namespace chernobog::trace::ida
