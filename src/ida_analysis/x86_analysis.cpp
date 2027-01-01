#include "x86_analysis.hpp"
#include "x86_stream.hpp"
#include "native_classifier.hpp"
#include "../common/bounded_dataflow.h"
#include "../common/x86_string_memory.h"

#include "../common/warn_off.h"
#include <bytes.hpp>
#include <funcs.hpp>
#include <ida.hpp>
#include <idp.hpp>
#include <intel.hpp>
#include <range.hpp>
#include <segment.hpp>
#include <ua.hpp>
#include <xref.hpp>
#include "../common/warn_on.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <type_traits>
#include <vector>

namespace chernobog::ida_analysis
{

std::optional<uint64_t> decode_x86_push_immediate(const insn_t &instruction, unsigned mode_bits)
{
    if ((mode_bits != 32 && mode_bits != 64) || instruction.itype != NN_push ||
        instruction.Op1.type != o_imm || (instruction.size != 2 && instruction.size != 5))
        return std::nullopt;
    std::array<uint8_t, 5> bytes{};
    if (get_bytes(bytes.data(), instruction.size, instruction.ea) != instruction.size)
        return std::nullopt;
    return classifier::decode_push_immediate_bytes(bytes.data(), instruction.size, mode_bits,
                                                   instruction.Op1.value);
}

std::optional<uint16_t> decode_x86_near_return_adjustment(const insn_t &instruction)
{
    if (instruction.itype != NN_retn)
        return std::nullopt;
    if (instruction.Op1.type == o_void)
        return uint16_t{0};
    if (instruction.Op1.type != o_imm || instruction.size != 3 ||
        instruction.Op1.value > UINT16_MAX)
        return std::nullopt;
    std::array<uint8_t, 3> bytes{};
    if (get_bytes(bytes.data(), bytes.size(), instruction.ea) != bytes.size() || bytes[0] != 0xc2)
        return std::nullopt;
    const uint16_t encoded = uint16_t(bytes[1]) | (uint16_t(bytes[2]) << 8);
    if (instruction.Op1.value != encoded)
        return std::nullopt;
    return encoded;
}

std::optional<X86Condition> x86_condition(uint16_t type)
{
    using C = x86_abstract::Condition;
    using U = X86ConditionUse;
#define CONDITION(j, s, m, c)                                                                      \
    case j:                                                                                        \
        return X86Condition{C::c, U::branch};                                                      \
    case s:                                                                                        \
        return X86Condition{C::c, U::set_byte};                                                    \
    case m:                                                                                        \
        return X86Condition { C::c, U::conditional_move }
    switch (type)
    {
        CONDITION(NN_jo, NN_seto, NN_cmovo, overflow);
        CONDITION(NN_jno, NN_setno, NN_cmovno, not_overflow);
        CONDITION(NN_jb, NN_setb, NN_cmovb, below);
        CONDITION(NN_jnb, NN_setnb, NN_cmovnb, above_equal);
        CONDITION(NN_jz, NN_setz, NN_cmovz, equal);
        CONDITION(NN_jnz, NN_setnz, NN_cmovnz, not_equal);
        CONDITION(NN_jbe, NN_setbe, NN_cmovbe, below_equal);
        CONDITION(NN_ja, NN_seta, NN_cmova, above);
        CONDITION(NN_js, NN_sets, NN_cmovs, sign);
        CONDITION(NN_jns, NN_setns, NN_cmovns, not_sign);
        CONDITION(NN_jp, NN_setp, NN_cmovp, parity);
        CONDITION(NN_jnp, NN_setnp, NN_cmovnp, not_parity);
        CONDITION(NN_jl, NN_setl, NN_cmovl, less);
        CONDITION(NN_jnl, NN_setge, NN_cmovge, greater_equal);
        CONDITION(NN_jle, NN_setle, NN_cmovle, less_equal);
        CONDITION(NN_jnle, NN_setg, NN_cmovg, greater);
    case NN_jc:
    case NN_jnae:
        return X86Condition{C::below, U::branch};
    case NN_jae:
    case NN_jnc:
        return X86Condition{C::above_equal, U::branch};
    case NN_je:
        return X86Condition{C::equal, U::branch};
    case NN_jne:
        return X86Condition{C::not_equal, U::branch};
    case NN_jna:
        return X86Condition{C::below_equal, U::branch};
    case NN_jnbe:
        return X86Condition{C::above, U::branch};
    case NN_jpe:
        return X86Condition{C::parity, U::branch};
    case NN_jpo:
        return X86Condition{C::not_parity, U::branch};
    case NN_jnge:
        return X86Condition{C::less, U::branch};
    case NN_jge:
        return X86Condition{C::greater_equal, U::branch};
    case NN_jng:
        return X86Condition{C::less_equal, U::branch};
    case NN_jg:
        return X86Condition{C::greater, U::branch};
    case NN_setc:
    case NN_setnae:
        return X86Condition{C::below, U::set_byte};
    case NN_setae:
    case NN_setnc:
        return X86Condition{C::above_equal, U::set_byte};
    case NN_sete:
        return X86Condition{C::equal, U::set_byte};
    case NN_setne:
        return X86Condition{C::not_equal, U::set_byte};
    case NN_setna:
        return X86Condition{C::below_equal, U::set_byte};
    case NN_setnbe:
        return X86Condition{C::above, U::set_byte};
    case NN_setpe:
        return X86Condition{C::parity, U::set_byte};
    case NN_setpo:
        return X86Condition{C::not_parity, U::set_byte};
    case NN_setnge:
        return X86Condition{C::less, U::set_byte};
    case NN_setnl:
        return X86Condition{C::greater_equal, U::set_byte};
    case NN_setng:
        return X86Condition{C::less_equal, U::set_byte};
    case NN_setnle:
        return X86Condition{C::greater, U::set_byte};
    default:
        return std::nullopt;
    }
#undef CONDITION
}

namespace
{
using namespace x86_abstract;

using x86_stream::Slice;

Slice register_slice(const op_t &operand)
{
    if (operand.type != o_reg)
        return {};
    const size_t bytes = get_dtype_size(operand.dtype);
    if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8)
        return {};
    qstring name;
    if (get_reg_name(&name, operand.reg, bytes) <= 0)
        return {};
    static const char *const names[16][4] = {
        {"al", "ax", "eax", "rax"},      {"cl", "cx", "ecx", "rcx"},
        {"dl", "dx", "edx", "rdx"},      {"bl", "bx", "ebx", "rbx"},
        {"spl", "sp", "esp", "rsp"},     {"bpl", "bp", "ebp", "rbp"},
        {"sil", "si", "esi", "rsi"},     {"dil", "di", "edi", "rdi"},
        {"r8b", "r8w", "r8d", "r8"},     {"r9b", "r9w", "r9d", "r9"},
        {"r10b", "r10w", "r10d", "r10"}, {"r11b", "r11w", "r11d", "r11"},
        {"r12b", "r12w", "r12d", "r12"}, {"r13b", "r13w", "r13d", "r13"},
        {"r14b", "r14w", "r14d", "r14"}, {"r15b", "r15w", "r15d", "r15"},
    };
    for (int reg = 0; reg < 16; ++reg)
        for (unsigned part = 0; part < 4; ++part)
            if (name == names[reg][part])
                return {reg, 8u << part, 0};
    static const char *const high[4] = {"ah", "ch", "dh", "bh"};
    for (int reg = 0; reg < 4; ++reg)
        if (name == high[reg])
            return {reg, 8, 8};
    return {};
}

bool abstract_bswap16_fallthrough(const insn_t &insn)
{
    // The 16-bit result is undefined, while flags and normal fallthrough
    // survive. REX.B extends the opcode register field in long mode. Admit
    // only exact 66 [40|41] 0F C8+rd forms with REX.W clear, and require the
    // decoded register to agree with those bytes.
    if (insn.itype != NN_bswap || insn.Op1.type != o_reg || get_dtype_size(insn.Op1.dtype) != 2 ||
        (!mode32(insn) && !mode64(insn)) || get_byte(insn.ea) != 0x66)
        return false;
    const Slice target = register_slice(insn.Op1);
    if (target.reg < 0 || target.width != 16 || target.offset != 0)
        return false;
    if (insn.size == 3 && get_byte(insn.ea + 1) == 0x0f)
    {
        const uint8_t opcode = get_byte(insn.ea + 2);
        return (opcode & 0xf8) == 0xc8 && target.reg == int(opcode & 7);
    }
    if (insn.size == 4 && mode64(insn))
    {
        const uint8_t rex = get_byte(insn.ea + 1);
        const uint8_t opcode = get_byte(insn.ea + 3);
        return (rex == 0x40 || rex == 0x41) && get_byte(insn.ea + 2) == 0x0f &&
               (opcode & 0xf8) == 0xc8 && target.reg == int((opcode & 7) | ((rex & 1) << 3));
    }
    return false;
}

bool exact_near_register_jump(const insn_t &insn)
{
    if (insn.itype != NN_jmpni || insn.Op1.type != o_reg || (!mode32(insn) && !mode64(insn)))
        return false;
    const Slice target = register_slice(insn.Op1);
    const unsigned width = mode64(insn) ? 64 : 32;
    if (target.reg < 0 || target.width != width || target.offset != 0)
        return false;
    if (insn.size == 2 && get_byte(insn.ea) == 0xff)
    {
        const uint8_t modrm = get_byte(insn.ea + 1);
        return (modrm & 0xf8) == 0xe0 && target.reg == int(modrm & 7);
    }
    if (insn.size == 3 && mode64(insn))
    {
        const uint8_t rex = get_byte(insn.ea);
        const uint8_t modrm = get_byte(insn.ea + 2);
        // FF /4 fixes ModR/M.reg as an opcode extension. REX.R and REX.X
        // cannot select a register here; REX.B alone extends ModR/M.r/m.
        // The near jump already has a 64-bit target in long mode, so REX.W
        // does not change the transfer width.
        return rex >= 0x40 && rex <= 0x4f && get_byte(insn.ea + 1) == 0xff &&
               (modrm & 0xf8) == 0xe0 && target.reg == int((modrm & 7) | ((rex & 1) << 3));
    }
    return false;
}

bool exact_near_stack_jump(const insn_t &insn)
{
    if (insn.itype != NN_jmpni || (!mode32(insn) && !mode64(insn)) || !natad(insn) ||
        insn.segpref != 0 || get_dtype_size(insn.Op1.dtype) != (mode64(insn) ? 8 : 4))
        return false;
    if (insn.size == 3)
        return get_byte(insn.ea) == 0xff && get_byte(insn.ea + 1) == 0x24 &&
               get_byte(insn.ea + 2) == 0x24;
    if (insn.size == 4 && mode64(insn))
    {
        const uint8_t rex = get_byte(insn.ea);
        // REX.B would select R12, and REX.X would select an index instead
        // of the no-index SIB encoding. REX.W/R do not change this [RSP].
        return rex >= 0x40 && rex <= 0x4f && (rex & 3) == 0 && get_byte(insn.ea + 1) == 0xff &&
               get_byte(insn.ea + 2) == 0x24 && get_byte(insn.ea + 3) == 0x24;
    }
    return false;
}

std::optional<uint64_t> exact_near_direct_memory_jump(const insn_t &insn)
{
    if (insn.itype != NN_jmpni || insn.Op1.type != o_mem || (!mode32(insn) && !mode64(insn)) ||
        !natad(insn) || insn.segpref != 0 ||
        get_dtype_size(insn.Op1.dtype) != (mode64(insn) ? 8 : 4) || insn.size != 6)
        return std::nullopt;
    std::array<uint8_t, 6> bytes{};
    if (get_bytes(bytes.data(), bytes.size(), insn.ea) != bytes.size() || bytes[0] != 0xff ||
        bytes[1] != 0x25)
        return std::nullopt;
    const uint32_t displacement = uint32_t(bytes[2]) | (uint32_t(bytes[3]) << 8) |
                                  (uint32_t(bytes[4]) << 16) | (uint32_t(bytes[5]) << 24);
    const uint64_t address = mode64(insn)
                                 ? uint64_t(insn.ea + 6) + uint64_t(int64_t(int32_t(displacement)))
                                 : uint64_t(displacement);
    return insn.Op1.addr == address ? std::optional<uint64_t>{address} : std::nullopt;
}

bool exact_status_ah_encoding(const insn_t &insn)
{
    return (insn.itype == NN_lahf || insn.itype == NN_sahf) && insn.size == 1 &&
           (mode32(insn) || mode64(insn)) &&
           get_byte(insn.ea) == (insn.itype == NN_lahf ? 0x9f : 0x9e);
}

std::optional<std::pair<unsigned, bool>> accumulator_extension(uint16_t type)
{
    switch (type)
    {
    case NN_cbw:
        return {{8, false}};
    case NN_cwde:
        return {{16, false}};
    case NN_cdqe:
        return {{32, false}};
    case NN_cwd:
        return {{16, true}};
    case NN_cdq:
        return {{32, true}};
    case NN_cqo:
        return {{64, true}};
    default:
        return std::nullopt;
    }
}

bool exact_accumulator_extension_encoding(const insn_t &insn)
{
    const auto extension = accumulator_extension(insn.itype);
    if (!extension || (!mode32(insn) && !mode64(insn)))
        return false;
    const auto [bits, high] = *extension;
    const uint8_t opcode = high ? 0x99 : 0x98;
    const unsigned output_bits = high ? bits : bits * 2;
    if (output_bits == 16)
        return insn.size == 2 && get_byte(insn.ea) == 0x66 && get_byte(insn.ea + 1) == opcode;
    if (output_bits == 32)
        return insn.size == 1 && get_byte(insn.ea) == opcode;
    return mode64(insn) && insn.size == 2 && get_byte(insn.ea) == 0x48 &&
           get_byte(insn.ea + 1) == opcode;
}

struct MultiplyEncoding
{
    unsigned bits = 0;
    bool full = false, is_signed = false;
    unsigned source_index = 0;
    std::optional<uint64_t> immediate;
};

std::optional<MultiplyEncoding> multiply_encoding(const insn_t &insn)
{
    if ((insn.itype != NN_mul && insn.itype != NN_imul) || (!mode32(insn) && !mode64(insn)) ||
        insn.size > 15 || !insn.size || (insn.auxpref & aux_lock))
        return std::nullopt;
    std::array<uint8_t, 15> bytes{};
    if (get_bytes(bytes.data(), insn.size, insn.ea) != insn.size)
        return std::nullopt;
    size_t cursor = 0;
    const bool word = bytes[cursor] == 0x66;
    if (word)
        ++cursor;
    uint8_t rex = 0;
    if (cursor < insn.size && mode64(insn) && bytes[cursor] >= 0x40 && bytes[cursor] <= 0x4f)
        rex = bytes[cursor++];
    if (cursor + 1 >= insn.size)
        return std::nullopt;
    const uint8_t opcode = bytes[cursor++];
    const unsigned width = opcode == 0xf6 ? 8 : (rex & 8) ? 64 : word ? 16 : 32;
    const auto rm = [](const op_t &op)
    { return op.type == o_reg || op.type == o_mem || op.type == o_displ || op.type == o_phrase; };
    if (unsigned(get_dtype_size(insn.Op1.dtype) * 8) != width)
        return std::nullopt;
    MultiplyEncoding encoding{width, false, insn.itype == NN_imul, 0, std::nullopt};
    if (opcode == 0xf6 || opcode == 0xf7)
    {
        const unsigned extension = (bytes[cursor] >> 3) & 7;
        if (extension != (encoding.is_signed ? 5u : 4u) || insn.Op3.type != o_void)
            return std::nullopt;
        if (insn.Op2.type == o_void)
        {
            if (!rm(insn.Op1))
                return std::nullopt;
        }
        else
        {
            // IDA 9.4 exposes the implicit low accumulator as Op1 and the
            // encoded register/memory source as Op2 for the full-product form.
            const Slice accumulator = register_slice(insn.Op1);
            if (accumulator.reg != 0 || accumulator.offset != 0 || accumulator.width != width ||
                !rm(insn.Op2) || unsigned(get_dtype_size(insn.Op2.dtype) * 8) != width)
                return std::nullopt;
            encoding.source_index = 1;
        }
        encoding.full = true;
        return encoding;
    }
    if (!encoding.is_signed || insn.Op1.type != o_reg || width == 8)
        return std::nullopt;
    if (opcode == 0x0f && bytes[cursor++] == 0xaf)
    {
        if (cursor >= insn.size || !rm(insn.Op2) || insn.Op3.type != o_void ||
            unsigned(get_dtype_size(insn.Op2.dtype) * 8) != width)
            return std::nullopt;
        return encoding;
    }
    if (opcode != 0x69 && opcode != 0x6b)
        return std::nullopt;
    const op_t *immediate = nullptr;
    if (rm(insn.Op2) && insn.Op3.type == o_imm &&
        unsigned(get_dtype_size(insn.Op2.dtype) * 8) == width)
    {
        encoding.source_index = 1;
        immediate = &insn.Op3;
    }
    else if (insn.Op2.type == o_imm && insn.Op3.type == o_void)
    {
        // A decoder may print the aliased three-operand form as reg, imm.
        // Its encoded source must actually be that same destination register.
        const uint8_t modrm = bytes[cursor];
        if ((modrm & 0xc0) != 0xc0 ||
            (((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0)) != ((modrm & 7) | ((rex & 1) ? 8 : 0)))
            return std::nullopt;
        immediate = &insn.Op2;
    }
    else
        return std::nullopt;
    const unsigned immediate_bits = opcode == 0x6b ? 8 : width == 16 ? 16 : 32;
    const size_t immediate_bytes = immediate_bits / 8;
    if (insn.size < cursor + 1 + immediate_bytes)
        return std::nullopt;
    uint64_t value = 0;
    for (size_t i = 0; i < immediate_bytes; ++i)
        value |= uint64_t(bytes[insn.size - immediate_bytes + i]) << (8 * i);
    if ((immediate->value & mask(immediate_bits)) != value)
        return std::nullopt;
    if (value & (uint64_t{1} << (immediate_bits - 1)))
        value |= ~mask(immediate_bits);
    encoding.immediate = value & mask(width);
    return encoding;
}

Operation operation(uint16_t type)
{
    switch (type)
    {
    case NN_add:
        return Operation::add;
    case NN_adc:
        return Operation::adc;
    case NN_sub:
        return Operation::sub;
    case NN_sbb:
        return Operation::sbb;
    case NN_cmp:
        return Operation::compare;
    case NN_inc:
        return Operation::increment;
    case NN_dec:
        return Operation::decrement;
    case NN_neg:
        return Operation::negate;
    case NN_and:
        return Operation::bit_and;
    case NN_or:
        return Operation::bit_or;
    case NN_xor:
        return Operation::bit_xor;
    case NN_test:
        return Operation::test;
    case NN_not:
        return Operation::bit_not;
    case NN_shl:
    case NN_sal:
        return Operation::shift_left;
    case NN_shr:
        return Operation::shift_right;
    case NN_sar:
        return Operation::arithmetic_right;
    case NN_rol:
        return Operation::rotate_left;
    case NN_ror:
        return Operation::rotate_right;
    case NN_rcl:
        return Operation::carry_left;
    case NN_rcr:
        return Operation::carry_right;
    case NN_clc:
        return Operation::clear_carry;
    case NN_stc:
        return Operation::set_carry;
    case NN_cmc:
        return Operation::complement_carry;
    default:
        return Operation::unknown;
    }
}

struct State
{
    Flags flags;
    std::optional<bool> direction;
    std::array<Word, 16> regs{};
    // Only words established by this single-entry replay are retained. No
    // initial stack memory or absolute stack address is assumed known.
    std::vector<Word> stack;
    // Only bytes written within this replay are retained. Initial image bytes
    // in writable segments never enter this map.
    std::map<uint64_t, uint8_t> memory;

    void join(const State &other)
    {
        flags.join(other.flags);
        if (direction != other.direction)
            direction.reset();
        for (size_t i = 0; i < regs.size(); ++i)
            regs[i].join(other.regs[i]);
        // Both vectors describe a suffix above otherwise unknown stack bytes.
        const size_t count = std::min(stack.size(), other.stack.size());
        std::vector<Word> suffix(count);
        for (size_t i = 0; i < count; ++i)
        {
            suffix[i] = stack[stack.size() - count + i];
            suffix[i].join(other.stack[other.stack.size() - count + i]);
        }
        stack = std::move(suffix);
        for (auto it = memory.begin(); it != memory.end();)
        {
            const auto peer = other.memory.find(it->first);
            if (peer == other.memory.end() || it->second != peer->second)
                it = memory.erase(it);
            else
                ++it;
        }
    }

    bool operator==(const State &other) const
    {
        if (direction != other.direction || flags.known != other.flags.known ||
            flags.value != other.flags.value || stack.size() != other.stack.size() ||
            memory.size() != other.memory.size())
            return false;
        for (size_t i = 0; i < stack.size(); ++i)
            if (stack[i].known != other.stack[i].known || stack[i].value != other.stack[i].value)
                return false;
        for (size_t i = 0; i < regs.size(); ++i)
            if (regs[i].known != other.regs[i].known || regs[i].value != other.regs[i].value)
                return false;
        return memory == other.memory;
    }

    static bool stack_top(const insn_t &insn, const op_t &operand)
    {
        return natad(insn) && insn.segpref == 0 &&
               (operand.type == o_phrase || (operand.type == o_displ && operand.addr == 0)) &&
               get_dtype_size(operand.dtype) == (mode64(insn) ? 8 : 4) &&
               x86_base_reg(insn, operand) == R_sp && x86_index_reg(insn, operand) == R_none;
    }

    void adjust_sp(int64_t delta, bool is64)
    {
        const unsigned bits = is64 ? 64 : 32;
        auto value = regs[4].read(bits, 0);
        if (value)
            *value = (*value + uint64_t(delta)) & mask(bits);
        regs[4].write(bits, 0, value, is64);
    }

    std::optional<uint64_t> read(const op_t &operand, unsigned target_width = 0) const
    {
        if (operand.type == o_imm)
        {
            uint64_t value = operand.value;
            const unsigned bits = unsigned(get_dtype_size(operand.dtype) * 8);
            if (valid_width(bits) && bits < target_width)
            {
                value &= mask(bits);
                if (value & (uint64_t{1} << (bits - 1)))
                    value |= ~mask(bits);
            }
            return value;
        }
        const Slice s = register_slice(operand);
        return s.reg < 0 ? std::nullopt : regs[size_t(s.reg)].read(s.width, s.offset);
    }

    std::optional<uint64_t> read_stack_top(unsigned bits) const
    {
        return stack.empty() ? std::nullopt : stack.back().read(bits);
    }

    std::optional<uint64_t> memory_address(const insn_t &insn, const op_t &operand) const
    {
        if (!natad(insn) || insn.segpref != 0 ||
            (operand.type != o_mem && operand.type != o_displ && operand.type != o_phrase))
            return std::nullopt;
        const unsigned bits = mode64(insn) ? 64 : mode32(insn) ? 32 : 0;
        if (!bits)
            return std::nullopt;
        if (operand.type == o_mem && !operand.hasSIB)
            return operand.addr & mask(bits);
        uint64_t address = operand.type == o_phrase ? 0 : operand.addr;
        for (const auto &part : {std::make_pair(x86_base_reg(insn, operand), 0),
                                 std::make_pair(x86_index_reg(insn, operand), x86_scale(operand))})
        {
            if (part.first == R_none)
                continue;
            if (part.second < 0 || part.second > 3)
                return std::nullopt;
            op_t reg;
            reg.type = o_reg;
            reg.reg = uint16_t(part.first);
            reg.dtype = bits == 64 ? dt_qword : dt_dword;
            const auto value = read(reg);
            if (!value)
                return std::nullopt;
            address += *value << unsigned(part.second);
        }
        return address & mask(bits);
    }

    static std::optional<uint64_t> repeated_address(uint64_t start, uint64_t iteration,
                                                    unsigned element_bytes, bool reverse,
                                                    unsigned address_bits)
    {
        if ((address_bits != 32 && address_bits != 64) || start > mask(address_bits) ||
            (element_bytes != 1 && element_bytes != 2 && element_bytes != 4 &&
             element_bytes != 8) ||
            iteration > mask(address_bits) / element_bytes)
            return std::nullopt;
        const uint64_t distance = iteration * element_bytes;
        if (reverse)
            return start >= distance ? std::optional<uint64_t>{start - distance} : std::nullopt;
        return start <= mask(address_bits) - distance ? std::optional<uint64_t>{start + distance}
                                                      : std::nullopt;
    }

    static bool readable_range(uint64_t address, size_t bytes, unsigned address_bits)
    {
        if ((bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8) ||
            (address_bits != 32 && address_bits != 64) || address > BADADDR - bytes ||
            (address_bits == 32 && address > UINT32_MAX - (bytes - 1)))
            return false;
        const auto *segment = getseg(ea_t(address));
        return segment && getseg(ea_t(address + bytes - 1)) == segment &&
               segment->type != SEG_XTRN && (segment->perm & SEGPERM_READ);
    }

    static bool writable_range(uint64_t address, size_t bytes, unsigned address_bits)
    {
        if (!readable_range(address, bytes, address_bits))
            return false;
        return (getseg(ea_t(address))->perm & SEGPERM_WRITE) != 0;
    }

    static bool writable_word(uint64_t address, unsigned bits)
    {
        return (bits == 32 || bits == 64) && writable_range(address, bits / 8, bits);
    }

    std::optional<uint64_t> read_memory(uint64_t address, unsigned bits) const
    {
        if (!valid_width(bits) || address > BADADDR - bits / 8)
            return std::nullopt;
        uint64_t value = 0;
        for (unsigned i = 0; i < bits / 8; ++i)
        {
            const auto found = memory.find(address + i);
            if (found == memory.end())
                return std::nullopt;
            value |= uint64_t(found->second) << (i * 8);
        }
        return value;
    }

    void invalidate_memory(std::optional<uint64_t> address, size_t bytes)
    {
        if (!address || bytes == 0 || *address > BADADDR - bytes)
        {
            memory.clear();
            return;
        }
        auto it = memory.lower_bound(*address);
        while (it != memory.end() && it->first < *address + bytes)
            it = memory.erase(it);
    }

    void store_memory(uint64_t address, unsigned bits, uint64_t value)
    {
        for (unsigned i = 0; i < bits / 8; ++i)
        {
            if (memory.size() == 128 && !memory.count(address + i))
                memory.erase(memory.begin());
            memory[address + i] = uint8_t(value >> (8 * i));
        }
    }

    void write(const op_t &operand, std::optional<uint64_t> value, bool mode64)
    {
        const Slice s = register_slice(operand);
        if (s.reg >= 0)
        {
            if (s.reg == 4)
                stack.clear();
            regs[size_t(s.reg)].write(s.width, s.offset, value, mode64);
        }
    }

    void finish_unconditional_repeat(const insn_t &insn, bool is64)
    {
        if (!(insn.auxpref & (aux_rep | aux_repne)))
            return;
        regs[1] = {};
        // REP MOVS, STOS and LODS terminate only when the address-size count
        // reaches zero on normal completion. REPNE and non-natural address
        // sizes remain unknown in this state model.
        if ((insn.auxpref & aux_rep) && !(insn.auxpref & aux_repne) && natad(insn))
            regs[1].write(is64 ? 64 : 32, 0, 0, is64);
    }

    void step(const insn_t &insn)
    {
        const bool is64 = mode64(insn);
        const unsigned width = unsigned(get_dtype_size(insn.Op1.dtype) * 8);
        const unsigned word_bits = is64 ? 64 : 32;
        if (insn.itype == NN_rdtsc)
        {
            // RDTSC has nondeterministic EDX:EAX data but preserves status
            // flags and all unrelated architectural registers and memory.
            if ((!is64 && !mode32(insn)) || insn.size != 2 || get_byte(insn.ea) != 0x0f ||
                get_byte(insn.ea + 1) != 0x31 || insn.Op1.type != o_void || insn.Op2.type != o_void)
            {
                *this = {};
                return;
            }
            regs[0].write(32, 0, std::nullopt, is64);
            regs[2].write(32, 0, std::nullopt, is64);
            return;
        }
        if (insn.itype == NN_shld || insn.itype == NN_shrd)
        {
            const Slice destination = register_slice(insn.Op1);
            const Slice source = register_slice(insn.Op2);
            const Slice count_register = register_slice(insn.Op3);
            const bool memory_destination =
                insn.Op1.type == o_mem || insn.Op1.type == o_displ || insn.Op1.type == o_phrase;
            if ((!is64 && !mode32(insn)) || (width != 16 && width != 32 && width != 64) ||
                (width == 64 && !is64) || (insn.auxpref & (aux_lock | aux_rep | aux_repne)) ||
                (destination.reg < 0 && !memory_destination) ||
                (destination.reg >= 0 && (destination.width != width || destination.offset != 0)) ||
                source.reg < 0 || source.width != width || source.offset != 0 ||
                (insn.Op3.type != o_imm &&
                 (insn.Op3.type != o_reg || count_register.reg != 1 || count_register.width != 8 ||
                  count_register.offset != 0)))
            {
                *this = {};
                return;
            }
            const std::optional<uint64_t> count =
                insn.Op3.type == o_imm ? std::optional<uint64_t>{insn.Op3.value} : regs[1].read(8);
            // A zero masked count leaves the destination and all flags intact.
            if (count && (*count & (width == 64 ? 63 : 31)) == 0)
                return;
            const Word old_source{regs[size_t(source.reg)].known & mask(width),
                                  regs[size_t(source.reg)].value & mask(width)};
            Word old_destination;
            std::optional<uint64_t> address;
            if (destination.reg >= 0)
            {
                old_destination = regs[size_t(destination.reg)];
                old_destination.known &= mask(width);
                old_destination.value &= mask(width);
            }
            else
            {
                address = memory_address(insn, insn.Op1);
                const auto value = address && writable_range(*address, width / 8, word_bits)
                                       ? read_memory(*address, width)
                                   : stack_top(insn, insn.Op1) ? read_stack_top(width)
                                                               : std::nullopt;
                if (value)
                    old_destination = Word{mask(width), *value};
            }
            const Word result = double_shift(insn.itype == NN_shld, width, old_destination,
                                             old_source, count, flags);
            if (destination.reg >= 0)
            {
                Word written = regs[size_t(destination.reg)];
                written.write_partial(width, 0, result, is64);
                if (!count)
                    written.join(regs[size_t(destination.reg)]);
                regs[size_t(destination.reg)] = written;
                if (destination.reg == 4)
                    stack.clear();
            }
            else
            {
                stack.clear();
                invalidate_memory(address, width / 8);
                const auto value = result.read(width);
                if (address && value && writable_range(*address, width / 8, word_bits))
                    store_memory(*address, width, *value);
            }
            return;
        }
        if (insn.itype == NN_xadd)
        {
            const Slice destination = register_slice(insn.Op1);
            const Slice source = register_slice(insn.Op2);
            const bool memory_destination =
                insn.Op1.type == o_mem || insn.Op1.type == o_displ || insn.Op1.type == o_phrase;
            if ((!is64 && !mode32(insn)) || !valid_width(width) || (width == 64 && !is64) ||
                (insn.auxpref & (aux_rep | aux_repne)) ||
                ((insn.auxpref & aux_lock) && !memory_destination) ||
                (destination.reg < 0 && !memory_destination) ||
                (destination.reg >= 0 && destination.width != width) || source.reg < 0 ||
                source.width != width)
            {
                *this = {};
                return;
            }
            // The source write may change a register used by the destination's
            // address. Capture the address and both input slices first.
            const std::optional<uint64_t> address =
                memory_destination ? memory_address(insn, insn.Op1) : std::nullopt;
            Word old_destination;
            if (destination.reg >= 0)
            {
                const Word input = regs[size_t(destination.reg)];
                old_destination.known = (input.known >> destination.offset) & mask(width);
                old_destination.value = (input.value >> destination.offset) & old_destination.known;
            }
            else
            {
                auto input = address && writable_range(*address, width / 8, word_bits)
                                 ? read_memory(*address, width)
                                 : std::nullopt;
                if (!input && stack_top(insn, insn.Op1))
                    input = read_stack_top(width);
                if (input)
                    old_destination = Word{mask(width), *input};
            }
            const Word source_register = regs[size_t(source.reg)];
            const Word old_source{(source_register.known >> source.offset) & mask(width),
                                  (source_register.value >> source.offset) & mask(width)};
            const auto sum = transfer(Operation::add, width, old_destination.read(width),
                                      old_source.read(width), false, flags);
            if (source.reg == 4 || destination.reg == 4 || memory_destination)
                stack.clear();
            regs[size_t(source.reg)].write_partial(width, source.offset, old_destination, is64);
            if (destination.reg >= 0)
                regs[size_t(destination.reg)].write(width, destination.offset, sum, is64);
            else
            {
                invalidate_memory(address, width / 8);
                if (address && sum && writable_range(*address, width / 8, word_bits))
                    store_memory(*address, width, *sum);
            }
            return;
        }
        if (insn.itype == NN_bt || insn.itype == NN_btc || insn.itype == NN_btr ||
            insn.itype == NN_bts)
        {
            const BitAction action = insn.itype == NN_btc   ? BitAction::complement
                                     : insn.itype == NN_btr ? BitAction::reset
                                     : insn.itype == NN_bts ? BitAction::set
                                                            : BitAction::test;
            const bool modifies = action != BitAction::test;
            const Slice base = register_slice(insn.Op1);
            const Slice bit_register = register_slice(insn.Op2);
            const bool memory_base =
                insn.Op1.type == o_mem || insn.Op1.type == o_displ || insn.Op1.type == o_phrase;
            const bool immediate = insn.Op2.type == o_imm;
            if ((!is64 && !mode32(insn)) || (width != 16 && width != 32 && width != 64) ||
                (width == 64 && !is64) || (insn.auxpref & (aux_rep | aux_repne)) ||
                ((insn.auxpref & aux_lock) && (!modifies || !memory_base)) ||
                (base.reg < 0 && !memory_base) ||
                (base.reg >= 0 && (base.width != width || base.offset != 0)) ||
                (!immediate &&
                 (bit_register.reg < 0 || bit_register.width != width || bit_register.offset != 0)))
            {
                *this = {};
                return;
            }
            const std::optional<uint64_t> offset = immediate
                                                       ? std::optional<uint64_t>{insn.Op2.value}
                                                       : regs[size_t(bit_register.reg)].read(width);
            if (base.reg >= 0)
            {
                Word old = regs[size_t(base.reg)];
                old.known &= mask(width);
                old.value &= old.known;
                const Word result = bit_test_register(action, width, old, offset, flags);
                if (modifies)
                {
                    regs[size_t(base.reg)].write_partial(width, 0, result, is64);
                    if (base.reg == 4)
                        stack.clear();
                }
                return;
            }
            flags.forget(CF | OF | SF | AF | PF);
            std::optional<uint64_t> word_address, byte_address, old_byte;
            unsigned bit = 0;
            if (offset)
            {
                bit = unsigned(*offset & (width - 1));
                const auto address = memory_address(insn, insn.Op1);
                const auto delta = bit_string_word_delta(width, *offset, immediate);
                if (address && delta)
                    word_address = (*address + *delta) & mask(word_bits);
                if (word_address && readable_range(*word_address, width / 8, word_bits))
                {
                    byte_address = *word_address + bit / 8;
                    old_byte = read_memory(*byte_address, 8);
                    if (old_byte)
                        flags.set(CF, ((*old_byte >> (bit & 7)) & 1) != 0);
                }
            }
            if (modifies)
            {
                stack.clear();
                invalidate_memory(byte_address, 1);
                if (byte_address && old_byte && word_address &&
                    writable_range(*word_address, width / 8, word_bits))
                {
                    const uint64_t selected = uint64_t{1} << (bit & 7);
                    const uint64_t updated = action == BitAction::set     ? *old_byte | selected
                                             : action == BitAction::reset ? *old_byte & ~selected
                                                                          : *old_byte ^ selected;
                    store_memory(*byte_address, 8, updated);
                }
            }
            return;
        }
        if (insn.itype == NN_bsf || insn.itype == NN_bsr)
        {
            const Slice destination = register_slice(insn.Op1);
            const Slice source = register_slice(insn.Op2);
            const bool memory_source =
                insn.Op2.type == o_mem || insn.Op2.type == o_displ || insn.Op2.type == o_phrase;
            if ((!is64 && !mode32(insn)) || (width != 16 && width != 32 && width != 64) ||
                (width == 64 && !is64) || (insn.auxpref & (aux_lock | aux_rep | aux_repne)) ||
                destination.reg < 0 || destination.width != width || destination.offset != 0 ||
                (source.reg < 0 && !memory_source) ||
                (source.reg >= 0 && (source.width != width || source.offset != 0)) ||
                get_dtype_size(insn.Op2.dtype) * 8 != width)
            {
                *this = {};
                return;
            }
            Word input;
            if (source.reg >= 0)
            {
                input = regs[size_t(source.reg)];
                input.known &= mask(width);
                input.value &= input.known;
            }
            else
            {
                const auto address = memory_address(insn, insn.Op2);
                auto value = address && readable_range(*address, width / 8, word_bits)
                                 ? read_memory(*address, width)
                             : stack_top(insn, insn.Op2) ? read_stack_top(width)
                                                         : std::nullopt;
                if (value)
                    input = Word{mask(width), *value};
            }
            const BitScanResult result = bit_scan(insn.itype == NN_bsr, width, input, flags);
            if (destination.reg == 4)
                stack.clear();
            if (!result.nonzero_guaranteed)
                regs[size_t(destination.reg)] = {};
            else
                regs[size_t(destination.reg)].write_partial(width, 0, result.destination, is64);
            return;
        }
        if ((insn.itype == NN_movs || insn.itype == NN_stos) && (is64 || mode32(insn)) &&
            valid_width(width) && natad(insn) && insn.segpref == 0 && (insn.auxpref & aux_rep) &&
            !(insn.auxpref & (aux_repne | aux_lock)))
        {
            const bool move = insn.itype == NN_movs;
            const Slice accumulator = register_slice(insn.Op2);
            const bool matched_source =
                move
                    ? insn.Op2.type == o_phrase && x86_base_reg(insn, insn.Op2) == R_si &&
                          x86_index_reg(insn, insn.Op2) == R_none
                    : accumulator.reg == 0 && accumulator.offset == 0 && accumulator.width == width;
            const bool matched = insn.Op1.type == o_phrase &&
                                 x86_base_reg(insn, insn.Op1) == R_di &&
                                 x86_index_reg(insn, insn.Op1) == R_none && matched_source &&
                                 get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
            const auto counts = matched ? repeat_counts(regs[1], word_bits) : std::nullopt;
            const bool zero = counts && counts->size == 1 && counts->values[0] == 0;
            // Only long mode supplies matching zero DS/ES bases. Count zero
            // performs no access and is also independent of i386 segments.
            if (counts && (is64 || zero))
            {
                const StringRepeat repeat{word_bits,
                                          width / 8,
                                          move,
                                          memory_address(insn, insn.Op1),
                                          move ? memory_address(insn, insn.Op2) : std::nullopt,
                                          move ? std::nullopt : read(insn.Op2),
                                          direction};
                if (repeat_string_memory(
                        memory, regs[1], repeat, [word_bits](uint64_t a, unsigned n)
                        { return readable_range(a, n, word_bits); },
                        [word_bits](uint64_t a, unsigned n)
                        { return writable_range(a, n, word_bits); }))
                {
                    if (!zero)
                    {
                        stack.clear();
                        if (move)
                            regs[6] = repeat_index(regs[1], repeat.source, word_bits,
                                                   repeat.element_bytes, repeat.reverse);
                        regs[7] = repeat_index(regs[1], repeat.destination, word_bits,
                                               repeat.element_bytes, repeat.reverse);
                    }
                    finish_unconditional_repeat(insn, is64);
                    return;
                }
            }
        }
        const auto algebra = operation(insn.itype);
        if (insn.itype == NN_mul || insn.itype == NN_imul)
        {
            const auto encoding = multiply_encoding(insn);
            if (!encoding)
            {
                *this = {};
                return;
            }
            const auto source = [&](const op_t &operand) -> std::optional<uint64_t>
            {
                if (stack_top(insn, operand))
                    return read_stack_top(encoding->bits);
                if (operand.type == o_reg)
                    return read(operand);
                const auto address = memory_address(insn, operand);
                return address && writable_range(*address, encoding->bits / 8, word_bits)
                           ? read_memory(*address, encoding->bits)
                           : std::nullopt;
            };
            // Both sources precede either implicit write, including AH and DX
            // aliases of the destination and a locally stored memory operand.
            const auto left = encoding->full ? regs[0].read(encoding->bits)
                                             : source(insn.ops[encoding->source_index]);
            const auto right = encoding->full        ? source(insn.ops[encoding->source_index])
                               : encoding->immediate ? encoding->immediate
                                                     : source(insn.Op2);
            const Product product =
                multiply(encoding->bits, encoding->is_signed, left, right, flags);
            if (!encoding->full)
                write(insn.Op1, product.low, is64);
            else
            {
                regs[0].write(encoding->bits, 0, product.low, is64);
                if (encoding->bits == 8)
                    regs[0].write(8, 8, product.high, is64);
                else
                    regs[2].write(encoding->bits, 0, product.high, is64);
            }
            return;
        }
        if (rotate_operation(algebra) && ((!mode32(insn) && !is64) || (insn.auxpref & aux_lock)))
        {
            *this = {};
            return;
        }
        if ((algebra == Operation::shift_left || algebra == Operation::shift_right ||
             algebra == Operation::arithmetic_right) &&
            (insn.auxpref & aux_lock))
        {
            // LOCK-prefixed shifts fault instead of producing a successor state.
            *this = {};
            return;
        }
        if ((insn.auxpref & aux_lock) &&
            (algebra == Operation::test ||
             ((algebra == Operation::bit_and || algebra == Operation::bit_or ||
               algebra == Operation::bit_xor) &&
              insn.Op1.type == o_reg)))
        {
            // LOCK TEST and register-destination LOCK logic have no normal
            // completion. Their decoded fallthrough cannot supply flags.
            *this = {};
            return;
        }
        const auto memory_operand = [](const op_t &operand)
        { return operand.type == o_mem || operand.type == o_displ || operand.type == o_phrase; };
        const auto algebra_address =
            algebra != Operation::unknown && memory_operand(insn.Op1) && valid_width(width)
                ? memory_address(insn, insn.Op1)
                : std::nullopt;
        const auto algebra_read = [&](const op_t &operand) -> std::optional<uint64_t>
        {
            if (!memory_operand(operand))
                return read(operand, width);
            if (unsigned(get_dtype_size(operand.dtype) * 8) != width || !valid_width(width))
                return std::nullopt;
            const auto address = memory_address(insn, operand);
            return address && writable_range(*address, width / 8, word_bits)
                       ? read_memory(*address, width)
                       : std::nullopt;
        };
        // Capture both operands before the canonical memory-write invalidation.
        // An RMW instruction reads the old bytes before it writes the result.
        const auto algebra_left =
            algebra == Operation::unknown ? std::nullopt : algebra_read(insn.Op1);
        const auto algebra_right =
            algebra == Operation::unknown ? std::nullopt : algebra_read(insn.Op2);
        // MOVS reads its source before writing its destination. Preserve that
        // pre-write value when the two exact ranges overlap.
        std::optional<uint64_t> movs_destination;
        std::optional<uint64_t> movs_value;
        const bool plain_movs = insn.itype == NN_movs && !(insn.auxpref & (aux_rep | aux_repne));
        const bool matched_movs =
            insn.Op1.type == o_phrase && insn.Op2.type == o_phrase &&
            x86_base_reg(insn, insn.Op1) == R_di && x86_index_reg(insn, insn.Op1) == R_none &&
            x86_base_reg(insn, insn.Op2) == R_si && x86_index_reg(insn, insn.Op2) == R_none &&
            get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
        const bool bounded_rep_movs = insn.itype == NN_movs && valid_width(width) && matched_movs &&
                                      natad(insn) && insn.segpref == 0 &&
                                      (insn.auxpref & aux_rep) && !(insn.auxpref & aux_repne);
        const auto repeat_count = bounded_rep_movs ? regs[1].read(word_bits, 0) : std::nullopt;
        const bool no_op_movs = repeat_count && *repeat_count == 0;
        const bool single_movs = plain_movs || (is64 && repeat_count && *repeat_count == 1);
        const bool repeated_compare = (insn.itype == NN_scas || insn.itype == NN_cmps) &&
                                      (insn.auxpref & (aux_rep | aux_repne)) &&
                                      !(insn.auxpref & aux_rep && insn.auxpref & aux_repne);
        const bool matched_compare =
            insn.itype == NN_scas
                ? insn.Op1.type == o_phrase && x86_base_reg(insn, insn.Op1) == R_di &&
                      x86_index_reg(insn, insn.Op1) == R_none &&
                      register_slice(insn.Op2).reg == 0 && register_slice(insn.Op2).offset == 0 &&
                      register_slice(insn.Op2).width == width
                : insn.itype == NN_cmps && insn.Op1.type == o_phrase && insn.Op2.type == o_phrase &&
                      x86_base_reg(insn, insn.Op1) == R_si &&
                      x86_index_reg(insn, insn.Op1) == R_none &&
                      x86_base_reg(insn, insn.Op2) == R_di &&
                      x86_index_reg(insn, insn.Op2) == R_none &&
                      get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
        const auto compare_count = repeated_compare && matched_compare && valid_width(width) &&
                                           natad(insn) && insn.segpref == 0
                                       ? regs[1].read(word_bits, 0)
                                       : std::nullopt;
        const bool zero_compare = compare_count && *compare_count == 0;
        const bool single_compare = compare_count && *compare_count == 1;
        if (single_movs && is64 && valid_width(width) && matched_movs)
        {
            const auto destination = memory_address(insn, insn.Op1);
            if (destination && writable_range(*destination, width / 8, word_bits))
            {
                movs_destination = destination;
                const auto source = memory_address(insn, insn.Op2);
                if (source && readable_range(*source, width / 8, word_bits))
                    movs_value = read_memory(*source, width);
            }
        }
        const bool local_memory_store =
            insn.itype == NN_mov &&
            (insn.Op1.type == o_mem || insn.Op1.type == o_displ || insn.Op1.type == o_phrase) &&
            valid_width(width);
        const auto store_address =
            local_memory_store ? memory_address(insn, insn.Op1) : std::nullopt;
        const auto store_value = local_memory_store ? read(insn.Op2, width) : std::nullopt;
        const bool local_stack_store = local_memory_store && stack_top(insn, insn.Op1) &&
                                       insn.Op2.type == o_reg &&
                                       register_slice(insn.Op2).width == word_bits;
        const unsigned load_width = unsigned(get_dtype_size(insn.Op2.dtype) * 8);
        const Slice load_register = register_slice(insn.Op1);
        const bool local_memory_load =
            (insn.itype == NN_mov || insn.itype == NN_movzx || insn.itype == NN_movsx ||
             insn.itype == NN_movsxd) &&
            insn.Op1.type == o_reg &&
            (insn.Op2.type == o_mem || insn.Op2.type == o_displ || insn.Op2.type == o_phrase) &&
            valid_width(width) && valid_width(load_width) &&
            (insn.itype == NN_mov ? load_width == width : load_width < width) &&
            load_register.reg >= 0 && load_register.reg != 4 && load_register.width == width;
        std::optional<uint64_t> load_value;
        if (local_memory_load)
        {
            const auto address = memory_address(insn, insn.Op2);
            if (address && writable_range(*address, load_width / 8, word_bits))
                load_value = read_memory(*address, load_width);
        }
        const op_t *exchange_reg = nullptr;
        const op_t *memory_exchange_reg = nullptr;
        std::optional<uint64_t> memory_exchange_address;
        std::optional<uint64_t> memory_exchange_old;
        std::optional<uint64_t> memory_exchange_new;
        unsigned memory_exchange_width = 0;
        if (insn.itype == NN_xchg)
        {
            if (insn.Op1.type == o_reg && stack_top(insn, insn.Op2))
                exchange_reg = &insn.Op1;
            if (insn.Op2.type == o_reg && stack_top(insn, insn.Op1))
                exchange_reg = &insn.Op2;
            if (exchange_reg != nullptr)
            {
                const auto slice = register_slice(*exchange_reg);
                if (slice.reg < 0 || slice.reg == 4 || slice.width != word_bits)
                    exchange_reg = nullptr;
            }
            if (exchange_reg == nullptr)
            {
                const op_t *mem = nullptr;
                if (insn.Op1.type == o_reg && memory_operand(insn.Op2))
                {
                    memory_exchange_reg = &insn.Op1;
                    mem = &insn.Op2;
                }
                else if (insn.Op2.type == o_reg && memory_operand(insn.Op1))
                {
                    memory_exchange_reg = &insn.Op2;
                    mem = &insn.Op1;
                }
                if (mem != nullptr)
                {
                    memory_exchange_width = unsigned(get_dtype_size(mem->dtype) * 8);
                    const Slice reg = register_slice(*memory_exchange_reg);
                    if (!valid_width(memory_exchange_width) || reg.reg < 0 || reg.reg == 4 ||
                        reg.width != memory_exchange_width)
                        memory_exchange_reg = nullptr;
                    else
                    {
                        memory_exchange_address = memory_address(insn, *mem);
                        if (memory_exchange_address &&
                            writable_range(*memory_exchange_address, memory_exchange_width / 8,
                                           word_bits))
                        {
                            memory_exchange_old =
                                read_memory(*memory_exchange_address, memory_exchange_width);
                            memory_exchange_new = read(*memory_exchange_reg);
                        }
                        else
                            memory_exchange_reg = nullptr;
                    }
                }
            }
        }
        // A zero-iteration REP MOVS has no implicit destination write. Return
        // before the generic operand-write invalidation below.
        if (no_op_movs)
        {
            finish_unconditional_repeat(insn, is64);
            return;
        }
        // REPE/REPNE SCAS and CMPS with count zero do not compare, advance
        // indexes or change flags. Skip canonical implicit-write invalidation.
        if (zero_compare)
            return;
        const uint32_t features = insn.get_canon_feature(PH);
        for (int index = 0; index < UA_MAXOP; ++index)
        {
            const auto type = insn.ops[index].type;
            if (has_cf_chg(features, index) && type == o_reg &&
                register_slice(insn.ops[index]).reg < 0)
                stack.clear();
            if (exchange_reg == nullptr && !(local_stack_store && index == 0) &&
                has_cf_chg(features, index) &&
                (type == o_mem || type == o_displ || type == o_phrase))
                stack.clear();
            if (has_cf_chg(features, index) &&
                (type == o_mem || type == o_displ || type == o_phrase))
                invalidate_memory(memory_address(insn, insn.ops[index]),
                                  get_dtype_size(insn.ops[index].dtype));
        }
        const auto cond = x86_condition(insn.itype);
        if (cond && cond->use != X86ConditionUse::branch)
        {
            const auto result = evaluate(cond->condition, flags);
            if (cond->use == X86ConditionUse::set_byte)
                write(insn.Op1, result ? std::optional<uint64_t>(*result ? 1 : 0) : std::nullopt,
                      is64);
            else
            {
                // CMOV always writes the architectural destination width; a
                // false 32-bit CMOV in 64-bit mode still clears its upper half.
                const auto v = result ? read(*result ? insn.Op2 : insn.Op1) : std::nullopt;
                write(insn.Op1, v, is64);
            }
            return;
        }
        switch (insn.itype)
        {
        case NN_mov:
        {
            std::optional<uint64_t> move_value;
            if (stack_top(insn, insn.Op2))
                move_value = stack.empty() ? std::nullopt : stack.back().read(word_bits);
            else if (local_memory_load)
                move_value = load_value;
            else
                move_value = read(insn.Op2, width);
            write(insn.Op1, move_value, is64);
            if (local_stack_store)
            {
                Word replacement;
                replacement.write(word_bits, 0, store_value, is64);
                if (stack.empty())
                    stack.push_back(replacement);
                else
                    stack.back() = replacement;
            }
            if (store_address && store_value &&
                writable_range(*store_address, width / 8, word_bits))
                store_memory(*store_address, width, *store_value);
            return;
        }
        case NN_movzx:
        case NN_movsx:
        case NN_movsxd:
        {
            auto v = local_memory_load ? load_value : read(insn.Op2);
            const unsigned source_width = unsigned(get_dtype_size(insn.Op2.dtype) * 8);
            if (v && valid_width(source_width) && source_width < width)
            {
                *v &= mask(source_width);
                if (insn.itype != NN_movzx && (*v & (uint64_t{1} << (source_width - 1))))
                    *v |= ~mask(source_width);
            }
            else
                v.reset();
            write(insn.Op1, v, is64);
            return;
        }
        case NN_lea:
        {
            std::optional<uint64_t> result;
            const op_t &mem = insn.Op2;
            const unsigned address_width = ad64(insn) ? 64 : ad32(insn) ? 32 : 16;
            if (address_width != 16 && mem.type == o_mem && !mem.hasSIB)
                result = mem.addr & mask(address_width);
            else if (address_width != 16 &&
                     (mem.type == o_displ || mem.type == o_phrase || mem.type == o_mem))
            {
                uint64_t value = mem.type == o_phrase ? 0 : mem.addr;
                bool complete = true;
                const int base = x86_base_reg(insn, mem), index = x86_index_reg(insn, mem);
                for (const auto &part :
                     {std::make_pair(base, 0), std::make_pair(index, x86_scale(mem))})
                {
                    if (part.first == R_none)
                        continue;
                    op_t reg;
                    reg.type = o_reg;
                    reg.reg = uint16_t(part.first);
                    reg.dtype = address_width == 64 ? dt_qword : dt_dword;
                    const auto v = read(reg);
                    if (!v || part.second < 0 || part.second > 3)
                    {
                        complete = false;
                        break;
                    }
                    value += *v << unsigned(part.second);
                }
                if (complete)
                    result = value & mask(address_width);
            }
            write(insn.Op1, result, is64);
            return;
        }
        case NN_xchg:
        {
            if (exchange_reg != nullptr)
            {
                const auto value = read(*exchange_reg);
                const auto old_top = stack.empty() ? std::nullopt : stack.back().read(word_bits);
                Word replacement;
                replacement.write(word_bits, 0, value, is64);
                if (stack.empty())
                    stack.push_back(replacement);
                else
                    stack.back() = replacement;
                write(*exchange_reg, old_top, is64);
                return;
            }
            if (memory_exchange_reg != nullptr)
            {
                invalidate_memory(memory_exchange_address, memory_exchange_width / 8);
                write(*memory_exchange_reg, memory_exchange_old, is64);
                if (memory_exchange_new)
                    store_memory(*memory_exchange_address, memory_exchange_width,
                                 *memory_exchange_new);
                return;
            }
            const auto a = read(insn.Op1), b = read(insn.Op2);
            write(insn.Op1, b, is64);
            write(insn.Op2, a, is64);
            return;
        }
        case NN_push:
        {
            memory.clear();
            if (!natad(insn) || (is64 ? !op64(insn) : !op32(insn)))
            {
                stack.clear();
                regs[4] = {};
                return;
            }
            auto value = stack_top(insn, insn.Op1)
                             ? (stack.empty() ? std::nullopt : stack.back().read(word_bits))
                             : read(insn.Op1, word_bits);
            // A long-mode PUSH has no imm64 encoding. Normalize the
            // decoder's immediate representation to its signed imm32
            // architectural value after any imm8 extension in read().
            if (value && is64 && insn.Op1.type == o_imm)
                *value = uint64_t(int64_t(int32_t(*value)));
            if (value)
                *value &= mask(word_bits);
            if (stack.size() == 64)
                stack.erase(stack.begin());
            Word pushed;
            pushed.write(word_bits, 0, value, is64);
            stack.push_back(pushed);
            adjust_sp(-int64_t(word_bits / 8), is64);
            return;
        }
        case NN_pushf:
        case NN_pushfd:
        case NN_pushfq:
        {
            memory.clear();
            if (!natad(insn) || (is64 ? !op64(insn) : !op32(insn)))
            {
                stack.clear();
                regs[4] = {};
                return;
            }
            Word pushed;
            if (direction)
            {
                pushed.known |= uint64_t{1} << 10;
                if (*direction)
                    pushed.value |= uint64_t{1} << 10;
            }
            for (const auto [abstract_bit, architectural_bit] :
                 {std::pair<uint8_t, unsigned>{CF, 0},
                  {PF, 2},
                  {AF, 4},
                  {ZF, 6},
                  {SF, 7},
                  {OF, 11}})
            {
                if (const auto bit = flags.get(abstract_bit))
                {
                    pushed.known |= uint64_t{1} << architectural_bit;
                    if (*bit)
                        pushed.value |= uint64_t{1} << architectural_bit;
                }
            }
            if (stack.size() == 64)
                stack.erase(stack.begin());
            stack.push_back(pushed);
            adjust_sp(-int64_t(word_bits / 8), is64);
            return;
        }
        case NN_pop:
        {
            memory.clear();
            if (insn.Op1.type != o_reg || !natad(insn) || (is64 ? !op64(insn) : !op32(insn)))
            {
                stack.clear();
                write(insn.Op1, std::nullopt, is64);
                regs[4] = {};
                return;
            }
            const auto value = stack.empty() ? std::nullopt : stack.back().read(word_bits);
            if (!stack.empty())
                stack.pop_back();
            adjust_sp(int64_t(word_bits / 8), is64);
            write(insn.Op1, value, is64);
            return;
        }
        case NN_popf:
        case NN_popfd:
        case NN_popfq:
        {
            direction.reset();
            memory.clear();
            if (!natad(insn) || (is64 ? !op64(insn) : !op32(insn)))
            {
                stack.clear();
                regs[4] = {};
                flags = {};
                return;
            }
            const Word popped = stack.empty() ? Word{} : stack.back();
            if (popped.known & (uint64_t{1} << 10))
                direction = (popped.value & (uint64_t{1} << 10)) != 0;
            if (!stack.empty())
                stack.pop_back();
            adjust_sp(int64_t(word_bits / 8), is64);
            flags = {};
            for (const auto [abstract_bit, architectural_bit] :
                 {std::pair<uint8_t, unsigned>{CF, 0},
                  {PF, 2},
                  {AF, 4},
                  {ZF, 6},
                  {SF, 7},
                  {OF, 11}})
                if (popped.known & (uint64_t{1} << architectural_bit))
                    flags.set(abstract_bit,
                              (popped.value & (uint64_t{1} << architectural_bit)) != 0);
            return;
        }
        case NN_nop:
            return;
        case NN_cld:
        case NN_std:
            // Admit only the exact unprefixed opcode as a DF definition.
            // Six-status-bit consumers retain their existing domain.
            direction = insn.size == 1 && is_loaded(insn.ea) &&
                                get_byte(insn.ea) == (insn.itype == NN_std ? 0xfd : 0xfc)
                            ? std::optional<bool>{insn.itype == NN_std}
                            : std::nullopt;
            return;
        case NN_cbw:
        case NN_cwde:
        case NN_cdqe:
        case NN_cwd:
        case NN_cdq:
        case NN_cqo:
        {
            if (!exact_accumulator_extension_encoding(insn))
            {
                *this = {};
                return;
            }
            const auto [bits, high] = *accumulator_extension(insn.itype);
            sign_extend_accumulator(regs[high ? 2 : 0], regs[0], bits, high, is64);
            return;
        }
        case NN_lahf:
        case NN_sahf:
            if (!exact_status_ah_encoding(insn))
            {
                *this = {};
                return;
            }
            if (insn.itype == NN_lahf)
                load_status_into_ah(regs[0], flags);
            else
                store_ah_into_status(flags, regs[0]);
            return;
        case NN_movs:
            // A natural-width REP with exact zero count changes no memory or
            // index. Exact one count has the plain MOVS memory effect.
            // Unknown or larger counts may alias every retained byte.
            stack.clear();
            if (movs_destination)
            {
                invalidate_memory(movs_destination, width / 8);
                if (movs_value)
                    store_memory(*movs_destination, width, *movs_value);
            }
            else
                memory.clear();
            regs[6] = {};
            regs[7] = {};
            finish_unconditional_repeat(insn, is64);
            return;
        case NN_stos:
        {
            // A plain long-mode STOS writes the accumulator to ES:[DI]. An
            // exact destination invalidates only its byte range; repeated
            // stores and i386 ES-relative addresses retain unknown aliases.
            const bool repeated = (insn.auxpref & (aux_rep | aux_repne)) != 0;
            const Slice accumulator = register_slice(insn.Op2);
            const bool matched_accumulator =
                accumulator.reg == 0 && accumulator.offset == 0 && accumulator.width == width;
            const bool matched_memory =
                insn.Op1.type == o_phrase && x86_base_reg(insn, insn.Op1) == R_di &&
                x86_index_reg(insn, insn.Op1) == R_none &&
                get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
            std::optional<uint64_t> destination;
            if (is64 && !repeated && valid_width(width) && matched_accumulator && matched_memory)
            {
                destination = memory_address(insn, insn.Op1);
                if (destination && !writable_range(*destination, width / 8, word_bits))
                    destination.reset();
            }
            stack.clear();
            if (destination)
            {
                invalidate_memory(destination, width / 8);
                if (const auto value = read(insn.Op2))
                    store_memory(*destination, width, *value);
            }
            else
                memory.clear();
            regs[7] = {};
            finish_unconditional_repeat(insn, is64);
            return;
        }
        case NN_lods:
        {
            // Plain long-mode LODS reads DS:[SI] into the accumulator slice.
            // A known local source supplies the loaded value; an unknown
            // source still leaves unaffected upper accumulator bits intact.
            // An exact zero-count REP executes no load and changes no index.
            const bool repeated = (insn.auxpref & (aux_rep | aux_repne)) != 0;
            const Slice accumulator = register_slice(insn.Op1);
            const bool matched_accumulator =
                accumulator.reg == 0 && accumulator.offset == 0 && accumulator.width == width;
            const bool matched_memory =
                insn.Op2.type == o_phrase && x86_base_reg(insn, insn.Op2) == R_si &&
                x86_index_reg(insn, insn.Op2) == R_none &&
                get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
            if ((insn.auxpref & aux_rep) && !(insn.auxpref & (aux_repne | aux_lock)) &&
                natad(insn) && insn.segpref == 0 && valid_width(width) && matched_accumulator &&
                matched_memory)
            {
                const auto counts = repeat_counts(regs[1], word_bits);
                if (counts && counts->size == 1 && counts->values[0] == 0)
                    return;
                if (is64 && counts)
                {
                    const auto source = memory_address(insn, insn.Op2);
                    if (source)
                    {
                        Word common;
                        bool first = true, admitted = true;
                        for (unsigned candidate = 0; candidate < counts->size && admitted;
                             ++candidate)
                            for (unsigned reverse = 0; reverse < 2 && admitted; ++reverse)
                            {
                                if (direction && *direction != bool(reverse))
                                    continue;
                                Word value = regs[0];
                                const unsigned count = counts->values[candidate];
                                for (unsigned iteration = 0; iteration < count; ++iteration)
                                {
                                    const auto address = repeated_address(
                                        *source, iteration, width / 8, bool(reverse), word_bits);
                                    if (!address || !readable_range(*address, width / 8, word_bits))
                                    {
                                        admitted = false;
                                        break;
                                    }
                                    if (iteration + 1 == count)
                                        value.write(width, 0, read_memory(*address, width), is64);
                                }
                                if (!admitted)
                                    break;
                                if (first)
                                {
                                    common = value;
                                    first = false;
                                }
                                else
                                    common.join(value);
                            }
                        if (admitted && !first)
                        {
                            regs[0] = common;
                            regs[6] =
                                repeat_index(regs[1], source, word_bits, width / 8, direction);
                            finish_unconditional_repeat(insn, is64);
                            return;
                        }
                    }
                }
            }
            if (is64 && !repeated && valid_width(width) && matched_accumulator && matched_memory)
            {
                std::optional<uint64_t> loaded;
                const auto source = memory_address(insn, insn.Op2);
                if (source && readable_range(*source, width / 8, word_bits))
                    loaded = read_memory(*source, width);
                write(insn.Op1, loaded, is64);
            }
            else
                regs[0] = {};
            regs[6] = {};
            finish_unconditional_repeat(insn, is64);
            return;
        }
        case NN_scas:
        {
            // SCAS compares the accumulator against ES:[DI] and advances DI.
            // ES and DS have the same zero base in long mode. In i386, ES may
            // differ from the segment used for a local store, so no retained
            // byte can supply the comparison. Exact local bytes can supply
            // successive comparisons until the repeat stops or count expires.
            const bool repeated = (insn.auxpref & (aux_rep | aux_repne)) != 0;
            const Slice accumulator = register_slice(insn.Op2);
            const bool matched_accumulator =
                accumulator.reg == 0 && accumulator.offset == 0 && accumulator.width == width;
            const bool matched_memory = insn.Op1.type == o_phrase &&
                                        x86_base_reg(insn, insn.Op1) == R_di &&
                                        x86_index_reg(insn, insn.Op1) == R_none;
            std::optional<uint64_t> compared;
            if (is64 && (!repeated || single_compare) && valid_width(width) &&
                matched_accumulator && matched_memory)
            {
                const auto address = memory_address(insn, insn.Op1);
                if (address && writable_range(*address, width / 8, word_bits))
                    compared = read_memory(*address, width);
            }
            const auto value = matched_accumulator ? read(insn.Op2) : std::nullopt;
            std::optional<CompareRepeatStop> bounded;
            if (is64 && repeated && compare_count && *compare_count >= 2 && matched_accumulator &&
                matched_memory)
            {
                const auto start = memory_address(insn, insn.Op1);
                if (start)
                    bounded = bounded_compare_repeat(
                        width, *compare_count, (insn.auxpref & aux_rep) != 0, direction, flags,
                        [&](uint64_t iteration, bool reverse) -> std::optional<CompareOperands>
                        {
                            const auto address =
                                repeated_address(*start, iteration, width / 8, reverse, word_bits);
                            if (!address || !writable_range(*address, width / 8, word_bits))
                                return std::nullopt;
                            return CompareOperands{value, read_memory(*address, width), false};
                        });
            }
            regs[7] = {};
            if (repeated)
            {
                if (single_compare)
                    regs[1].write(word_bits, 0, 0, is64);
                else if (bounded)
                {
                    regs[1].write(word_bits, 0, bounded->remaining, is64);
                    flags = bounded->flags;
                }
                else
                {
                    regs[1] = {};
                    flags.forget();
                }
            }
            if (!repeated || single_compare)
                transfer(Operation::compare, width, value, compared, false, flags);
            return;
        }
        case NN_cmps:
        {
            // Long-mode DS and ES have the same zero base. A plain CMPS
            // compares both current memory elements before advancing SI/DI.
            // Equal exact addresses give equal values even when the initial
            // byte is unknown. One exact repeated iteration has the plain
            // CMPS comparison effect. Exact local comparisons can establish
            // subsequent iteration effects without changing retained memory.
            const bool repeated = (insn.auxpref & (aux_rep | aux_repne)) != 0;
            const bool matched_operands =
                insn.Op1.type == o_phrase && insn.Op2.type == o_phrase &&
                x86_base_reg(insn, insn.Op1) == R_si && x86_index_reg(insn, insn.Op1) == R_none &&
                x86_base_reg(insn, insn.Op2) == R_di && x86_index_reg(insn, insn.Op2) == R_none &&
                get_dtype_size(insn.Op2.dtype) == get_dtype_size(insn.Op1.dtype);
            std::optional<uint64_t> source_value, destination_value;
            bool same_address = false;
            if (is64 && (!repeated || single_compare) && valid_width(width) && matched_operands)
            {
                const auto source = memory_address(insn, insn.Op1);
                const auto destination = memory_address(insn, insn.Op2);
                if (source && destination && readable_range(*source, width / 8, word_bits) &&
                    readable_range(*destination, width / 8, word_bits))
                {
                    same_address = *source == *destination;
                    if (!same_address)
                    {
                        source_value = read_memory(*source, width);
                        destination_value = read_memory(*destination, width);
                    }
                }
            }
            std::optional<CompareRepeatStop> bounded;
            if (is64 && repeated && compare_count && *compare_count >= 2 && matched_operands)
            {
                const auto source = memory_address(insn, insn.Op1);
                const auto destination = memory_address(insn, insn.Op2);
                if (source && destination)
                    bounded = bounded_compare_repeat(
                        width, *compare_count, (insn.auxpref & aux_rep) != 0, direction, flags,
                        [&](uint64_t iteration, bool reverse) -> std::optional<CompareOperands>
                        {
                            const auto from =
                                repeated_address(*source, iteration, width / 8, reverse, word_bits);
                            const auto to = repeated_address(*destination, iteration, width / 8,
                                                             reverse, word_bits);
                            if (!from || !to || !readable_range(*from, width / 8, word_bits) ||
                                !readable_range(*to, width / 8, word_bits))
                                return std::nullopt;
                            const bool same = *from == *to;
                            return same ? CompareOperands{{}, {}, true}
                                        : CompareOperands{read_memory(*from, width),
                                                          read_memory(*to, width), false};
                        });
            }
            regs[6] = {};
            regs[7] = {};
            if (repeated)
            {
                if (single_compare)
                    regs[1].write(word_bits, 0, 0, is64);
                else if (bounded)
                {
                    regs[1].write(word_bits, 0, bounded->remaining, is64);
                    flags = bounded->flags;
                }
                else
                {
                    regs[1] = {};
                    flags.forget();
                }
            }
            if (!repeated || single_compare)
                transfer(Operation::compare, width, source_value, destination_value, same_address,
                         flags);
            return;
        }
        case NN_bswap:
        {
            if (insn.auxpref & (aux_lock | aux_rep | aux_repne))
            {
                *this = {};
                return;
            }
            if (width != 32 && width != 64)
            {
                if (!abstract_bswap16_fallthrough(insn))
                {
                    *this = {};
                    return;
                }
                const Slice target = register_slice(insn.Op1);
                if (target.reg >= 0)
                {
                    regs[size_t(target.reg)] = {};
                    if (target.reg == 4)
                        stack.clear();
                }
                else
                {
                    regs = {};
                    stack.clear();
                    memory.clear();
                }
                return;
            }
            const Slice target = register_slice(insn.Op1);
            if ((!is64 && !mode32(insn)) || target.reg < 0 || target.width != width ||
                target.offset != 0 || (width == 64 && !is64))
            {
                *this = {};
                return;
            }
            if (target.reg == 4)
                stack.clear();
            regs[size_t(target.reg)].write_partial(
                width, 0, byte_swap(width, regs[size_t(target.reg)]), is64);
            return;
        }
        case NN_pusha:
        case NN_popa:
            stack.clear();
            memory.clear();
            regs = {};
            return;
        default:
            break;
        }
        if (algebra == Operation::unknown)
        {
            // Covers implicit writes, calls, and unsupported instructions.
            // No assumption about a destination list's completeness is needed.
            *this = {};
            return;
        }
        const Slice a = register_slice(insn.Op1), b = register_slice(insn.Op2);
        const bool same =
            a.reg >= 0 && a.reg == b.reg && a.width == b.width && a.offset == b.offset;
        const auto register_result =
            a.reg >= 0 && b.reg >= 0 && a.width == width && b.width == width
                ? bitwise_register_result(algebra, width, regs[size_t(a.reg)], a.offset,
                                          regs[size_t(b.reg)], b.offset, same)
                : std::nullopt;
        const auto result = transfer(algebra, width, algebra_left, algebra_right, same, flags);
        const bool exact_shift =
            (mode32(insn) || is64) && a.reg >= 0 && a.width == width && algebra_right &&
            (algebra == Operation::shift_left || algebra == Operation::shift_right ||
             algebra == Operation::arithmetic_right) &&
            !(insn.auxpref & (aux_lock | aux_rep | aux_repne)) &&
            (insn.Op2.type == o_imm || (b.reg == 1 && b.width == 8 && b.offset == 0));
        const auto shift_result =
            exact_shift
                ? std::optional<Word>{partial_shift(algebra, width,
                                                    Word{regs[size_t(a.reg)].known >> a.offset,
                                                         regs[size_t(a.reg)].value >> a.offset},
                                                    *algebra_right, flags)}
                : std::nullopt;
        if (algebra == Operation::test && register_result)
            partial_result_flags(flags, *register_result, width);
        else if (algebra == Operation::test && a.reg >= 0 && a.width == width &&
                 insn.Op2.type == o_imm && algebra_right)
        {
            Word tested = regs[size_t(a.reg)];
            and_constant(tested, a.width, a.offset, *algebra_right, false);
            partial_result_flags(flags, tested, a.width, a.offset);
        }
        if (algebra != Operation::compare && algebra != Operation::test &&
            algebra != Operation::clear_carry && algebra != Operation::set_carry &&
            algebra != Operation::complement_carry)
        {
            if ((algebra == Operation::bit_and || algebra == Operation::bit_or ||
                 algebra == Operation::bit_xor) &&
                a.reg >= 0 && algebra_right && insn.Op2.type == o_imm)
            {
                if (a.reg == 4)
                    stack.clear();
                auto &destination = regs[size_t(a.reg)];
                if (algebra == Operation::bit_and)
                    and_constant(destination, a.width, a.offset, *algebra_right, is64);
                else if (algebra == Operation::bit_or)
                    or_constant(destination, a.width, a.offset, *algebra_right, is64);
                else
                    xor_constant(destination, a.width, a.offset, *algebra_right, is64);
                // CF/OF are already cleared and AF remains unknown by transfer().
                partial_result_flags(flags, destination, a.width, a.offset);
            }
            else if (register_result || shift_result)
            {
                if (a.reg == 4)
                    stack.clear();
                const Word &partial = shift_result ? *shift_result : *register_result;
                regs[size_t(a.reg)].write_partial(a.width, a.offset, partial, is64);
                if (register_result)
                    partial_result_flags(flags, partial, width);
            }
            else
                write(insn.Op1, result, is64);
            if (result && algebra_address && writable_range(*algebra_address, width / 8, word_bits))
                store_memory(*algebra_address, width, *result);
        }
    }
};

bool alternative_entry(ea_t address, ea_t previous)
{
    xrefblk_t xref;
    for (bool ok = xref.first_to(address, XREF_ALL); ok; ok = xref.next_to())
        if (xref.iscode && (xref.from != previous || (xref.type & XREF_MASK) != fl_F))
            return true;
    return false;
}

bool only_fallthrough(ea_t source, ea_t target)
{
    bool found = false;
    xrefblk_t xref;
    for (bool ok = xref.first_from(source, XREF_ALL); ok; ok = xref.next_from())
    {
        if (!xref.iscode)
            continue;
        if (xref.to != target || (xref.type & XREF_MASK) != fl_F)
            return false;
        found = true;
    }
    return found;
}

bool interior_or_excess_entry(const insn_t &instruction)
{
    size_t count = 0;
    for (size_t offset = 0; offset < instruction.size; ++offset)
    {
        xrefblk_t xref;
        for (bool ok = xref.first_to(instruction.ea + offset, XREF_ALL); ok; ok = xref.next_to())
            if (++count > 256 || (offset && xref.iscode))
                return true;
    }
    return false;
}

std::vector<insn_t> prefix_before(const insn_t &insn, size_t depth)
{
    if (PH.id != PLFM_386 || (!mode32(insn) && !mode64(insn)))
        return {};
    depth = std::min<size_t>(depth, 64);
    std::vector<insn_t> prefix;
    prefix.reserve(depth);
    ea_t cursor = insn.ea;
    const auto *segment = getseg(cursor);
    const auto *owner = get_func(cursor);
    // The database does not have the reference of a branch while IDA analyzes it for the first
    // time. When it leads back into the prefix, what is before that holds in the first round only.
    const ea_t own_target = insn.Op1.type == o_near ? to_ea(insn.cs, insn.Op1.addr) : BADADDR;
    for (size_t i = 0; i < depth; ++i)
    {
        const ea_t previous = prev_head(cursor, segment ? segment->start_ea : 0);
        if (previous == BADADDR || !is_code(get_flags(previous)) || getseg(previous) != segment ||
            get_func(previous) != owner || (own_target > previous && own_target <= cursor) ||
            alternative_entry(cursor, previous))
            break;
        insn_t decoded;
        if (decode_insn(&decoded, previous) <= 0 || decoded.size == 0 ||
            previous > BADADDR - decoded.size || previous + decoded.size != cursor ||
            is_call_insn(decoded) || mode64(decoded) != mode64(insn) ||
            mode32(decoded) != mode32(insn) || interior_or_excess_entry(decoded) ||
            (x86_condition(decoded.itype) && !x86_condition_prefix_supported(decoded)))
            break;
        // IDA marks PUSH-next as a block end in 32-bit code even when its sole
        // code edge is ordinary fallthrough. Include this architectural PUSH
        // as the first replayed instruction, without scanning across the
        // marked boundary or admitting a second outgoing edge.
        const bool boundary = is_basic_block_end(decoded, false);
        if (boundary && (decoded.itype != NN_push || !natad(decoded) ||
                         (mode64(decoded) ? !op64(decoded) : !op32(decoded)) ||
                         !only_fallthrough(previous, cursor)))
            break;
        prefix.push_back(decoded);
        if (boundary)
            break;
        cursor = previous;
    }
    return prefix;
}

using AlternativeState = BoundedAlternatives<State>;

// A branch can be filtered only when every completion of every alternative
// has the same outcome. The caller supplies converged, unfiltered inputs.
std::optional<bool> universal_branch(const insn_t &insn, const AlternativeState &domain)
{
    const auto condition = x86_condition(insn.itype);
    if (!condition || condition->use != X86ConditionUse::branch ||
        !x86_condition_prefix_supported(insn))
        return std::nullopt;
    return evaluate_alternatives(condition->condition, domain.states(),
                                 [](const State &state) { return state.flags; });
}

template <class Transfer>
std::optional<std::vector<std::optional<AlternativeState>>>
refine_branches(const std::vector<FlowNode> &graph, const std::vector<insn_t> &code,
                const std::vector<AlternativeState> &inputs, size_t node_limit, size_t round_limit,
                Transfer transfer)
{
    std::vector<std::optional<bool>> outcomes;
    for (size_t i = 0; i < code.size(); ++i)
        outcomes.push_back(universal_branch(code[i], inputs[i]));
    auto refined = graph;
    bool changed = false;
    for (size_t i = 0; i < refined.size(); ++i)
    {
        auto &node = refined[i];
        // Preserve every original entry, including conservative detached
        // entries. Removing a predecessor cannot invent a new unknown entry.
        node.unknown_entry |= graph[i].predecessors.empty();
        const auto retain = [&](size_t predecessor)
        {
            if (!outcomes[predecessor])
                return true;
            const auto &branch = code[predecessor];
            const ea_t taken = to_ea(branch.cs, branch.Op1.addr),
                       fallthrough = branch.ea + branch.size;
            if (taken == fallthrough)
                return true;
            return code[i].ea == (*outcomes[predecessor] ? taken : fallthrough);
        };
        const auto end = std::remove_if(node.predecessors.begin(), node.predecessors.end(),
                                        [&](size_t p) { return !retain(p); });
        changed |= end != node.predecessors.end();
        node.predecessors.erase(end, node.predecessors.end());
    }
    if (!changed)
    {
        std::vector<std::optional<AlternativeState>> result;
        for (const auto &state : inputs)
            result.emplace_back(state);
        return result;
    }
    // The edge decisions above remain fixed. Never use a provisional input
    // from this second solve to remove another edge or to publish a fact.
    return bounded_reachable_dataflow<AlternativeState>(refined, node_limit, round_limit, transfer);
}

X86TargetCover push_target_cover(const insn_t &insn, const AlternativeState &domain)
{
    X86TargetCover result;
    const unsigned bits = mode64(insn) ? 64 : mode32(insn) ? 32 : 0;
    if (!bits || insn.itype != NN_push || !natad(insn) || (bits == 64 ? !op64(insn) : !op32(insn)))
    {
        result.reason = "unsupported_push";
        return result;
    }
    result.available = true;
    result.widened = domain.widened();
    std::set<uint64_t> values;
    for (const auto &state : domain.states())
    {
        std::optional<uint64_t> value;
        if (insn.Op1.type == o_imm)
        {
            if (const auto immediate = state.read(insn.Op1, bits))
                value = bits == 64 ? uint64_t(int64_t(int32_t(*immediate)))
                                   : uint64_t(uint32_t(*immediate));
        }
        else if (insn.Op1.type == o_reg)
        {
            const auto slice = register_slice(insn.Op1);
            if (slice.offset == 0 && slice.width == bits)
                value = state.read(insn.Op1);
        }
        else if (State::stack_top(insn, insn.Op1))
            value = state.read_stack_top(bits);
        else if (const auto address = state.memory_address(insn, insn.Op1);
                 address && State::writable_word(*address, bits))
            value = state.read_memory(*address, bits);
        if (value)
            values.insert(*value);
        else
            ++result.unknown_inputs;
    }
    result.values.assign(values.begin(), values.end());
    result.complete = result.unknown_inputs == 0;
    result.reason = result.complete  ? "every_represented_input_has_an_exact_source"
                    : result.widened ? "widened_source_unknown"
                                     : "incomplete_source";
    return result;
}

bool owned_flow_shape_supported(const insn_t &instruction)
{
    const auto condition = x86_condition(instruction.itype);
    const bool branch = condition && condition->use == X86ConditionUse::branch;
    if ((condition && !x86_condition_prefix_supported(instruction)) ||
        interior_or_excess_entry(instruction))
        return false;
    if (instruction.itype == NN_jmp || branch)
        return instruction.Op1.type == o_near;
    if (is_call_insn(instruction) || instruction.itype == NN_retn)
        return true;
    if (is_indirect_jump_insn(instruction) || (instruction.get_canon_feature(PH) & CF_STOP))
        return false;
    for (const auto &operand : instruction.ops)
        if (operand.type == o_near || operand.type == o_far)
            return false;
    return true;
}

template <class Domain = State> struct FlowFact
{
    Domain state;
    std::vector<uint64_t> support;
    bool has_join = false;
    bool reached = true;
};

struct OversizedOwnerCache
{
    ssize_t database = -1;
    std::map<ea_t, rangeset_t> owners;
    std::mutex lock;
};

OversizedOwnerCache &oversized_owner_cache()
{
    static OversizedOwnerCache cache;
    return cache;
}

bool cached_oversized_owner(const func_t &owner)
{
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, owner.start_ea) == BADADDR || ranges.empty())
        return false;
    auto &cache = oversized_owner_cache();
    std::lock_guard guard(cache.lock);
    const ssize_t database = get_dbctx_id();
    if (cache.database != database)
    {
        cache.database = database;
        cache.owners.clear();
    }
    const auto found = cache.owners.find(owner.start_ea);
    if (found == cache.owners.end())
        return false;
    if (found->second != ranges)
    {
        cache.owners.erase(found);
        return false;
    }
    return true;
}

void remember_oversized_owner(const func_t &owner)
{
    rangeset_t ranges;
    if (get_func_ranges_ea(&ranges, owner.start_ea) == BADADDR || ranges.empty())
        return;
    auto &cache = oversized_owner_cache();
    std::lock_guard guard(cache.lock);
    const ssize_t database = get_dbctx_id();
    if (cache.database != database)
    {
        cache.database = database;
        cache.owners.clear();
    }
    if (cache.owners.size() >= 64)
        cache.owners.clear();
    cache.owners[owner.start_ea] = std::move(ranges);
}

template <class Domain = State>
std::optional<FlowFact<Domain>> flow_before(const insn_t &insn, size_t depth)
{
    if (PH.id != PLFM_386 || (!mode32(insn) && !mode64(insn)))
        return std::nullopt;
    auto *owner = get_func(insn.ea);
    if (!owner)
        return std::nullopt;
    const size_t limit = std::min<size_t>(depth, 64);
    if (!limit)
        return std::nullopt;
    if (cached_oversized_owner(*owner))
        return std::nullopt;
    // Inventory and transfer budgets are separate. Keep every decoded head in
    // the freshness support, including sources outside the predecessor slice.
    constexpr size_t inventory_limit = 4096;
    std::vector<ea_t> heads;
    func_item_iterator_t iterator;
    if (!iterator.set(owner))
        return std::nullopt;
    do
    {
        const ea_t ea = iterator.current();
        if (!is_code(get_flags(ea)))
            continue;
        if (heads.size() >= inventory_limit)
        {
            remember_oversized_owner(*owner);
            return std::nullopt;
        }
        heads.push_back(ea);
    } while (iterator.next_code());
    // Oversized owners can have many candidate sites. Reject their inventory
    // before allocating instruction objects or invoking the processor decoder.
    std::vector<insn_t> code;
    code.reserve(heads.size());
    std::map<ea_t, size_t> index;
    for (ea_t ea : heads)
    {
        insn_t decoded;
        if (get_func(ea) != owner || decode_insn(&decoded, ea) <= 0 || decoded.size == 0 ||
            ea > BADADDR - decoded.size || mode64(decoded) != mode64(insn) ||
            mode32(decoded) != mode32(insn) || !owned_flow_shape_supported(decoded))
            return std::nullopt;
        index.emplace(ea, code.size());
        code.push_back(decoded);
    }
    if (!index.count(insn.ea) || !index.count(owner->start_ea))
        return std::nullopt;
    std::vector<FlowNode> graph(code.size());
    graph[index.at(owner->start_ea)].unknown_entry = true;
    for (size_t i = 0; i < code.size(); ++i)
    {
        const auto &instruction = code[i];
        const auto condition = x86_condition(instruction.itype);
        const bool branch = condition && condition->use == X86ConditionUse::branch;
        const bool jump = instruction.itype == NN_jmp;
        const bool call = is_call_insn(instruction);
        const auto add_edge = [&](ea_t target)
        {
            const auto found = index.find(target);
            if (found == index.end())
                return false;
            graph[found->second].predecessors.push_back(i);
            return true;
        };
        // Reconstruct both architectural Jcc successors from bytes, including
        // edges suppressed by earlier native analysis. Never propagate over a
        // guessed return/indirect/far destination or incomplete inventory.
        if (jump || branch)
        {
            if (instruction.Op1.type != o_near ||
                !add_edge(to_ea(instruction.cs, instruction.Op1.addr)))
                return std::nullopt;
        }
        if (!jump && instruction.itype != NN_retn)
        {
            if ((!branch && !call && (instruction.get_canon_feature(PH) & CF_STOP)) ||
                !add_edge(instruction.ea + instruction.size))
                return std::nullopt;
        }
        if (call && instruction.Op1.type == o_near &&
            index.count(to_ea(instruction.cs, instruction.Op1.addr)))
            graph[index.at(to_ea(instruction.cs, instruction.Op1.addr))].unknown_entry = true;
        xrefblk_t xref;
        size_t references = 0;
        for (bool ok = xref.first_to(instruction.ea, XREF_ALL); ok; ok = xref.next_to())
        {
            if (++references > 256)
                return std::nullopt;
            if (!xref.iscode)
                continue;
            const auto source = index.find(xref.from);
            const int type = xref.type & XREF_MASK;
            if (source == index.end() || (type != fl_F && type != fl_JN))
                graph[i].unknown_entry = true;
            else
            {
                const auto &from = code[source->second];
                const auto from_condition = x86_condition(from.itype);
                const bool from_branch =
                    from_condition && from_condition->use == X86ConditionUse::branch;
                const bool matches = type == fl_F
                                         ? from.ea + from.size == instruction.ea &&
                                               from.itype != NN_jmp && from.itype != NN_retn
                                         : (from.itype == NN_jmp || from_branch) &&
                                               from.Op1.type == o_near &&
                                               to_ea(from.cs, from.Op1.addr) == instruction.ea;
                if (!matches)
                    graph[i].unknown_entry = true;
            }
        }
    }
    // The prefix budget counts preceding instructions. Reserve the query
    // separately so a new slice cannot shorten that established scan horizon.
    const size_t slice_limit = limit + 1;
    const auto slice = backward_flow_slice(graph, index.at(insn.ea), slice_limit);
    if (!slice)
        return std::nullopt;
    std::vector<insn_t> sliced_code;
    sliced_code.reserve(slice->original_indices.size());
    for (size_t i : slice->original_indices)
        sliced_code.push_back(code[i]);
    const auto transfer = [&](size_t i, Domain state)
    {
        const auto &instruction = sliced_code[i];
        const auto condition = x86_condition(instruction.itype);
        if (instruction.itype != NN_jmp &&
            !(condition && condition->use == X86ConditionUse::branch))
        {
            if constexpr (std::is_same_v<Domain, State>)
                state.step(instruction);
            else
                state = state.apply(
                    [&](State next)
                    {
                        next.step(instruction);
                        return next;
                    });
        }
        return state;
    };
    const auto states = bounded_dataflow<Domain>(slice->graph, slice_limit, 128, transfer);
    if (!states)
        return std::nullopt;
    FlowFact<Domain> result;
    result.state = (*states)[slice->query];
    if constexpr (std::is_same_v<Domain, AlternativeState>)
    {
        const auto refined =
            refine_branches(slice->graph, sliced_code, *states, slice_limit, 128, transfer);
        if (!refined)
            return std::nullopt;
        const auto &input = (*refined)[slice->query];
        result.reached = input.has_value();
        if (input)
            result.state = *input;
        else
            result.state = Domain{};
    }
    result.has_join = std::any_of(slice->graph.begin(), slice->graph.end(), [](const FlowNode &node)
                                  { return node.predecessors.size() > 1; });
    for (const auto &instruction : code)
        if (instruction.ea != insn.ea)
            result.support.push_back(instruction.ea);
    return result;
}

template <class Read>
std::optional<X86RegisterFact> flow_value(const insn_t &insn, size_t depth, Read read)
{
    const auto flow = flow_before(insn, depth);
    if (!flow)
        return std::nullopt;
    auto value = read(flow->state);
    if (!value && flow->has_join)
        if (const auto alternatives = flow_before<AlternativeState>(insn, depth))
            if (alternatives->reached)
                value = read(alternatives->state.common());
    return X86RegisterFact{value, flow->support};
}
} // namespace

// This relative-memory domain is for the explicit stream analysis only. In
// particular, it does not feed the native engine's automatic xref publisher.
void step_x86_context(x86_stream::Context &s, const insn_t &i)
{
    const auto barrier = [&] { s = {}; };
    if (!mode64(i) || !natad(i) || i.segpref || !x86_condition_prefix_supported(i) ||
        has_ti0(i.ea) || has_ti1(i.ea) || is_manual_insn(i.ea))
        return barrier();
    const auto cond = x86_condition(i.itype);
    if (i.itype == NN_nop || i.itype == NN_jmp || (cond && cond->use == X86ConditionUse::branch))
        return;
    const auto address = [&](const op_t &op) -> std::optional<x86_stream::Address>
    {
        if ((op.type != o_displ && op.type != o_phrase) || x86_index_reg(i, op) != R_none)
            return {};
        int base = x86_base_reg(i, op);
        if (base < R_ax || base > R_r15)
            return {};
        return s.origins[base - R_ax].add(op.type == o_phrase ? 0 : sval_t(op.addr));
    };
    const auto dst = register_slice(i.Op1), src = register_slice(i.Op2);
    const unsigned bits = unsigned(get_dtype_size(i.Op1.dtype) * 8);
    if (!valid_width(bits))
        return barrier();
    if (i.itype == NN_lea && dst.reg >= 0 && bits == 64)
    {
        s.assign(dst, {}, address(i.Op2));
        return;
    }
    if (i.itype == NN_imul && dst.reg >= 0)
    {
        // Only explicit-destination IMUL preserves unrelated registers.
        const auto shape = multiply_encoding(i);
        if (!shape || shape->full)
            return barrier();
        s.assign(dst, {});
        s.flags = UINT64_MAX;
        return;
    }
    if (i.Op3.type != o_void)
        return barrier();
    const auto value = [&](const op_t &op, const Slice &slice) -> std::optional<uint64_t>
    {
        if (op.type == o_imm)
            return State{}.read(op, bits);
        if (slice.reg >= 0)
            return s.read(slice);
        return s.load(address(op), unsigned(get_dtype_size(op.dtype) * 8));
    };
    const auto rhs = value(i.Op2, src);
    if (i.itype == NN_mov || i.itype == NN_movzx)
    {
        if (dst.reg >= 0)
        {
            const auto alias =
                src.reg >= 0 && src.width == 64 ? std::optional{s.origins[src.reg]} : std::nullopt;
            s.assign(dst, rhs, alias);
        }
        else if (i.itype == NN_mov && (i.Op1.type == o_displ || i.Op1.type == o_phrase) && rhs)
            s.store(address(i.Op1), bits, rhs);
        else
            return barrier();
        return;
    }
    const auto op = operation(i.itype);
    const bool same =
        dst.reg >= 0 && dst.reg == src.reg && dst.width == src.width && dst.offset == src.offset;
    if (op == Operation::compare || op == Operation::test)
    {
        s.compare(op, bits, value(i.Op1, dst), rhs, same);
        return;
    }
    if (dst.reg < 0 || (op != Operation::add && op != Operation::sub && op != Operation::bit_xor &&
                        op != Operation::bit_and && op != Operation::bit_or &&
                        op != Operation::rotate_left && op != Operation::rotate_right))
        return barrier();
    Flags flags;
    const auto result = transfer(op, bits, s.read(dst), rhs, same, flags);
    std::optional<x86_stream::Address> alias;
    if (bits == 64 && rhs && (op == Operation::add || op == Operation::sub))
    {
        const auto delta = int64_t(*rhs);
        if (delta != INT64_MIN)
            alias = s.origins[dst.reg].add(op == Operation::add ? delta : -delta);
    }
    s.assign(dst, result, alias);
    s.flags = x86_stream::completions(flags);
}

void invalidate_x86_oversized_owner_cache(uint64_t first, uint64_t end)
{
    auto &cache = oversized_owner_cache();
    std::lock_guard guard(cache.lock);
    if (cache.database != get_dbctx_id() || first >= end)
    {
        cache.owners.clear();
        cache.database = get_dbctx_id();
        return;
    }
    for (auto it = cache.owners.begin(); it != cache.owners.end();)
    {
        if (it->second.has_common(range_t(first, end)))
            it = cache.owners.erase(it);
        else
            ++it;
    }
}

x86_abstract::Flags analyze_x86_flags_before(const insn_t &insn, size_t depth)
{
    return analyze_x86_flag_fact_before(insn, depth).flags;
}

bool x86_condition_prefix_supported(const insn_t &insn)
{
    return !(insn.auxpref & (aux_lock | aux_rep | aux_repne));
}

X86FlagFact analyze_x86_flag_fact_before(const insn_t &insn, size_t depth)
{
    if (const auto flow = flow_before(insn, depth))
        return {flow->state.flags, flow->support};
    const auto prefix = prefix_before(insn, depth);
    State state;
    X86FlagFact result;
    for (auto it = prefix.rbegin(); it != prefix.rend(); ++it)
    {
        state.step(*it);
        result.support.push_back(it->ea);
    }
    result.flags = state.flags;
    return result;
}

X86ConditionFact analyze_x86_condition_before(const insn_t &insn, size_t depth)
{
    const auto flags = analyze_x86_flag_fact_before(insn, depth);
    X86ConditionFact result;
    result.flags = flags.flags;
    result.support = flags.support;
    const auto condition = x86_condition(insn.itype);
    if (!condition || !x86_condition_prefix_supported(insn))
        return result;
    result.value = evaluate(condition->condition, result.flags);
    if (!result.value)
        if (const auto flow = flow_before<AlternativeState>(insn, depth);
            flow && flow->has_join && flow->reached)
        {
            result.value = evaluate_alternatives(condition->condition, flow->state.states(),
                                                 [](const State &state) { return state.flags; });
            result.support = flow->support;
            result.alternatives = true;
            result.widened = flow->state.widened();
        }
    return result;
}

X86RegisterFact analyze_x86_register_before(const insn_t &insn, const op_t &operand, size_t depth)
{
    if (const auto flow =
            flow_value(insn, depth, [&](const State &state) { return state.read(operand); }))
        return *flow;
    const auto prefix = prefix_before(insn, depth);
    State state;
    X86RegisterFact result;
    for (auto it = prefix.rbegin(); it != prefix.rend(); ++it)
    {
        state.step(*it);
        result.support.push_back(it->ea);
    }
    result.value = state.read(operand);
    return result;
}

X86RegisterFact analyze_x86_stack_top_before(const insn_t &insn, size_t depth)
{
    const unsigned bits = mode64(insn) ? 64 : mode32(insn) ? 32 : 0;
    if (!bits || !natad(insn))
        return {};
    if (const auto flow =
            flow_value(insn, depth, [&](const State &state) { return state.read_stack_top(bits); }))
        return *flow;
    const auto prefix = prefix_before(insn, depth);
    State state;
    X86RegisterFact result;
    for (auto it = prefix.rbegin(); it != prefix.rend(); ++it)
    {
        state.step(*it);
        result.support.push_back(it->ea);
    }
    result.value = state.read_stack_top(bits);
    return result;
}

X86RegisterFact analyze_x86_memory_before(const insn_t &insn, uint64_t address, size_t depth)
{
    const unsigned bits = mode64(insn) ? 64 : mode32(insn) ? 32 : 0;
    if (!bits || !natad(insn) || !State::writable_word(address, bits))
        return {};
    if (const auto flow = flow_value(insn, depth, [&](const State &state)
                                     { return state.read_memory(address, bits); }))
        return *flow;
    const auto prefix = prefix_before(insn, depth);
    State state;
    X86RegisterFact result;
    for (auto it = prefix.rbegin(); it != prefix.rend(); ++it)
    {
        state.step(*it);
        result.support.push_back(it->ea);
    }
    result.value = state.read_memory(address, bits);
    return result;
}

X86TargetCover analyze_x86_push_targets_before(const insn_t &insn, size_t depth)
{
    if (const auto flow = flow_before<AlternativeState>(insn, depth))
    {
        if (!flow->reached)
        {
            X86TargetCover result;
            result.reason = "not_reached_in_refined_graph";
            result.support = flow->support;
            result.support.push_back(insn.ea);
            return result;
        }
        auto result = push_target_cover(insn, flow->state);
        result.support = flow->support;
        result.support.push_back(insn.ea);
        std::sort(result.support.begin(), result.support.end());
        return result;
    }
    X86TargetCover result;
    result.reason = "bounded_graph_unavailable";
    return result;
}

void append_x86_target_cover(std::map<std::string, std::string> &row, const X86TargetCover &cover)
{
    const auto hex = [](uint64_t value)
    {
        std::ostringstream out;
        out << "0x" << std::hex << value;
        return out.str();
    };
    std::string values, support;
    for (uint64_t value : cover.values)
        values += (values.empty() ? "" : ";") + hex(value);
    for (uint64_t address : cover.support)
    {
        insn_t instruction;
        if (decode_insn(&instruction, ea_t(address)) <= 0)
            continue;
        std::string bytes;
        static const char digits[] = "0123456789abcdef";
        for (size_t i = 0; i < instruction.size; ++i)
        {
            const auto value = get_byte(ea_t(address) + i);
            bytes += digits[value >> 4];
            bytes += digits[value & 15];
        }
        support += (support.empty() ? "" : ";") + hex(address) + ":" + bytes;
    }
    row["target_cover_status"] = !cover.available       ? "unavailable"
                                 : cover.complete       ? "complete"
                                 : cover.values.empty() ? "unresolved"
                                                        : "partial";
    row["target_cover_complete"] = cover.complete ? "true" : "false";
    row["target_cover_widened"] = cover.widened ? "true" : "false";
    row["target_cover_unknown_inputs"] = std::to_string(cover.unknown_inputs);
    row["target_cover_count"] = std::to_string(cover.values.size());
    row["target_cover_values"] = std::move(values);
    row["target_cover_support"] = std::move(support);
    row["target_cover_reason"] = cover.reason;
    row["target_cover_validation"] = "recomputed";
    row["target_cover_scope"] =
        "complete set covers every represented normal completion; member reachability is not asserted; no edge publication";
}

X86RegionInspection analyze_x86_region(uint64_t root, size_t node_limit, size_t round_limit,
                                       bool candidate_decode)
{
    X86RegionInspection result;
    result.root = root;
    result.candidate_decode = candidate_decode;
    node_limit = std::min<size_t>(node_limit, 128);
    round_limit = std::min<size_t>(round_limit, 128);
    const auto hex = [](uint64_t value)
    {
        std::ostringstream out;
        out << "0x" << std::hex << value;
        return out.str();
    };
    const auto bytes_at = [](ea_t address, size_t size)
    {
        static const char digits[] = "0123456789abcdef";
        std::string bytes;
        for (size_t i = 0; i < size; ++i)
        {
            const auto value = get_byte(address + i);
            bytes += digits[value >> 4];
            bytes += digits[value & 15];
        }
        return bytes;
    };
    if (PH.id != PLFM_386 || root == BADADDR || uint64_t(ea_t(root)) != root)
    {
        result.reason = "unsupported_request";
        return result;
    }
    const auto *segment = getseg(ea_t(root));
    if (!segment || segment->type == SEG_XTRN || !(segment->perm & SEGPERM_EXEC))
    {
        result.reason = "nonexecutable_or_external";
        return result;
    }
    if (segment->bitness != 1 && segment->bitness != 2)
    {
        result.reason = "unsupported_mode";
        return result;
    }
    result.address_bits = segment->bitness == 2 ? 64 : 32;
    const auto candidate_item = [](ea_t address)
    {
        const auto flags = get_flags(address);
        if (is_code(flags) || has_user_name(flags))
            return false;
        if (is_tail(flags))
        {
            const auto head = get_item_head(address);
            const auto head_flags = get_flags(head);
            return is_data(head_flags) && !has_user_name(head_flags);
        }
        return is_data(flags) || is_unknown(flags);
    };
    if (candidate_decode)
    {
        const auto flags = get_flags(ea_t(root));
        if (!is_data(flags) || !is_head(flags) || has_user_name(flags))
        {
            result.reason = "not_unlabeled_data_head";
            return result;
        }
    }
    const auto decode = [&](ea_t address, insn_t &instruction) -> std::string
    {
        if (address == BADADDR || getseg(address) != segment)
            return "segment_boundary";
        if (get_func(address))
            return "owned_code";
        const auto flags = get_flags(address);
        if (!candidate_decode && (!is_code(flags) || !is_head(flags)))
            return is_tail(flags) && is_code(get_flags(get_item_head(address)))
                       ? "interior_instruction_target"
                       : "not_existing_code_head";
        if (candidate_decode && !candidate_item(address))
            return "candidate_item_boundary";
        if (decode_insn(&instruction, address) <= 0 || !instruction.size || instruction.size > 15 ||
            address > BADADDR - instruction.size || address + instruction.size > segment->end_ea ||
            (!candidate_decode && get_item_end(address) != address + instruction.size))
            return "invalid_instruction_span";
        if ((result.address_bits == 64 && !mode64(instruction)) ||
            (result.address_bits == 32 &&
             (!mode32(instruction) ||
              uint64_t(address) + instruction.size > uint64_t(UINT32_MAX) + 1)))
            return "mode_boundary";
        for (size_t offset = 0; offset < instruction.size; ++offset)
        {
            if (get_func(address + offset))
                return "owned_code";
            if (!is_loaded(address + offset) ||
                (candidate_decode ? !candidate_item(address + offset)
                                  : get_item_head(address + offset) != address))
                return "invalid_instruction_span";
        }
        return {};
    };
    insn_t entry;
    result.reason = decode(ea_t(root), entry);
    if (!result.reason.empty())
        return result;
    result.available = true;
    if (!node_limit || !round_limit)
    {
        result.truncated = true;
        result.reason = !node_limit ? "node_limit" : "round_limit";
        return result;
    }
    struct Control
    {
        bool branch = false, jump = false, call = false, ret = false;
        std::string stop;
    };
    const auto control = [](const insn_t &instruction)
    {
        Control flow;
        const auto condition = x86_condition(instruction.itype);
        flow.branch = condition && condition->use == X86ConditionUse::branch;
        flow.jump = instruction.itype == NN_jmp;
        flow.call = is_call_insn(instruction);
        flow.ret = instruction.itype == NN_retn;
        if (condition && !x86_condition_prefix_supported(instruction))
            flow.stop = "unsupported_condition_prefix";
        else if ((instruction.itype == NN_lahf || instruction.itype == NN_sahf) &&
                 !exact_status_ah_encoding(instruction))
            flow.stop = "unsupported_status_ah_encoding";
        else if (accumulator_extension(instruction.itype) &&
                 !exact_accumulator_extension_encoding(instruction))
            flow.stop = "unsupported_accumulator_extension_encoding";
        else if (rotate_operation(operation(instruction.itype)) && (instruction.auxpref & aux_lock))
            flow.stop = "unsupported_locked_rotate";
        else if ((instruction.itype == NN_mul || instruction.itype == NN_imul) &&
                 !multiply_encoding(instruction))
            flow.stop = "unsupported_multiply_encoding";
        else if (instruction.itype == NN_bswap && get_dtype_size(instruction.Op1.dtype) != 4 &&
                 get_dtype_size(instruction.Op1.dtype) != 8 &&
                 !abstract_bswap16_fallthrough(instruction))
            flow.stop = "unsupported_bswap_width";
        else if (instruction.itype == NN_jmpni)
            flow.stop = "indirect_target";
        else if (instruction.Op1.type == o_far || instruction.itype == NN_callfi ||
                 instruction.itype == NN_jmpfi || (is_ret_insn(instruction) && !flow.ret) ||
                 instruction.itype == NN_int || instruction.itype == NN_int3 ||
                 instruction.itype == NN_into || instruction.itype == NN_syscall ||
                 instruction.itype == NN_sysenter || instruction.itype == NN_sysexit ||
                 instruction.itype == NN_sysret || instruction.itype == NN_xbegin ||
                 instruction.itype == NN_hlt || instruction.itype == NN_ud2)
            flow.stop = "unsupported_control";
        else if (flow.jump && instruction.Op1.type != o_near)
            flow.stop = "indirect_target";
        else if (flow.branch && instruction.Op1.type != o_near)
            flow.stop = "unsupported_control";
        else if (!flow.jump && !flow.branch && !flow.call && !flow.ret)
        {
            if (instruction.get_canon_feature(PH) & (CF_CALL | CF_JUMP | CF_STOP))
                flow.stop = "unsupported_control";
            for (const auto &operand : instruction.ops)
                if (operand.type == o_near || operand.type == o_far)
                    flow.stop = "unsupported_control";
        }
        return flow;
    };
    struct Link
    {
        ea_t source, target;
        std::string kind;
    };
    std::map<ea_t, insn_t> code{{entry.ea, entry}};
    std::deque<ea_t> pending{entry.ea};
    std::vector<Link> links;
    bool failed = false;
    const auto failure = [&](const std::string &reason, bool truncated)
    {
        if (!failed)
            result.reason = reason;
        failed = true;
        result.truncated |= truncated;
    };
    const auto frontier = [&](ea_t source, ea_t target, const std::string &reason)
    {
        result.edges.push_back({{"source", hex(source)},
                                {"target", hex(target)},
                                {"kind", "frontier"},
                                {"reason", reason}});
    };
    const auto successor = [&](ea_t source, ea_t target, const std::string &kind)
    {
        if (!code.count(target))
        {
            insn_t next;
            const auto reason = decode(target, next);
            if (!reason.empty())
            {
                frontier(source, target, reason);
                if (reason == "interior_instruction_target" || reason == "invalid_instruction_span")
                    failure(reason, false);
                return;
            }
            const auto after = code.lower_bound(target);
            if ((after != code.end() && target + next.size > after->first) ||
                (after != code.begin() &&
                 std::prev(after)->first + std::prev(after)->second.size > target))
            {
                frontier(source, target, "overlapping_instructions");
                failure("overlapping_instructions", false);
                return;
            }
            if (code.size() >= node_limit)
            {
                frontier(source, target, "node_limit");
                failure("node_limit", true);
                return;
            }
            code.emplace(target, next);
            pending.push_back(target);
        }
        links.push_back({source, target, kind});
        result.edges.push_back(
            {{"source", hex(source)}, {"target", hex(target)}, {"kind", kind}, {"reason", ""}});
    };
    while (!pending.empty())
    {
        const auto &instruction = code.at(pending.front());
        pending.pop_front();
        const auto flow = control(instruction);
        if (!flow.stop.empty())
        {
            frontier(instruction.ea, instruction.ea, flow.stop);
            continue;
        }
        if (flow.ret)
        {
            frontier(instruction.ea, instruction.ea, "return_target");
            continue;
        }
        if (flow.jump || flow.branch)
            successor(instruction.ea, to_ea(instruction.cs, instruction.Op1.addr),
                      flow.jump ? "direct-jump" : "conditional-taken");
        if (flow.call)
        {
            frontier(instruction.ea,
                     instruction.Op1.type == o_near ? to_ea(instruction.cs, instruction.Op1.addr)
                                                    : instruction.ea,
                     "call_target_not_followed");
            successor(instruction.ea, instruction.ea + instruction.size, "call-return");
        }
        else if (!flow.jump)
            successor(instruction.ea, instruction.ea + instruction.size, "fallthrough");
    }
    std::map<ea_t, size_t> index;
    std::vector<insn_t> instructions;
    for (const auto &[address, instruction] : code)
    {
        index.emplace(address, instructions.size());
        instructions.push_back(instruction);
    }
    std::vector<FlowNode> graph(code.size());
    graph[index.at(entry.ea)].unknown_entry = true;
    for (const auto &link : links)
    {
        auto &predecessors = graph[index.at(link.target)].predecessors;
        const auto source = index.at(link.source);
        if (std::find(predecessors.begin(), predecessors.end(), source) == predecessors.end())
            predecessors.push_back(source);
    }
    std::string support;
    for (const auto &instruction : instructions)
    {
        if (!support.empty())
            support += ';';
        support += hex(instruction.ea);
        auto &node = graph[index.at(instruction.ea)];
        std::set<std::pair<ea_t, int>> incoming;
        size_t examined = 0;
        bool exhausted = false;
        for (size_t offset = 0; offset < instruction.size && !exhausted; ++offset)
        {
            xrefblk_t xref;
            for (bool more = xref.first_to(instruction.ea + offset, XREF_ALL); more;
                 more = xref.next_to())
            {
                if (examined == 256)
                {
                    failure("incoming_reference_limit", true);
                    exhausted = true;
                    break;
                }
                ++examined;
                ++result.incoming_examined;
                incoming.emplace(xref.from, xref.type);
                if (!xref.iscode)
                    continue;
                if (offset)
                {
                    failure("interior_code_entry", false);
                    continue;
                }
                const int type = xref.type & XREF_MASK;
                const bool compatible = std::any_of(
                    links.begin(), links.end(),
                    [&](const Link &link)
                    {
                        return link.source == xref.from && link.target == instruction.ea &&
                               ((type == fl_F &&
                                 (link.kind == "fallthrough" || link.kind == "call-return")) ||
                                (type == fl_JN &&
                                 (link.kind == "direct-jump" || link.kind == "conditional-taken")));
                    });
                if (!compatible)
                    node.unknown_entry = true;
            }
        }
        std::string adjacency = "unknown", adjacent_bytes;
        const ea_t previous = prev_head(instruction.ea, segment->start_ea);
        const bool admitted_fallthrough =
            std::any_of(links.begin(), links.end(),
                        [&](const Link &link)
                        {
                            return link.source == previous && link.target == instruction.ea &&
                                   (link.kind == "fallthrough" || link.kind == "call-return");
                        });
        if (previous != BADADDR && !admitted_fallthrough && is_code(get_flags(previous)) &&
            is_head(get_flags(previous)))
        {
            insn_t before;
            if (decode_insn(&before, previous) > 0 && before.size &&
                previous <= BADADDR - before.size && previous + before.size == instruction.ea)
            {
                // A modeling frontier can still have architectural fallthrough
                // (for example LOOP or unsupported-width BSWAP). Its unknown
                // input must not disappear merely because that instruction
                // would not be propagated by this inspector.
                const bool fallthrough =
                    is_call_insn(before) ||
                    (!is_ret_insn(before) && before.itype != NN_jmp && before.itype != NN_jmpfi &&
                     !(before.get_canon_feature(PH) & CF_STOP));
                if (fallthrough)
                {
                    node.unknown_entry = true;
                    adjacency = hex(previous);
                    adjacent_bytes = bytes_at(previous, before.size);
                }
            }
        }
        std::string references;
        for (const auto &[source, type] : incoming)
        {
            if (!references.empty())
                references += ';';
            references += hex(source) + ':' + std::to_string(type);
        }
        result.nodes.push_back({{"site", hex(instruction.ea)},
                                {"size", std::to_string(instruction.size)},
                                {"bytes", bytes_at(instruction.ea, instruction.size)},
                                {"owner", "unknown"},
                                {"segment_start", hex(segment->start_ea)},
                                {"segment_end", hex(segment->end_ea)},
                                {"permissions", std::to_string(segment->perm)},
                                {"segment_bitness", std::to_string(segment->bitness)},
                                {"unknown_entry", node.unknown_entry ? "true" : "false"},
                                {"incoming", references},
                                {"adjacent", adjacency},
                                {"adjacent_bytes", adjacent_bytes},
                                {"flags_known", "0x0"},
                                {"flags_value", "0x0"}});
        result.nodes.back()["abstract_effect"] =
            abstract_bswap16_fallthrough(instruction) ? "undefined-register-result" : "";
        if (candidate_decode)
            result.nodes.back()["item"] = "candidate-bytes";
    }
    if (failed)
        return result;
    const auto states = bounded_dataflow<State>(graph, node_limit, round_limit,
                                                [&](size_t i, State state)
                                                {
                                                    const auto flow = control(instructions[i]);
                                                    if (!flow.stop.empty() || flow.call || flow.ret)
                                                        return State{};
                                                    if (!flow.jump && !flow.branch)
                                                        state.step(instructions[i]);
                                                    return state;
                                                });
    if (!states)
    {
        result.reason = "nonconvergence";
        return result;
    }
    result.converged = true;
    result.reason = candidate_decode ? "complete_candidate_byte_region" : "complete_bounded_region";
    std::optional<std::vector<std::optional<AlternativeState>>> alternatives;
    bool alternatives_attempted = false;
    const bool has_join = std::any_of(graph.begin(), graph.end(), [](const FlowNode &node)
                                      { return node.predecessors.size() > 1; });
    const auto ensure_alternatives = [&]()
    {
        if (!alternatives_attempted)
        {
            alternatives_attempted = true;
            const auto transfer = [&](size_t j, AlternativeState domain)
            {
                const auto flow = control(instructions[j]);
                if (!flow.stop.empty() || flow.call || flow.ret)
                    return AlternativeState{};
                if (!flow.jump && !flow.branch)
                    domain = domain.apply(
                        [&](State next)
                        {
                            next.step(instructions[j]);
                            return next;
                        });
                return domain;
            };
            if (const auto unfiltered =
                    bounded_dataflow<AlternativeState>(graph, node_limit, round_limit, transfer))
                alternatives = refine_branches(graph, instructions, *unfiltered, node_limit,
                                               round_limit, transfer);
        }
    };
    for (size_t i = 0; i < instructions.size(); ++i)
    {
        const auto &instruction = instructions[i];
        const auto &state = (*states)[i];
        const auto known = hex(state.flags.known), value = hex(state.flags.value);
        result.nodes[i]["flags_known"] = known;
        result.nodes[i]["flags_value"] = value;
        const auto condition = x86_condition(instruction.itype);
        if (condition && control(instruction).stop.empty())
        {
            auto outcome = evaluate(condition->condition, state.flags);
            bool alternative_decision = false, widened = false;
            if (!outcome && has_join)
            {
                ensure_alternatives();
                if (alternatives && (*alternatives)[i])
                {
                    outcome =
                        evaluate_alternatives(condition->condition, (*alternatives)[i]->states(),
                                              [](const State &input) { return input.flags; });
                    alternative_decision = outcome.has_value();
                    widened = (*alternatives)[i]->widened();
                }
            }
            std::map<std::string, std::string> row{
                {"site", hex(instruction.ea)},
                {"truth", candidate_decode ? "conditional-byte-decode" : "static-region-fact"},
                {"status", outcome ? "proved" : "unresolved"},
                {"outcome", outcome ? (*outcome ? "true" : "false") : "unknown"},
                {"kind", condition->use == X86ConditionUse::branch     ? "branch-condition"
                         : condition->use == X86ConditionUse::set_byte ? "setcc-value"
                                                                       : "cmov-condition"},
                {"flags_known", known},
                {"flags_value", value},
                {"condition_basis",
                 alternative_decision ? "universal-alternatives" : "joined-flags"},
                {"condition_widened", widened ? "true" : "false"},
                {"support", support}};
            if (condition->use == X86ConditionUse::branch)
            {
                row["taken"] = hex(to_ea(instruction.cs, instruction.Op1.addr));
                row["fallthrough"] = hex(instruction.ea + instruction.size);
                row["target"] = !outcome ? "unknown" : row[*outcome ? "taken" : "fallthrough"];
            }
            if (condition->use == X86ConditionUse::set_byte)
            {
                row["value"] = !outcome ? "unknown" : (*outcome ? "0x1" : "0x0");
                row["width_bits"] = "8";
            }
            result.records.push_back(std::move(row));
        }
        if (instruction.itype == NN_jmpni)
        {
            std::optional<uint64_t> target;
            const bool exact_register = exact_near_register_jump(instruction);
            const bool exact_stack = exact_near_stack_jump(instruction) &&
                                     State::stack_top(instruction, instruction.Op1);
            const auto direct_memory = exact_near_direct_memory_jump(instruction);
            const bool exact_memory =
                direct_memory && State::writable_word(*direct_memory, result.address_bits);
            if (exact_register)
            {
                target = state.read(instruction.Op1);
                if (!target && has_join)
                {
                    ensure_alternatives();
                    if (alternatives && (*alternatives)[i])
                        target = (*alternatives)[i]->common().read(instruction.Op1);
                }
            }
            else if (exact_stack)
            {
                target = state.read_stack_top(result.address_bits);
                if (!target && has_join)
                {
                    ensure_alternatives();
                    if (alternatives && (*alternatives)[i])
                        target = (*alternatives)[i]->common().read_stack_top(result.address_bits);
                }
            }
            else if (exact_memory)
            {
                target = state.read_memory(*direct_memory, result.address_bits);
                if (!target && has_join)
                {
                    ensure_alternatives();
                    if (alternatives && (*alternatives)[i])
                        target = (*alternatives)[i]->common().read_memory(*direct_memory,
                                                                          result.address_bits);
                }
            }
            result.records.push_back(
                {{"site", hex(instruction.ea)},
                 {"kind", "indirect-jump-target"},
                 {"truth", candidate_decode ? "conditional-byte-decode" : "static-region-fact"},
                 {"status", target ? "proved" : "unresolved"},
                 {"target", target ? hex(*target) : "unknown"},
                 {"target_proof", target ? (exact_stack    ? "local-stack-word"
                                            : exact_memory ? "local-memory-word"
                                                           : "register-definition")
                                         : "unresolved"},
                 {"source_kind", exact_stack                     ? "stack"
                                 : exact_memory                  ? "memory"
                                 : instruction.Op1.type == o_reg ? "register"
                                                                 : "other"},
                 {"admission", exact_register ? "exact-register-encoding"
                               : exact_stack  ? "exact-stack-top-encoding"
                               : exact_memory ? "exact-writable-memory-encoding"
                                              : "unresolved-encoding"},
                 {"width_bits", std::to_string(result.address_bits)},
                 {"publication", "none"},
                 {"support", support}});
        }
        if (instruction.itype != NN_push || !natad(instruction) ||
            (result.address_bits == 64 ? !op64(instruction) : !op32(instruction)))
            continue;
        const auto next = index.find(instruction.ea + instruction.size);
        if (next == index.end())
            continue;
        const auto &ret = instructions[next->second];
        if (ret.itype != NN_retn || !natad(ret) ||
            (result.address_bits == 64 ? !op64(ret) : !op32(ret)))
            continue;
        const auto adjustment = decode_x86_near_return_adjustment(ret);
        if (!adjustment)
            continue;
        classifier::instruction_t push_model, ret_model;
        push_model.address = instruction.ea;
        push_model.size = instruction.size;
        push_model.stack_width_bits = uint16_t(result.address_bits);
        ret_model.address = ret.ea;
        ret_model.size = ret.size;
        ret_model.stack_width_bits = uint16_t(result.address_bits);
        ret_model.kind = classifier::instruction_kind_t::return_instruction;
        ret_model.immediate = *adjustment;
        const auto &ret_node = graph[next->second];
        ret_model.alternate_predecessor = ret_node.unknown_entry ||
                                          ret_node.predecessors.size() != 1 ||
                                          ret_node.predecessors.front() != i;
        const auto read_target = [&](auto read)
        {
            auto value = read(state);
            if (!value && has_join)
            {
                ensure_alternatives();
                if (alternatives && (*alternatives)[i])
                    value = read((*alternatives)[i]->common());
            }
            return value;
        };
        classifier::target_proof_t target;
        if (instruction.Op1.type == o_imm)
        {
            push_model.kind = classifier::instruction_kind_t::push_immediate;
            const auto immediate = decode_x86_push_immediate(instruction, result.address_bits);
            if (!immediate)
                continue;
            push_model.immediate = *immediate;
            target.kind = classifier::target_proof_kind_t::immediate;
            target.value = *immediate;
        }
        else if (instruction.Op1.type == o_reg)
        {
            const auto slice = register_slice(instruction.Op1);
            push_model.kind = classifier::instruction_kind_t::push_register;
            push_model.source = {slice.reg, uint16_t(slice.offset), uint16_t(slice.width)};
            target.value =
                read_target([&](const State &input) { return input.read(instruction.Op1); });
            if (target.value)
            {
                target.kind = classifier::target_proof_kind_t::register_definition;
                target.registers.push_back(push_model.source);
                for (const auto &definition : instructions)
                    target.definitions.push_back(definition.ea);
            }
        }
        else if (instruction.Op1.type == o_mem || instruction.Op1.type == o_displ ||
                 instruction.Op1.type == o_phrase)
        {
            push_model.kind = classifier::instruction_kind_t::push_memory;
            if (State::stack_top(instruction, instruction.Op1))
            {
                push_model.source_is_stack_pointer = true;
                target.stack_top_source = true;
                target.value = read_target([&](const State &input)
                                           { return input.read_stack_top(result.address_bits); });
                if (target.value)
                {
                    target.kind = classifier::target_proof_kind_t::stack_definition;
                    for (const auto &definition : instructions)
                        target.definitions.push_back(definition.ea);
                }
            }
            else if (const auto address = state.memory_address(instruction, instruction.Op1);
                     address && State::writable_word(*address, result.address_bits))
            {
                target.source_address = *address;
                target.value =
                    read_target([&](const State &input)
                                { return input.read_memory(*address, result.address_bits); });
                if (target.value)
                {
                    target.kind = classifier::target_proof_kind_t::memory_definition;
                    for (const auto &definition : instructions)
                        target.definitions.push_back(definition.ea);
                }
            }
        }
        else
            continue;
        const auto transfer =
            classifier::classify_push_return(push_model, ret_model, result.address_bits, target);
        if (!transfer)
            continue;
        result.records.push_back(
            {{"site", hex(instruction.ea)},
             {"kind", "push-return"},
             {"truth", candidate_decode ? "conditional-byte-decode" : "static-region-fact"},
             {"status", target.value ? "proved" : "unresolved"},
             {"transfer", hex(ret.ea)},
             {"target", target.value ? hex(*target.value) : "unknown"},
             {"target_proof", target.kind == classifier::target_proof_kind_t::immediate
                                  ? "immediate"
                              : target.kind == classifier::target_proof_kind_t::register_definition
                                  ? "register-definition"
                              : target.kind == classifier::target_proof_kind_t::stack_definition
                                  ? "stack-definition"
                              : target.kind == classifier::target_proof_kind_t::memory_definition
                                  ? "memory-definition"
                                  : "unresolved"},
             {"width_bits", std::to_string(transfer->width_bits)},
             {"stack_delta_bytes", std::to_string(transfer->stack_delta_bytes)},
             {"stack_write_bytes", std::to_string(transfer->stack_write_bytes)},
             {"stack_write_offset_bytes", std::to_string(transfer->stack_write_offset_bytes)},
             {"flags_known", known},
             {"flags_value", value},
             {"support", support}});
        X86TargetCover cover;
        if (target.value)
        {
            cover.available = cover.complete = true;
            cover.values.push_back(*target.value);
            cover.reason = "current_scalar_target_fact";
        }
        else if (has_join)
        {
            ensure_alternatives();
            if (alternatives && (*alternatives)[i])
                cover = push_target_cover(instruction, *(*alternatives)[i]);
            else if (alternatives)
                cover.reason = "not_reached_in_refined_graph";
            else
                cover.reason = "alternative_nonconvergence";
        }
        else
            cover = push_target_cover(instruction, AlternativeState(state));
        for (const auto &definition : instructions)
            cover.support.push_back(definition.ea);
        append_x86_target_cover(result.records.back(), cover);
    }
    return result;
}

} // namespace chernobog::ida_analysis
