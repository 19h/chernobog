#include "x86_rules.hpp"
#include "common/warn_off.h"
#include <ida.hpp>
#include <idp.hpp>
#include <intel.hpp>
#include "common/warn_on.h"
#include <array>

namespace chernobog::symbolic
{
namespace
{
uint32_t size_of(const op_t &operand) { return uint32_t(get_dtype_size(operand.dtype)); }

bool is_memory(const op_t &operand)
{
    return operand.type == o_mem || operand.type == o_displ || operand.type == o_phrase;
}

bool is_general_register(const op_t &operand)
{
    return operand.type == o_reg && operand.reg <= R_dil;
}

bool is_vector_register(const op_t &operand)
{
    return operand.type == o_reg && ((operand.reg >= R_xmm0 && operand.reg <= R_xmm15) ||
                                     (operand.reg >= R_ymm0 && operand.reg <= R_ymm15));
}

class Rule
{
  public:
    Rule(Translator &translator, const insn_t &instruction)
        : t_(translator), i_(instruction), size_(mode64(instruction) ? 8 : 4),
          status_(translator.registers().floating_unit()
                      ? translator.registers().floating_unit()->status
                      : mr_none)
    {
    }

    void run()
    {
        switch (i_.itype)
        {
        case NN_push:
        {
            const uint32_t size = op16(i_) ? 2 : size_;
            push(b().resize_signed(read(i_.Op1), size * 8));
            return;
        }
        case NN_pop:
            write(i_.Op1, pop(size_of(i_.Op1)));
            return;
        case NN_leave:
        case NN_leavew:
        case NN_leaved:
        case NN_leaveq:
            write_register(R_sp, read_register(R_bp));
            write_register(R_bp, pop(size_));
            return;
        case NN_syscall:
        {
            const bool is_windows = inf_get_filetype() == f_PE;
            const uint32_t number = read_register(R_ax);
            Call call;
            call.name = "syscall";
            call.arguments.push_back({number, "number"});
            for (const int argument : is_windows
                                          ? std::vector<int>{R_r10, R_dx, R_r8, R_r9}
                                          : std::vector<int>{R_di, R_si, R_dx, R_r10, R_r8, R_r9})
                call.arguments.push_back({read_register(argument), ""});
            // Linux keeps all others.
            if (is_windows)
                call.spoiled = t_.registers().list_free();
            write_register(R_ax, t_.call_system(std::move(call), size_ * 8, number));
            return;
        }
        case NN_enter:
        case NN_enterw:
        case NN_enterd:
        case NN_enterq:
            push(read_register(R_bp));
            write_register(R_bp, read_register(R_sp));
            write_register(R_sp, b().calculate(Op::subtract, read_register(R_sp),
                                               b().number(size_ * 8, uint64_t(i_.Op1.value))));
            return;
        case NN_vzeroupper:
        case NN_vzeroall:
            for (const Place &place : t_.registers().list_ymm())
            {
                const uint32_t kept = i_.itype == NN_vzeroall ? 0 : 16;
                b().write(place.offset + kept, b().number((place.size - kept) * 8, 0));
            }
            return;
        case NN_lea:
            write(i_.Op1, b().resize(find_address(i_.Op2, false), size_of(i_.Op1) * 8));
            return;
        case NN_movzx:
            write(i_.Op1, b().resize(read(i_.Op2), size_of(i_.Op1) * 8));
            return;
        case NN_movsx:
        case NN_movsxd:
            write(i_.Op1, b().resize_signed(read(i_.Op2), size_of(i_.Op1) * 8));
            return;
        case NN_add:
        case NN_sub:
        case NN_and:
        case NN_or:
        case NN_xor:
        case NN_cmp:
        case NN_test:
        case NN_inc:
        case NN_dec:
        case NN_adc:
        case NN_sbb:
        case NN_neg:
        case NN_xadd:
        case NN_cmpxchg:
            calculate();
            return;
        case NN_not:
        {
            const uint32_t address = is_memory(i_.Op1) ? find_address(i_.Op1, true) : Step::none;
            const uint32_t old =
                address == Step::none ? read(i_.Op1) : b().load(address, size_of(i_.Op1) * 8);
            write(i_.Op1, address, b().invert(old));
            return;
        }
        case NN_clc:
        case NN_stc:
            set_flag(mr_cf, b().number(1, i_.itype == NN_stc));
            return;
        case NN_cmc:
            set_flag(mr_cf, b().invert(flag(mr_cf)));
            return;
        case NN_cld:
        case NN_std:
            if (const mreg_t name = t_.registers().direction(); name != mr_none)
                set_flag(name, b().number(1, i_.itype == NN_std));
            return;
        case NN_pushfw:
        case NN_pushf:
        case NN_pushfd:
        case NN_pushfq:
            push_flags();
            return;
        case NN_popfw:
        case NN_popf:
        case NN_popfd:
        case NN_popfq:
            pop_flags();
            return;
        case NN_cwd:
        case NN_cdq:
        case NN_cqo:
        {
            const uint32_t size = i_.itype == NN_cwd ? 2 : i_.itype == NN_cdq ? 4 : 8;
            const uint32_t value = t_.read(reg2mreg(R_ax), size);
            t_.write(reg2mreg(R_dx),
                     b().calculate(Op::shift_right_signed, value, b().number(8, size * 8 - 1)));
            return;
        }
        case NN_bt:
        case NN_btc:
        case NN_btr:
        case NN_bts:
            test_bit();
            return;
        case NN_bsf:
        case NN_bsr:
            find_bit();
            return;
        case NN_sar:
            shift();
            return;
        case NN_shld:
        case NN_shrd:
            shift_two();
            return;
        case NN_xlat:
        {
            const uint32_t place = b().resize(t_.read(reg2mreg(R_ax), 1), size_ * 8);
            const uint32_t address = b().calculate(Op::add, read_register(R_bx), place);
            t_.write(reg2mreg(R_ax), b().load(add_segment(address), 8));
            return;
        }
        case NN_rcl:
        case NN_rcr:
            rotate();
            return;
        case NN_adcx:
        case NN_adox:
        {
            const mreg_t name = i_.itype == NN_adcx ? mr_cf : mr_of;
            const uint32_t bits = size_of(i_.Op1) * 8;
            // One more bit gets the carry.
            const uint32_t sum =
                b().calculate(Op::add,
                              b().calculate(Op::add, b().resize(read(i_.Op1), bits + 1),
                                            b().resize(read(i_.Op2), bits + 1)),
                              b().resize(flag(name), bits + 1));
            set_flag(name, b().extract(sum, bits, 1));
            write(i_.Op1, b().extract(sum, 0, bits));
            return;
        }
        case NN_crc32:
        {
            const uint32_t value = read(i_.Op2);
            const uint32_t old = t_.read(reg2mreg(i_.Op1.reg), 4);
            // The result has 32 bits, also where the register has more.
            const uint32_t result =
                b().named(32, "_mm_crc32_u" + std::to_string(b().bits_of(value)), {old, value});
            write(i_.Op1, b().resize(result, size_of(i_.Op1) * 8));
            return;
        }
        case NN_pdep:
        case NN_pext:
        {
            const uint32_t bits = size_of(i_.Op1) * 8;
            const std::string name = i_.itype == NN_pdep ? "_pdep_u" : "_pext_u";
            const uint32_t value = read(i_.Op2), mask = read(i_.Op3);
            write(i_.Op1, b().named(bits, name + std::to_string(bits), {value, mask}));
            return;
        }
        case NN_sarx:
        case NN_shlx:
        case NN_shrx:
        {
            const uint32_t value = read(i_.Op2), distance = read(i_.Op3);
            const uint32_t bits = b().bits_of(value);
            write(i_.Op1,
                  b().calculate(i_.itype == NN_shlx   ? Op::shift_left
                                : i_.itype == NN_shrx ? Op::shift_right
                                                      : Op::shift_right_signed,
                                value,
                                b().calculate(Op::bit_and, distance, b().number(bits, bits - 1))));
            return;
        }
        case NN_mulx:
        {
            const uint32_t size = size_of(i_.Op1), bits = size * 8;
            const uint32_t first = b().resize(t_.read(reg2mreg(R_dx), size), 2 * bits);
            const uint32_t second = b().resize(read(i_.Op3), 2 * bits);
            const uint32_t product = b().calculate(Op::multiply, first, second);
            // When both are the same register, it has the upper half afterwards.
            write(i_.Op2, b().extract(product, 0, bits));
            write(i_.Op1, b().extract(product, bits, bits));
            return;
        }
        case NN_andn:
        case NN_bextr:
        case NN_blsi:
        case NN_blsmsk:
        case NN_blsr:
        case NN_bzhi:
            choose_bits();
            return;
        case NN_cmpxchg8b:
        case NN_cmpxchg16b:
            exchange_two();
            return;
        case NN_ptest:
        case NN_vptest:
        {
            const uint32_t first = read(i_.Op1), second = read(i_.Op2);
            const uint32_t others = b().calculate(Op::bit_not, first);
            set_flag(mr_zf, b().is_zero(b().calculate(Op::bit_and, first, second)));
            set_flag(mr_cf, b().is_zero(b().calculate(Op::bit_and, others, second)));
            for (const mreg_t name : {mr_of, mr_sf, mr_pf})
                set_flag(name, b().number(1, 0));
            return;
        }
        case NN_pcmpestri:
        case NN_pcmpestrm:
        case NN_pcmpistri:
        case NN_pcmpistrm:
        case NN_vpcmpestri:
        case NN_vpcmpestrm:
        case NN_vpcmpistri:
        case NN_vpcmpistrm:
            compare_text();
            return;
        case NN_cmova:
        case NN_cmovb:
        case NN_cmovbe:
        case NN_cmovg:
        case NN_cmovge:
        case NN_cmovl:
        case NN_cmovle:
        case NN_cmovnb:
        case NN_cmovno:
        case NN_cmovnp:
        case NN_cmovns:
        case NN_cmovnz:
        case NN_cmovo:
        case NN_cmovp:
        case NN_cmovs:
        case NN_cmovz:
        {
            // 32 bits always clear the others, and memory is always read.
            const uint32_t condition = find_condition(), value = read(i_.Op2);
            write(i_.Op1, b().choose(condition, value, read(i_.Op1)));
            return;
        }
        case NN_finit:
        case NN_fninit:
            t_.write(status_, b().number(16, 0));
            return;
        case NN_fclex:
        case NN_fnclex:
            // C0 to C3 and the top of the stack stay.
            t_.write_status_rest(
                b().calculate(Op::bit_and, t_.read(status_, 2), b().number(16, 0x7f00)));
            return;
        case NN_fstenv:
        case NN_fnstenv:
        case NN_fsave:
        case NN_fnsave:
            save_x87();
            return;
        case NN_fldenv:
        case NN_frstor:
        {
            const uint32_t address = find_address(i_.Op1, true);
            const uint32_t control = b().load(address, 16);
            const uint32_t status = b().load(b().move(address, op16(i_) ? 2 : 4), 16);
            Translator::Effects effects;
            // Another top of the stack gives other registers to ST(0) and the rest.
            effects.changes_x87 = effects.reads_memory = true;
            t_.forget(i_.itype == NN_frstor ? "frstor" : "fldenv", effects);
            t_.write(status_, summarize(status, control));
            return;
        }
        default:
            // The others only move something.
            write(i_.Op1, read(i_.Op2));
            return;
        }
    }

    // Bits 7 and 15 of the status word tell whether there is an exception that the control word
    // does not mask. The processor never loads them.
    uint32_t summarize(uint32_t status, uint32_t control)
    {
        const uint32_t is_allowed = b().calculate(Op::bit_not, b().extract(control, 0, 6));
        const uint32_t is_pending = b().invert(
            b().is_zero(b().calculate(Op::bit_and, b().extract(status, 0, 6), is_allowed)));
        return b().join(is_pending, b().join(b().extract(status, 8, 7),
                                             b().join(is_pending, b().extract(status, 0, 7))));
    }

    // The environment has the status word, which is known, between others that are not. The
    // registers of FSAVE follow.
    void save_x87()
    {
        const bool has_registers = i_.itype == NN_fsave || i_.itype == NN_fnsave;
        const uint32_t word = op16(i_) ? 2 : 4, size = 7 * word + (has_registers ? 80 : 0);
        const uint32_t address = find_address(i_.Op1, true), status = t_.read(status_, 2);
        const auto forget = [&](uint32_t from, uint32_t end)
        {
            for (; from < end; from += Number::most_bits / 8)
                b().store(b().move(address, from),
                          b().outside(std::min(Number::most_bits, (end - from) * 8),
                                      has_registers ? "fnsave" : "fnstenv", {}));
        };
        forget(0, word);
        b().store(b().move(address, word), status);
        forget(word + 2, size);
        // FSTENV masks all exceptions afterwards.
        t_.write(status_,
                 has_registers ? b().number(16, 0) : summarize(status, b().number(16, 63)));
    }

    // What the microcode of an x87 instruction does not tell.
    void add_status()
    {
        switch (i_.itype)
        {
        case NN_fxam:
            t_.write(status_, b().outside(16, "fxam", {}));
            return;
        case NN_fldcw:
            if (is_memory(i_.Op1) && natad(i_))
                t_.write(status_,
                         summarize(t_.read(status_, 2), b().load(find_address(i_.Op1, true), 16)));
            return;
        case NN_fcom:
        case NN_fcom2:
        case NN_fcomp:
        case NN_fcomp3:
        case NN_fcomp5:
        case NN_fcompp:
        case NN_ficom:
        case NN_ficomp:
        case NN_ftst:
        case NN_fucom:
        case NN_fucomp:
        case NN_fucompp:
        case NN_fcomi:
        case NN_fcomip:
        case NN_fucomi:
        case NN_fucomip:
        case NN_fcmovb:
        case NN_fcmove:
        case NN_fcmovbe:
        case NN_fcmovu:
        case NN_fcmovnb:
        case NN_fcmovne:
        case NN_fcmovnbe:
        case NN_fcmovnu:
            // C1, the exceptions, and the top of the stack.
            t_.write_status_rest(b().outside(16, "x87_status", {}));
            return;
        default:
            return;
        }
    }

    void forget(const op_t &operand, const std::string &name)
    {
        const uint32_t value = b().outside(size_of(operand) * 8, name, {});
        b().store(find_address(operand, true), value);
    }

    uint32_t find_target()
    {
        if (i_.itype != NN_retn)
            return read(i_.Op1);
        const uint32_t target = pop(size_);
        // The number is the size of the arguments.
        if (i_.Op1.type == o_imm && i_.Op1.value != 0)
            write_register(R_sp, b().move(read_register(R_sp), uint64_t(i_.Op1.value)));
        return target;
    }

    uint32_t find_condition()
    {
        const auto either = [&](uint32_t first, uint32_t second)
        { return b().calculate(Op::bit_or, first, second); };
        const auto is_less = [&]
        {
            const uint32_t sign = flag(mr_sf), overflow = flag(mr_of);
            return b().calculate(Op::bit_xor, sign, overflow);
        };
        switch (i_.itype)
        {
        case NN_jo:
        case NN_cmovo:
            return flag(mr_of);
        case NN_jno:
        case NN_cmovno:
            return b().invert(flag(mr_of));
        case NN_jb:
        case NN_jc:
        case NN_jnae:
        case NN_cmovb:
            return flag(mr_cf);
        case NN_jae:
        case NN_jnb:
        case NN_jnc:
        case NN_cmovnb:
            return b().invert(flag(mr_cf));
        case NN_je:
        case NN_jz:
        case NN_cmovz:
            return flag(mr_zf);
        case NN_jne:
        case NN_jnz:
        case NN_cmovnz:
            return b().invert(flag(mr_zf));
        case NN_jbe:
        case NN_jna:
        case NN_cmovbe:
            return either(flag(mr_cf), flag(mr_zf));
        case NN_ja:
        case NN_jnbe:
        case NN_cmova:
            return b().invert(either(flag(mr_cf), flag(mr_zf)));
        case NN_js:
        case NN_cmovs:
            return flag(mr_sf);
        case NN_jns:
        case NN_cmovns:
            return b().invert(flag(mr_sf));
        case NN_jp:
        case NN_jpe:
        case NN_cmovp:
            return flag(mr_pf);
        case NN_jnp:
        case NN_jpo:
        case NN_cmovnp:
            return b().invert(flag(mr_pf));
        case NN_jl:
        case NN_jnge:
        case NN_cmovl:
            return is_less();
        case NN_jge:
        case NN_jnl:
        case NN_cmovge:
            return b().invert(is_less());
        case NN_jle:
        case NN_jng:
        case NN_cmovle:
            return either(flag(mr_zf), is_less());
        default:
            // JG, JNLE and CMOVG.
            return b().invert(either(flag(mr_zf), is_less()));
        }
    }

  private:
    Builder &b() { return t_.builder(); }
    uint32_t read_register(int number) { return t_.read(reg2mreg(number), size_); }
    void write_register(int number, uint32_t step) { t_.write(reg2mreg(number), step); }

    uint32_t read(const op_t &operand)
    {
        const uint32_t size = size_of(operand);
        if (operand.type == o_imm)
            return t_.immediate(size * 8, uint64_t(operand.value));
        if (operand.type == o_reg)
            return t_.read(reg2mreg(operand.reg), size);
        return b().load(find_address(operand, true), size * 8);
    }

    void write(const op_t &operand, uint32_t step)
    {
        if (operand.type == o_reg)
            t_.write(reg2mreg(operand.reg), step);
        else
            b().store(find_address(operand, true), step);
    }

    void push(uint32_t value)
    {
        const uint32_t top = b().calculate(Op::subtract, read_register(R_sp),
                                           b().number(size_ * 8, b().bits_of(value) / 8));
        b().store(top, value);
        write_register(R_sp, top);
    }

    uint32_t pop(uint32_t size)
    {
        const uint32_t top = read_register(R_sp);
        const uint32_t value = b().load(top, size * 8);
        write_register(R_sp, b().move(top, size));
        return value;
    }

    uint32_t find_address(const op_t &operand, bool has_segment)
    {
        const uint32_t bits = size_ * 8;
        // For a number alone, IDA leaves something else at the place of the base register.
        const int base = operand.type == o_mem ? int(R_none) : x86_base_reg(i_, operand);
        const int index = x86_index_reg(i_, operand);
        uint32_t address = t_.constant(bits, uint64_t(operand.addr));
        const auto add = [&](uint32_t part) { address = b().calculate(Op::add, address, part); };
        if (base != R_none)
            add(read_register(base));
        if (index != R_none)
            add(b().calculate(Op::shift_left, read_register(index),
                              b().number(8, uint64_t(x86_scale(operand)))));
        // LEA does not use the segment.
        return has_segment ? add_segment(address) : address;
    }

    // The address in FS or GS when the instruction says so.
    uint32_t add_segment(uint32_t address)
    {
        if (i_.segpref != R_fs && i_.segpref != R_gs)
            return address;
        const RegisterMap &registers = t_.registers();
        const std::optional<Place> &start =
            i_.segpref == R_fs ? registers.fs_base() : registers.gs_base();
        return b().calculate(Op::add, address, b().read(*start));
    }

    uint32_t flag(mreg_t name) { return b().extract(t_.read(name, 1), 0, 1); }

    void set_flag(mreg_t name, uint32_t condition)
    {
        if (keeps_flags_ != Step::none)
            condition = b().choose(keeps_flags_, flag(name), condition);
        t_.write(name, b().resize(condition, 8));
    }

    // The processor can leave anything there.
    void forget_flags(std::initializer_list<mreg_t> names)
    {
        for (const mreg_t name : names)
            set_flag(name, b().undefined(1));
    }

    uint32_t sign_of(uint32_t step) { return b().extract(step, b().bits_of(step) - 1, 1); }

    // The flags that tell something about the result.
    void set_result_flags(uint32_t result)
    {
        set_flag(mr_zf, b().is_zero(result));
        set_flag(mr_sf, sign_of(result));
        set_flag(mr_pf, b().calculate(Op::parity, result));
    }

    // The address of the first operand, or `Step::none` for a register, and the old value.
    std::pair<uint32_t, uint32_t> read_target()
    {
        if (!is_memory(i_.Op1))
            return {Step::none, read(i_.Op1)};
        const uint32_t address = find_address(i_.Op1, true);
        return {address, b().load(address, size_of(i_.Op1) * 8)};
    }

    // The flags with their places in EFLAGS.
    std::array<std::pair<mreg_t, uint32_t>, 6> list_flags() const
    {
        return {{{mr_cf, 0},
                 {mr_pf, 2},
                 {mr_zf, 6},
                 {mr_sf, 7},
                 {t_.registers().direction(), 10},
                 {mr_of, 11}}};
    }

    void push_flags()
    {
        const uint32_t bits = op16(i_) ? 16 : size_ * 8;
        uint64_t known = 0;
        for (const auto &[name, place] : list_flags())
            if (name != mr_none)
                known |= uint64_t(1) << place;
        // The others, such as the one for the carry out of four bits.
        uint32_t value = b().calculate(Op::bit_and, b().outside(bits, "__readeflags", {}),
                                       b().number(bits, ~known));
        for (const auto &[name, place] : list_flags())
            if (name != mr_none)
                value = b().calculate(Op::bit_or, value,
                                      b().calculate(Op::shift_left, b().resize(flag(name), bits),
                                                    b().number(8, place)));
        push(value);
    }

    void pop_flags()
    {
        const uint32_t value = pop(op16(i_) ? 2 : size_);
        Call call;
        call.kind = Call::Kind::instruction;
        call.name = "__writeeflags";
        call.arguments.push_back({value, ""});
        call.reads_memory = call.writes_memory = false;
        b().call(std::move(call));
        for (const auto &[name, place] : list_flags())
            if (name != mr_none)
                set_flag(name, b().extract(value, place, 1));
    }

    // BT and the others that also change the bit.
    void test_bit()
    {
        const uint32_t bits = size_of(i_.Op1) * 8;
        uint32_t distance =
            i_.Op2.type == o_imm ? b().number(bits, uint64_t(i_.Op2.value)) : read(i_.Op2);
        uint32_t address = Step::none, old;
        if (is_memory(i_.Op1))
        {
            address = find_address(i_.Op1, true);
            if (i_.Op2.type == o_reg)
            {
                // It has a sign and can lead to other words in both directions.
                const uint32_t shift = bits == 16 ? 4 : bits == 32 ? 5 : 6;
                const uint32_t words =
                    b().calculate(Op::shift_right_signed, distance, b().number(8, shift));
                address =
                    b().calculate(Op::add, address,
                                  b().calculate(Op::shift_left, b().resize_signed(words, size_ * 8),
                                                b().number(8, shift - 3)));
            }
            old = b().load(address, bits);
        }
        else
            old = read(i_.Op1);
        distance = b().calculate(Op::bit_and, distance, b().number(bits, bits - 1));
        const uint32_t bit = b().extract(b().calculate(Op::shift_right, old, distance), 0, 1);
        const uint32_t mask = b().calculate(Op::shift_left, b().number(bits, 1), distance);
        set_flag(mr_cf, bit);
        forget_flags({mr_of, mr_sf, mr_pf});
        if (i_.itype == NN_bt)
            return;
        write(i_.Op1, address,
              i_.itype == NN_bts ? b().calculate(Op::bit_or, old, mask)
              : i_.itype == NN_btc
                  ? b().calculate(Op::bit_xor, old, mask)
                  : b().calculate(Op::bit_and, old, b().calculate(Op::bit_not, mask)));
    }

    // BSF and BSR. The register stays as it is, with all its bits, when there is no one.
    void find_bit()
    {
        const uint32_t value = read(i_.Op2), bits = b().bits_of(value);
        const uint32_t is_empty = b().is_zero(value);
        const uint32_t all = bits == 32 ? size_ * 8 : bits;
        const uint32_t old = t_.read(reg2mreg(i_.Op1.reg), all / 8);
        const uint32_t place = i_.itype == NN_bsf
                                   ? b().calculate(Op::trailing_zeros, value)
                                   : b().calculate(Op::subtract, b().number(bits, bits - 1),
                                                   b().calculate(Op::leading_zeros, value));
        t_.write(reg2mreg(i_.Op1.reg), b().choose(is_empty, old, b().resize(place, all)));
        set_flag(mr_zf, is_empty);
        forget_flags({mr_cf, mr_of, mr_sf, mr_pf});
    }

    // The distance of a shift, in CL or as a number. No flag changes when it is zero.
    uint32_t read_distance(const op_t &operand, uint32_t bits)
    {
        const uint32_t mask = bits == 64 ? 63 : 31;
        if (operand.type == o_imm)
        {
            const uint64_t number = uint64_t(operand.value) & mask;
            if (number == 0)
                keeps_flags_ = b().number(1, 1);
            return b().number(8, number);
        }
        const uint32_t distance =
            b().calculate(Op::bit_and, t_.read(reg2mreg(R_cx), 1), b().number(8, mask));
        keeps_flags_ = b().is_zero(distance);
        return distance;
    }

    // Only a shift by one bit sets the overflow.
    void set_shift_overflow(uint32_t distance, uint32_t overflow)
    {
        const uint32_t is_one = b().calculate(Op::equal, distance, b().number(8, 1));
        set_flag(mr_of, b().choose(is_one, overflow, b().undefined(1)));
    }

    // SAR. The distance can be larger than the operand, and then the sign moves out.
    void shift()
    {
        const auto [address, old] = read_target();
        const uint32_t distance = read_distance(i_.Op2, b().bits_of(old));
        const uint32_t before = b().calculate(Op::subtract, distance, b().number(8, 1));
        const uint32_t result = b().calculate(Op::shift_right_signed, old, distance);
        set_flag(mr_cf, b().extract(b().calculate(Op::shift_right_signed, old, before), 0, 1));
        set_shift_overflow(distance, b().number(1, 0));
        set_result_flags(result);
        write(i_.Op1, address, result);
    }

    // SHLD and SHRD. The bits that come in are from the second operand.
    void shift_two()
    {
        const bool is_left = i_.itype == NN_shld;
        const auto [address, old] = read_target();
        const uint32_t bits = b().bits_of(old), others = read(i_.Op2);
        const uint32_t distance = read_distance(i_.Op3, bits);
        const uint32_t rest = b().calculate(Op::subtract, b().number(8, bits), distance);
        const uint32_t before = b().calculate(Op::subtract, distance, b().number(8, 1));
        const auto move = [&](uint32_t value, bool to_left, uint32_t by)
        { return b().calculate(to_left ? Op::shift_left : Op::shift_right, value, by); };
        const uint32_t result =
            b().calculate(Op::bit_or, move(old, is_left, distance), move(others, !is_left, rest));
        // The processor does not tell what happens when 16 bits move too far. The flags do not
        // have to fit the result then.
        const uint32_t is_too_far = bits == 16
                                        ? b().calculate(Op::below, b().number(8, 16), distance)
                                        : uint32_t(Step::none);
        const auto unless_too_far = [&](uint32_t value)
        {
            return is_too_far == Step::none
                       ? value
                       : b().choose(is_too_far, b().undefined(b().bits_of(value)), value);
        };
        set_flag(mr_cf,
                 unless_too_far(b().extract(move(old, false, is_left ? rest : before), 0, 1)));
        set_shift_overflow(distance, sign_of(b().calculate(Op::bit_xor, old, result)));
        set_flag(mr_zf, unless_too_far(b().is_zero(result)));
        set_flag(mr_sf, unless_too_far(sign_of(result)));
        set_flag(mr_pf, unless_too_far(b().calculate(Op::parity, result)));
        write(i_.Op1, address, unless_too_far(result));
    }

    // RCL and RCR. The carry is one more bit above the others.
    void rotate()
    {
        const bool is_left = i_.itype == NN_rcl;
        const auto [address, old] = read_target();
        const uint32_t bits = b().bits_of(old), carry = flag(mr_cf);
        const uint32_t distance = read_distance(i_.Op2, bits);
        const uint32_t whole = b().join(carry, old);
        const uint32_t length = b().number(8, bits + 1);
        const uint32_t part = b().calculate(Op::remainder, distance, length);
        const uint32_t rest = b().calculate(Op::subtract, length, part);
        const uint32_t moved =
            b().calculate(Op::bit_or, b().calculate(Op::shift_left, whole, is_left ? part : rest),
                          b().calculate(Op::shift_right, whole, is_left ? rest : part));
        const uint32_t result = b().extract(moved, 0, bits);
        set_flag(mr_cf, b().extract(moved, bits, 1));
        set_shift_overflow(distance, sign_of(b().calculate(Op::bit_xor, old, result)));
        write(i_.Op1, address, result);
    }

    // The instructions of BMI1 and BMI2 that set flags.
    void choose_bits()
    {
        const uint32_t bits = size_of(i_.Op1) * 8;
        const uint32_t value = read(i_.Op2);
        const auto invert = [&](uint32_t step) { return b().calculate(Op::bit_not, step); };
        // Ones from this place on. There are none when it is behind the last bit.
        const auto ones_from = [&](uint32_t place)
        { return b().calculate(Op::shift_left, invert(b().number(bits, 0)), place); };
        const uint32_t less = b().calculate(Op::subtract, value, b().number(bits, 1));
        uint32_t result, carry = b().number(1, 0);
        switch (i_.itype)
        {
        case NN_andn:
            result = b().calculate(Op::bit_and, invert(value), read(i_.Op3));
            break;
        case NN_bextr:
        {
            const uint32_t control = read(i_.Op3);
            const uint32_t moved =
                b().calculate(Op::shift_right, value, b().extract(control, 0, 8));
            result =
                b().calculate(Op::bit_and, moved, invert(ones_from(b().extract(control, 8, 8))));
            break;
        }
        case NN_blsi:
            result = b().calculate(Op::bit_and, value, b().calculate(Op::negate, value));
            carry = b().invert(b().is_zero(value));
            break;
        case NN_blsmsk:
            result = b().calculate(Op::bit_xor, value, less);
            carry = b().is_zero(value);
            break;
        case NN_blsr:
            result = b().calculate(Op::bit_and, value, less);
            carry = b().is_zero(value);
            break;
        default:
        {
            // BZHI.
            const uint32_t place = b().extract(read(i_.Op3), 0, 8);
            result = b().calculate(Op::bit_and, value, invert(ones_from(place)));
            carry = b().calculate(Op::below, b().number(8, bits - 1), place);
            break;
        }
        }
        set_flag(mr_cf, carry);
        set_flag(mr_of, b().number(1, 0));
        set_flag(mr_zf, b().is_zero(result));
        set_flag(mr_sf, i_.itype == NN_bextr ? b().undefined(1) : sign_of(result));
        forget_flags({mr_pf});
        write(i_.Op1, result);
    }

    // CMPXCHG8B and CMPXCHG16B. Only one flag changes.
    void exchange_two()
    {
        const uint32_t size = size_of(i_.Op1) / 2, bits = size * 8;
        const uint32_t address = find_address(i_.Op1, true);
        const uint32_t old = b().load(address, 2 * bits);
        const auto read_two = [&](int high, int low)
        { return b().join(t_.read(reg2mreg(high), size), t_.read(reg2mreg(low), size)); };
        const uint32_t is_equal = b().calculate(Op::equal, old, read_two(R_dx, R_ax));
        const uint32_t wanted = read_two(R_cx, R_bx);
        for (const auto &[number, from] : {std::pair(int(R_ax), 0u), std::pair(int(R_dx), bits)})
            write_register(number, b().choose(is_equal, read_register(number),
                                              b().resize(b().extract(old, from, bits), size_ * 8)));
        set_flag(mr_zf, is_equal);
        b().store(address, b().choose(is_equal, wanted, old));
    }

    // Strings in vectors, with a zero at the end or with their lengths in EAX and EDX. The
    // results have only names here. They are those of the functions in C.
    void compare_text()
    {
        bool has_lengths = false, is_mask = false;
        switch (i_.itype)
        {
        case NN_pcmpestrm:
        case NN_vpcmpestrm:
            is_mask = true;
            [[fallthrough]];
        case NN_pcmpestri:
        case NN_vpcmpestri:
            has_lengths = true;
            break;
        case NN_pcmpistrm:
        case NN_vpcmpistrm:
            is_mask = true;
            break;
        default:
            break;
        }
        const uint32_t size = op64(i_) ? 8 : 4;
        std::vector<uint32_t> of{read(i_.Op1)};
        if (has_lengths)
            of.push_back(t_.read(reg2mreg(R_ax), size));
        of.push_back(read(i_.Op2));
        if (has_lengths)
            of.push_back(t_.read(reg2mreg(R_dx), size));
        of.push_back(b().number(8, uint64_t(i_.Op3.value)));
        const std::string name = has_lengths ? "_mm_cmpestr" : "_mm_cmpistr";
        for (const auto &[flag, letter] : {std::pair(mr_cf, "c"), std::pair(mr_zf, "z"),
                                           std::pair(mr_sf, "s"), std::pair(mr_of, "o")})
            set_flag(flag, b().named(1, name + letter, of));
        set_flag(mr_pf, b().number(1, 0));
        if (is_mask)
            t_.write(reg2mreg(R_xmm0), b().named(128, name + "m", of));
        else
            t_.write(reg2mreg(R_cx), b().named(32, name + "i", of));
    }

    // Everything that sets the flags.
    void calculate()
    {
        const bool is_step = i_.itype == NN_inc || i_.itype == NN_dec;
        const uint32_t bits = size_of(i_.Op1) * 8;
        const auto [address, old] = read_target();
        op_t accumulator = i_.Op1;
        accumulator.type = o_reg;
        accumulator.reg = R_ax;
        // NEG subtracts from zero, and CMPXCHG compares with the accumulator.
        const uint32_t left = i_.itype == NN_neg       ? b().number(bits, 0)
                              : i_.itype == NN_cmpxchg ? read(accumulator)
                                                       : old;
        const uint32_t right = is_step                                        ? b().number(bits, 1)
                               : i_.itype == NN_neg || i_.itype == NN_cmpxchg ? old
                                                                              : read(i_.Op2);
        uint32_t result, carry, overflow;
        const auto is_less = [&](uint32_t a, uint32_t c) { return b().calculate(Op::less, a, c); };
        // Whether the exact result is below zero. The result can have another sign.
        uint32_t is_negative;
        // The carry goes into the result at the end, so that it cannot be lost.
        const auto add_carry = [&](Op op, uint32_t is_negative_with_it)
        {
            const uint32_t part = result, old_flag = flag(mr_cf);
            const uint32_t old_carry = b().resize(old_flag, bits);
            result = b().calculate(op, part, old_carry);
            const uint32_t second = op == Op::add ? b().calculate(Op::below, result, part)
                                                  : b().calculate(Op::below, part, old_carry);
            carry = b().calculate(Op::bit_or, carry, second);
            is_negative = b().choose(old_flag, is_negative_with_it, is_negative);
        };
        switch (i_.itype)
        {
        case NN_add:
        case NN_inc:
        case NN_adc:
        case NN_xadd:
        {
            result = b().calculate(Op::add, left, right);
            carry = b().calculate(Op::below, result, left);
            // left + right < 0 is left <= ~right, because -right is ~right + 1.
            const uint32_t limit = b().calculate(Op::bit_not, right);
            is_negative = b().invert(is_less(limit, left));
            if (i_.itype == NN_adc)
                add_carry(Op::add, is_less(left, limit));
            overflow = b().calculate(Op::bit_xor, sign_of(result), is_negative);
            break;
        }
        case NN_sub:
        case NN_cmp:
        case NN_dec:
        case NN_sbb:
        case NN_neg:
        case NN_cmpxchg:
        {
            result = b().calculate(Op::subtract, left, right);
            carry = b().calculate(Op::below, left, right);
            is_negative = is_less(left, right);
            if (i_.itype == NN_sbb)
                add_carry(Op::subtract, b().invert(is_less(right, left)));
            overflow = b().calculate(Op::bit_xor, sign_of(result), is_negative);
            break;
        }
        default:
            result = b().calculate(i_.itype == NN_or    ? Op::bit_or
                                   : i_.itype == NN_xor ? Op::bit_xor
                                                        : Op::bit_and,
                                   left, right);
            carry = overflow = b().number(1, 0);
            break;
        }
        // INC and DEC leave the carry alone.
        if (!is_step)
            set_flag(mr_cf, carry);
        set_flag(mr_of, overflow);
        set_result_flags(result);
        switch (i_.itype)
        {
        case NN_cmp:
        case NN_test:
            return;
        case NN_xadd:
            // When both are the same register, it has the sum afterwards.
            write(i_.Op2, old);
            break;
        case NN_cmpxchg:
        {
            const uint32_t source = read(i_.Op2), all = size_ * 8;
            const uint32_t is_equal = b().is_zero(result);
            // The accumulator changes only when they are not equal, and the other register only
            // when they are. Then 32 bits clear the rest of it.
            const auto extend = [&](uint32_t before, uint32_t value)
            {
                return bits >= 32 ? b().resize(value, all)
                                  : b().join(b().extract(before, bits, all - bits), value);
            };
            const uint32_t before = read_register(R_ax);
            const uint32_t whole =
                address == Step::none && bits == 32 ? read_register(i_.Op1.reg) : Step::none;
            write_register(R_ax, b().choose(is_equal, before, extend(before, old)));
            if (whole != Step::none)
                write_register(i_.Op1.reg, b().choose(is_equal, extend(whole, source), whole));
            else
                write(i_.Op1, address, b().choose(is_equal, source, old));
            return;
        }
        default:
            break;
        }
        write(i_.Op1, address, result);
    }

    // To an operand of which the address is known already, if it has one.
    void write(const op_t &operand, uint32_t address, uint32_t step)
    {
        if (address == Step::none)
            write(operand, step);
        else
            b().store(address, step);
    }

    Translator &t_;
    const insn_t &i_;
    uint32_t size_;
    // The status word of x87.
    mreg_t status_;
    // Whether the flags stay as they are, when that is not certain.
    uint32_t keeps_flags_ = Step::none;
};
} // namespace

X86Rule find_x86_rule(const insn_t &instruction)
{
    X86Rule rule;
    if (mode16(instruction))
        return rule;
    const uint32_t word = mode64(instruction) ? 8 : 4;
    const op_t &first = instruction.Op1, &second = instruction.Op2;
    const auto is_general_memory = [&](const op_t &operand)
    { return is_memory(operand) && natad(instruction) && size_of(operand) <= word; };
    // A register, a number, or a place in memory.
    const auto is_general = [&](const op_t &operand)
    { return is_general_register(operand) || operand.type == o_imm || is_general_memory(operand); };
    const auto accept = [&](bool condition)
    {
        if (condition)
            rule.kind = X86Rule::Kind::plain;
        rule.changes_frame =
            condition && first.type == o_reg && first.reg == R_sp && size_of(first) == word;
        rule.replaces_microcode = condition && (instruction.auxpref & aux_lock) != 0;
        return rule;
    };
    // For those of which the microcode does something else.
    const auto replace = [&](bool condition)
    {
        accept(condition);
        rule.replaces_microcode = condition;
        return rule;
    };
    const op_t &third = instruction.Op3;
    const uint32_t size = size_of(first);
    const auto has_same_size = [&](const op_t &operand)
    { return is_general(operand) && operand.type != o_imm && size_of(operand) == size; };
    const auto is_vector = [&](const op_t &operand)
    { return is_vector_register(operand) || (is_memory(operand) && natad(instruction)); };
    switch (instruction.itype)
    {
    case NN_push:
        accept(is_general(first));
        rule.changes_frame = rule.kind != X86Rule::Kind::none;
        return rule;
    case NN_pop:
        accept(is_general(first) && first.type != o_imm);
        rule.changes_frame = rule.kind != X86Rule::Kind::none;
        return rule;
    case NN_pushfw:
    case NN_pushf:
    case NN_pushfd:
    case NN_pushfq:
    case NN_popfw:
    case NN_popf:
    case NN_popfd:
    case NN_popfq:
        replace(true);
        rule.changes_frame = true;
        return rule;
    case NN_syscall:
        return accept(mode64(instruction));
    case NN_cwd:
    case NN_cdq:
    case NN_cqo:
        return replace(true);
    case NN_bt:
    case NN_btc:
    case NN_btr:
    case NN_bts:
        return replace(
            has_same_size(first) && size >= 2 &&
            (second.type == o_imm || (is_general_register(second) && size_of(second) == size)));
    case NN_bsf:
    case NN_bsr:
        return replace(is_general_register(first) && size >= 2 && has_same_size(second));
    case NN_sar:
        return replace(has_same_size(first) && size < 4 && second.type == o_reg);
    case NN_xlat:
        return replace(natad(instruction));
    case NN_rcl:
    case NN_rcr:
        return replace(has_same_size(first) && (second.type == o_imm || second.type == o_reg));
    case NN_adcx:
    case NN_adox:
        return replace(is_general_register(first) && has_same_size(second));
    case NN_crc32:
        return replace(is_general_register(first) && is_general(second) && second.type != o_imm);
    case NN_shld:
    case NN_shrd:
        return replace(has_same_size(first) && is_general_register(second) &&
                       size_of(second) == size && third.type == o_reg);
    case NN_andn:
    case NN_bextr:
    case NN_blsi:
    case NN_blsmsk:
    case NN_blsr:
    case NN_bzhi:
    case NN_mulx:
    case NN_pdep:
    case NN_pext:
    case NN_sarx:
    case NN_shlx:
    case NN_shrx:
        return replace(is_general_register(first) && has_same_size(second) &&
                       (third.type == o_void || has_same_size(third)));
    case NN_cmpxchg8b:
    case NN_cmpxchg16b:
        return replace(is_memory(first) && natad(instruction) &&
                       size == (instruction.itype == NN_cmpxchg8b ? 8 : 16) && size <= 2 * word);
    case NN_ptest:
    case NN_vptest:
    case NN_pcmpestri:
    case NN_pcmpestrm:
    case NN_pcmpistri:
    case NN_pcmpistrm:
    case NN_vpcmpestri:
    case NN_vpcmpestrm:
    case NN_vpcmpistri:
    case NN_vpcmpistrm:
        return replace(is_vector(first) && is_vector(second) && size_of(second) == size);
    case NN_cmova:
    case NN_cmovb:
    case NN_cmovbe:
    case NN_cmovg:
    case NN_cmovge:
    case NN_cmovl:
    case NN_cmovle:
    case NN_cmovnb:
    case NN_cmovno:
    case NN_cmovnp:
    case NN_cmovns:
    case NN_cmovnz:
    case NN_cmovo:
    case NN_cmovp:
    case NN_cmovs:
    case NN_cmovz:
        return replace(is_general_register(first) && has_same_size(second));
    case NN_leave:
    case NN_leavew:
    case NN_leaved:
    case NN_leaveq:
        accept(natop(instruction));
        rule.changes_frame = rule.kind != X86Rule::Kind::none;
        return rule;
    case NN_enter:
    case NN_enterw:
    case NN_enterd:
    case NN_enterq:
        accept(natop(instruction) && second.value == 0);
        rule.changes_frame = rule.kind != X86Rule::Kind::none;
        return rule;
    case NN_vzeroupper:
    case NN_vzeroall:
    case NN_clc:
    case NN_stc:
    case NN_cmc:
    case NN_cld:
    case NN_std:
        return accept(true);
    case NN_finit:
    case NN_fninit:
    case NN_fclex:
    case NN_fnclex:
        return replace(true);
    case NN_fstenv:
    case NN_fnstenv:
    case NN_fldenv:
    case NN_fsave:
    case NN_fnsave:
    case NN_frstor:
        return replace(is_memory(first) && natad(instruction));
    case NN_mov:
    case NN_add:
    case NN_sub:
    case NN_and:
    case NN_or:
    case NN_xor:
        return accept(is_general(first) && first.type != o_imm && is_general(second) &&
                      size_of(first) == size_of(second));
    case NN_adc:
    case NN_sbb:
    case NN_xadd:
    case NN_cmpxchg:
        return replace(is_general(first) && first.type != o_imm && is_general(second) &&
                       size_of(first) == size_of(second));
    case NN_cmp:
    case NN_test:
        accept(is_general(first) && first.type != o_imm && is_general(second) &&
               size_of(first) == size_of(second));
        rule.changes_frame = false;
        return rule;
    case NN_inc:
    case NN_dec:
    case NN_neg:
    case NN_not:
        return accept(is_general(first) && first.type != o_imm);
    case NN_lea:
        return accept(is_general_register(first) && is_memory(second) && natad(instruction));
    case NN_movzx:
    case NN_movsx:
    case NN_movsxd:
        return accept(is_general_register(first) && is_general(second) &&
                      size_of(second) <= size_of(first));
    case NN_movaps:
    case NN_movups:
    case NN_movapd:
    case NN_movupd:
    case NN_movdqa:
    case NN_movdqu:
    case NN_vmovaps:
    case NN_vmovups:
    case NN_vmovapd:
    case NN_vmovupd:
    case NN_vmovdqa:
    case NN_vmovdqu:
        return accept(!evexpr(instruction) && is_vector(first) && is_vector(second) &&
                      size_of(first) == size_of(second));
    case NN_jmp:
    case NN_jmpshort:
    case NN_call:
        if (first.type == o_near)
        {
            rule.kind = instruction.itype == NN_call ? X86Rule::Kind::call : X86Rule::Kind::jump;
            rule.target = to_ea(instruction.cs, first.addr);
        }
        return rule;
    case NN_jmpni:
    case NN_callni:
        // A target in memory has the size of an address, and not a segment in addition.
        if ((is_general_register(first) || is_general_memory(first)) && size_of(first) == word)
            rule.kind = instruction.itype == NN_callni ? X86Rule::Kind::computed_call
                                                       : X86Rule::Kind::computed_jump;
        return rule;
    case NN_retn:
        if (natop(instruction))
            rule.kind = X86Rule::Kind::leave;
        return rule;
    case NN_jcxz:
    case NN_jecxz:
    case NN_jrcxz:
        return rule;
    default:
        if (insn_jcc(instruction) && first.type == o_near)
        {
            rule.kind = X86Rule::Kind::branch;
            rule.target = to_ea(instruction.cs, first.addr);
        }
        return rule;
    }
}

void add_x86_steps(Translator &translator, const insn_t &instruction)
{
    Rule(translator, instruction).run();
}

void add_x87_status(Translator &translator, const insn_t &instruction)
{
    Rule(translator, instruction).add_status();
}

bool has_long_double(const insn_t &instruction)
{
    return std::any_of(std::begin(instruction.ops), std::end(instruction.ops),
                       [](const op_t &operand)
                       {
                           return is_memory(operand) &&
                                  (operand.dtype == dt_tbyte || operand.dtype == dt_packreal);
                       });
}

bool forget_x86_memory(Translator &translator, const insn_t &instruction, const op_t &operand,
                       const std::string &name)
{
    if (mode16(instruction) || !natad(instruction) || !is_memory(operand) ||
        size_of(operand) == 0 || size_of(operand) > Number::most_bits / 8 ||
        (instruction.auxpref & (aux_rep | aux_repne)) != 0)
        return false;
    Rule(translator, instruction).forget(operand, name);
    return true;
}

bool restores_x86_vectors(uint16 type)
{
    return type == NN_fxrstor || type == NN_fxrstor64 || type == NN_xrstor || type == NN_xrstors;
}

bool changes_x87_stack(uint16 type)
{
    return type == NN_fxtract || type == NN_fincstp || type == NN_fdecstp;
}

bool is_x87_instruction(const insn_t &instruction, const std::string &name)
{
    return changes_x87_stack(instruction.itype) ||
           (instruction.Op1.type == o_void && name[0] == 'f') ||
           std::any_of(std::begin(instruction.ops), std::end(instruction.ops),
                       [](const op_t &operand) { return operand.type == o_fpreg; });
}

uint32_t find_x86_target(Translator &translator, const insn_t &instruction)
{
    return Rule(translator, instruction).find_target();
}

uint32_t find_x86_condition(Translator &translator, const insn_t &instruction)
{
    return Rule(translator, instruction).find_condition();
}
} // namespace chernobog::symbolic
