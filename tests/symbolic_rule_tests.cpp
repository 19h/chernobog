// The rules for micro instructions and for x86 instructions, without IDA. Every operation and
// every kind of operand is translated, executed with random numbers, and compared with a plain
// calculation. A list at the end tells when one of them was forgotten.
#include "symbolic/code/machine.hpp"
#include "symbolic/ida/x86_rules.hpp"
#include "common/warn_off.h"
#include <intel.hpp>
#include "common/warn_on.h"

#include <algorithm>
#include <cstdarg>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <set>

using namespace chernobog::symbolic;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::cerr << "FAIL: " << description << '\n';
    ++failures;
    return false;
}

struct Random
{
    uint64_t state = 3;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    // Often a number at the end of a range, where carries and signs change.
    uint64_t number()
    {
        static const uint64_t special[] = {0,
                                           1,
                                           2,
                                           0x7f,
                                           0x80,
                                           0xff,
                                           0x7fff,
                                           0x8000,
                                           0x7fffffff,
                                           0x80000000,
                                           0xffffffff,
                                           uint64_t(1) << 63,
                                           ~uint64_t(0),
                                           ~uint64_t(0) >> 1};
        return next() % 2 ? next() : special[next() % (sizeof(special) / sizeof(special[0]))];
    }
};
Random random_numbers;

uint64_t mask_of(unsigned bytes) { return ~uint64_t(0) >> (64 - bytes * 8); }
uint64_t cut(uint64_t value, unsigned bytes) { return value & mask_of(bytes); }
int64_t to_signed(uint64_t value, unsigned bytes)
{
    const unsigned unused = 64 - bytes * 8;
    return int64_t(value << unused) >> unused;
}

// The numbers that Hex-Rays gives to the registers here.
constexpr mreg_t rax = 8, rdx = 16, rcx = 24, rbx = 32, rsp = 40, rbp = 48, rdi = 56, rsi = 64;
constexpr mreg_t r8 = 72, r9 = 80, r10 = 88, r11 = 96, xmm0 = 480;
constexpr mreg_t selector_ds = 256, selector_fs = 264, selector_other = 280;
constexpr mreg_t temporary = 192;
constexpr mreg_t ymm0 = 736, mr_df = 396;
// Eight registers of x87 and of MMX, the status word, and C0, C2 and C3.
constexpr mreg_t st0 = 520, mm0 = 656, status = 724, c0 = 728, c2 = 729, c3 = 730;

// Micro register of a register of the assembler language.
mreg_t find_micro(int number)
{
    static const std::map<int, mreg_t> known = {
        {R_ax, rax}, {R_dx, rdx}, {R_cx, rcx}, {R_bx, rbx}, {R_sp, rsp},  {R_bp, rbp},
        {R_di, rdi}, {R_si, rsi}, {R_r8, r8},  {R_r9, r9},  {R_r10, r10}, {R_r11, r11}};
    if (const auto found = known.find(number); found != known.end())
        return found->second;
    return number >= R_xmm0 && number < R_xmm0 + 2   ? xmm0 + (number - R_xmm0) * 16
           : number >= R_ymm0 && number < R_ymm0 + 2 ? ymm0 + (number - R_ymm0) * 32
                                                     : mr_none;
}

// Operands do not own anything here. It lives until the program ends.
template <class Type> Type *keep(Type *object)
{
    static std::vector<std::shared_ptr<void>> kept;
    kept.emplace_back(std::shared_ptr<Type>(object));
    return object;
}
} // namespace

// Tests run with the library of the SDK, whose functions do nothing. These are used here.
extern "C"
{
    void *ida_export qalloc(size_t size) { return std::malloc(size); }
    void ida_export qfree(void *memory) { std::free(memory); }
    void *ida_export qvector_reserve(void *vector, void *old, size_t count, size_t size)
    {
        // The memory, the number of elements, and the room for them.
        static_cast<size_t *>(vector)[2] = count;
        return std::realloc(old, count * size);
    }
    size_t ida_export get_dtype_size(op_dtype_t type)
    {
        return type == dt_byte     ? 1
               : type == dt_word   ? 2
               : type == dt_dword  ? 4
               : type == dt_qword  ? 8
               : type == dt_byte16 ? 16
                                   : 32;
    }
    // A number has the format of `double` here.
    fpvalue_error_t ida_export ieee_realcvt(void *memory, fpvalue_t *value, uint16 kind)
    {
        double number;
        if (kind == 3)
        {
            std::memcpy(value->w, memory, sizeof(number));
            return REAL_ERROR_OK;
        }
        std::memcpy(&number, value->w, sizeof(number));
        const float small = float(number);
        // An exponent and an explicit one belong to the 80 bits of 1.5.
        const uint64_t wide[] = {0xc000000000000000, 0x3fff};
        if (kind == (8 | 1))
            std::memcpy(memory, &small, sizeof(small));
        else if (kind == (8 | 3))
            std::memcpy(memory, &number, sizeof(number));
        else if (kind == (8 | 4) && number == 1.5)
            std::memcpy(memory, wide, 10);
        else
            return REAL_ERROR_FORMAT;
        return REAL_ERROR_OK;
    }
}

// The part of Hex-Rays that the rules use. Everything else ends the test.
extern "C" void *chernobog_executor_hexdsp(int code, ...)
{
    va_list list;
    va_start(list, code);
    void *result = nullptr;
    switch (code)
    {
    case hx_hexrays_alloc:
        result = std::malloc(va_arg(list, size_t));
        break;
    case hx_hexrays_free:
        std::free(va_arg(list, void *));
        break;
    case hx_mop_t_erase:
        va_arg(list, mop_t *)->zero();
        break;
    case hx_mop_t_copy:
    case hx_mop_t_assign:
        result = va_arg(list, mop_t *);
        std::memcpy(result, va_arg(list, const mop_t *), sizeof(mop_t));
        break;
    case hx_mop_t_dstr:
        result = const_cast<char *>("1.5");
        break;
    case hx_minsn_t_init:
    {
        minsn_t *const instruction = va_arg(list, minsn_t *);
        instruction->ea = va_arg(list, ea_t);
        instruction->opcode = m_nop;
        instruction->iprops = 0;
        instruction->next = instruction->prev = nullptr;
        break;
    }
    case hx_minsn_t_copy:
    {
        void *const to = va_arg(list, minsn_t *);
        std::memcpy(to, va_arg(list, const minsn_t *), sizeof(minsn_t));
        break;
    }
    case hx_minsn_t_modifies_d:
    {
        const mcode_t opcode = va_arg(list, const minsn_t *)->opcode;
        const bool modifies = opcode != m_nop && opcode != m_stx && opcode != m_push &&
                              !(opcode >= m_jcnd && opcode <= m_ret);
        result = reinterpret_cast<void *>(uintptr_t(modifies));
        break;
    }
    case hx_minsn_t_for_all_ops:
    {
        minsn_t *const instruction = va_arg(list, minsn_t *);
        mop_visitor_t &visitor = *va_arg(list, mop_visitor_t *);
        const std::function<int(minsn_t &)> visit = [&](minsn_t &each)
        {
            for (mop_t *operand : {&each.l, &each.r, &each.d})
            {
                if (operand->t == mop_z)
                    continue;
                if (const int found = visitor.visit_mop(operand, nullptr, operand == &each.d))
                    return found;
                if (operand->t == mop_d)
                    if (const int found = visit(*operand->d))
                        return found;
            }
            return 0;
        };
        result = reinterpret_cast<void *>(intptr_t(visit(*instruction)));
        break;
    }
    case hx_get_temp_regs:
    {
        static mlist_t list_of_temporaries;
        result = &list_of_temporaries;
        break;
    }
    case hx_bitset_t_has:
        va_arg(list, const bitset_t *);
        result = reinterpret_cast<void *>(uintptr_t(va_arg(list, int) == temporary));
        break;
    case hx_is_kreg:
        break;
    case hx_reg2mreg:
        result = reinterpret_cast<void *>(intptr_t(find_micro(va_arg(list, int))));
        break;
    case hx_get_mreg_name:
    {
        qstring *const name = va_arg(list, qstring *);
        *name = ("m" + std::to_string(va_arg(list, int))).c_str();
        break;
    }
    default:
        std::cerr << "the rules use " << code << " of Hex-Rays\n";
        std::abort();
    }
    va_end(list);
    return result;
}

namespace
{
RegisterMap make_registers()
{
    const std::vector<RegisterMap::Entry> entries = {
        {"rax", rax, 8, mr_none, 0},  {"rdx", rdx, 8, mr_none, 0},
        {"rcx", rcx, 8, mr_none, 0},  {"rbx", rbx, 8, mr_none, 0},
        {"rsp", rsp, 8, mr_none, 0},  {"rbp", rbp, 8, mr_none, 0},
        {"rdi", rdi, 8, mr_none, 0},  {"rsi", rsi, 8, mr_none, 0},
        {"r8", r8, 8, mr_none, 0},    {"r9", r9, 8, mr_none, 0},
        {"r10", r10, 8, mr_none, 0},  {"r11", r11, 8, mr_none, 0},
        {"ymm0", ymm0, 32, xmm0, 16}, {"ymm1", ymm0 + 32, 32, xmm0 + 16, 16}};
    return RegisterMap(
        "x86-64", 64, "rsp", entries,
        {{selector_ds, RegisterMap::Segment::flat}, {selector_fs, RegisterMap::Segment::fs}}, mr_df,
        RegisterMap::FloatingUnit{st0, mm0, status, {{8, c0}, {10, c2}, {14, c3}}});
}

mop_t reg(mreg_t number, int size)
{
    mop_t operand;
    operand.t = mop_r;
    operand.r = number;
    operand.size = size;
    return operand;
}
mop_t num(uint64_t value, int size)
{
    mop_t operand;
    operand.t = mop_n;
    operand.nnn = keep(new mnumber_t(value));
    operand.size = size;
    return operand;
}
mop_t global(ea_t address, int size)
{
    mop_t operand;
    operand.t = mop_v;
    operand.g = address;
    operand.size = size;
    return operand;
}
mop_t text(mopt_t kind, const char *value, int size)
{
    static std::set<std::string> kept;
    mop_t operand;
    operand.t = kind;
    operand.helper = const_cast<char *>(kept.insert(value).first->c_str());
    operand.size = size;
    return operand;
}
mop_t pair(const mop_t &low, const mop_t &high)
{
    mop_t operand;
    operand.t = mop_p;
    operand.pair = keep(new mop_pair_t);
    operand.pair->lop = low;
    operand.pair->hop = high;
    operand.size = low.size + high.size;
    return operand;
}
minsn_t make(mcode_t opcode, const mop_t &l, const mop_t &r, const mop_t &d)
{
    minsn_t instruction(0x1000);
    instruction.opcode = opcode;
    instruction.l = l;
    instruction.r = r;
    instruction.d = d;
    return instruction;
}
mop_t nested(const minsn_t &instruction, int size)
{
    mop_t operand;
    operand.t = mop_d;
    operand.d = keep(new minsn_t(instruction));
    operand.size = size;
    return operand;
}
mop_t call_facts(const std::vector<mop_t> &arguments, const std::vector<mop_t> &results,
                 int flags = 0)
{
    mop_t operand;
    operand.t = mop_f;
    operand.f = keep(new mcallinfo_t);
    for (const mop_t &argument : arguments)
        operand.f->args.push_back(mcallarg_t(argument));
    for (const mop_t &result : results)
        operand.f->retregs.push_back(result);
    operand.f->flags = flags;
    return operand;
}

constexpr uint64_t slide = 0x100000;

// Remembers what happened.
class Outside : public World
{
  public:
    std::map<uint64_t, uint8_t> memory;
    std::vector<std::string> names;
    std::vector<std::vector<MaybeNumber>> operands;
    std::vector<Call> calls;
    std::vector<MaybeNumber> targets;
    std::vector<std::vector<MaybeNumber>> arguments;
    bool has_unknown_address = false;
    // What the kernel gives back, or a number like that of everything else.
    std::optional<uint64_t> answer;

    void put(uint64_t address, uint64_t value, unsigned bytes)
    {
        for (unsigned at = 0; at < bytes; ++at)
            memory[address + at] = uint8_t(value >> (at * 8));
    }
    uint64_t get(uint64_t address, unsigned bytes) const
    {
        uint64_t value = 0;
        for (unsigned at = 0; at < bytes; ++at)
            if (const auto found = memory.find(address + at); found != memory.end())
                value |= uint64_t(found->second) << (at * 8);
        return value;
    }

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        if (!address)
            return std::nullopt;
        Number value(bits);
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const auto found = memory.find(address->low() + at);
            if (found == memory.end())
                return std::nullopt;
            value.set_word(at / 8, value.word(at / 8) | uint64_t(found->second) << (at % 8 * 8));
        }
        return value;
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        if (!address)
        {
            has_unknown_address = true;
            return;
        }
        for (uint32_t at = 0; at < bits / 8; ++at)
            if (value)
                memory[address->low() + at] = uint8_t(value->word(at / 8) >> (at % 8 * 8));
            else
                memory.erase(address->low() + at);
    }
    void call(const Call &call, const MaybeNumber &target, const std::vector<MaybeNumber> &values,
              RegisterFile &) override
    {
        calls.push_back(call);
        targets.push_back(target);
        arguments.push_back(values);
    }
    MaybeNumber name(const Step &step, const Named &named,
                     const std::vector<MaybeNumber> &values) override
    {
        names.push_back(named.name);
        operands.push_back(values);
        return Number(step.bits, answer.value_or(0x5b5b5b5b5b5b5b5b));
    }
    uint64_t locate(uint64_t address) override { return address + slide; }
};

// Translates, checks and executes what `add` makes.
class Run
{
  public:
    Run() : map(make_registers()), registers(5000), translator_(map, code_)
    {
        for (const Register &entry : make_code().registers)
            registers.write(entry.place.offset, random_number(entry.place.size));
    }

    using Add = std::function<uint32_t(Translator &)>;
    // The value of the step that `add` returns, when it returns one.
    MaybeNumber execute(const Add &add, Translator::Instruction instruction = {})
    {
        code_ = Code();
        code_.blocks.resize(1);
        Block &block = code_.blocks[0];
        code_.address_bits = 64;
        translator_.begin_block(block);
        instruction.address = 0x1000;
        instruction.size = 1;
        translator_.begin_instruction(instruction);
        const uint32_t step = add(translator_);
        uint32_t bits = 0;
        // Room for a value of any size, behind all registers.
        constexpr uint32_t room = 6000;
        if (step != Step::none)
        {
            bits = translator_.builder().bits_of(step);
            const uint32_t whole = (bits + 7) / 8 * 8;
            translator_.builder().write(room, translator_.builder().resize(step, whole));
        }
        translator_.end_instruction();
        map.describe(code_, translator_.used());
        code_.register_bytes = room + 64;
        code_.registers.push_back({{room, 64}, "room", true});
        check_code(code_);
        RegisterFile all(code_.register_bytes);
        for (uint32_t at = 0; at < 5000; ++at)
            if (const MaybeNumber byte = registers.read({at, 1}))
                all.write(at, *byte);
        Machine(code_, outside, all).execute({0, 0});
        registers = all;
        if (step == Step::none)
            return std::nullopt;
        const MaybeNumber value = all.read({room, (bits + 7) / 8});
        return value ? MaybeNumber(extract(*value, 0, bits)) : std::nullopt;
    }
    void execute(const minsn_t &instruction, const CallFacts *facts = nullptr,
                 const Translator::Instruction &around = {})
    {
        execute(
            [&](Translator &translator)
            {
                translator.execute(instruction, facts);
                return Step::none;
            },
            around);
    }

    void set(mreg_t first, uint64_t value, unsigned bytes)
    {
        registers.write(map.find(first, bytes)[0].offset, Number(bytes * 8, value));
    }
    MaybeNumber get(mreg_t first, unsigned bytes) const
    {
        return registers.read(map.find(first, bytes)[0]);
    }
    bool is(mreg_t first, unsigned bytes, uint64_t value) const
    {
        const MaybeNumber found = get(first, bytes);
        return found && *found == Number(bytes * 8, value);
    }

    // Whether the last value of a register comes from something undefined with these bits.
    bool needs_undefined(mreg_t first, uint32_t bits) const
    {
        const std::vector<Step> &steps = code_.blocks[0].steps;
        const std::function<bool(uint32_t)> needs = [&](uint32_t number)
        {
            if (number == Step::none)
                return false;
            const Step &step = steps.at(number);
            return (step.op == Op::undefined && step.bits == bits) ||
                   std::any_of(step.of.begin(), step.of.end(), needs);
        };
        const uint32_t place = map.find(first, 1)[0].offset;
        for (size_t at = steps.size(); at-- > 0;)
            if (steps[at].op == Op::write && steps[at].value == place)
                return needs(steps[at].of[0]);
        return false;
    }

    RegisterMap map;
    Outside outside;
    RegisterFile registers;

  private:
    Code make_code() const
    {
        Code code;
        map.describe(code, {});
        return code;
    }
    static Number random_number(uint32_t bytes)
    {
        Number number(bytes * 8);
        for (uint32_t at = 0; at < bytes; at += 8)
            number.set_word(at / 8, random_numbers.number());
        return extract(number, 0, bytes * 8);
    }

    Code code_;
    Translator translator_;
};

std::set<int> tested_operations, tested_kinds;
constexpr unsigned sizes[] = {1, 2, 4, 8};

// Operations with a value. `right` is zero bytes when there is only one operand.
using Calculation = std::function<std::optional<uint64_t>(uint64_t, uint64_t)>;

void test_value(mcode_t opcode, unsigned left, unsigned right, unsigned result,
                const Calculation &expected)
{
    tested_operations.insert(opcode);
    for (int round = 0; round < 40; ++round)
    {
        Run run;
        const uint64_t a = cut(random_numbers.number(), left);
        // Shifts have short distances most of the time.
        const uint64_t b = right == 0                ? 0
                           : round % 8 == 0          ? a & mask_of(right)
                           : right == 1 && round % 2 ? random_numbers.next() % 70
                                                     : cut(random_numbers.number(), right);
        run.set(rbx, a, left);
        if (right)
            run.set(rcx, b, right);
        run.execute(make(opcode, reg(rbx, int(left)), right ? reg(rcx, int(right)) : mop_t(),
                         reg(rax, int(result))));
        const std::optional<uint64_t> wanted = expected(a, b);
        const MaybeNumber found = run.get(rax, result);
        if (!check(wanted ? found && *found == Number(result * 8, *wanted) : !found,
                   "operation " + std::to_string(int(opcode)) + " of " + std::to_string(left) +
                       " bytes for " + std::to_string(a) + " and " + std::to_string(b)))
            return;
    }
}

void test_calculations()
{
    using Maybe = std::optional<uint64_t>;
    for (const unsigned size : sizes)
    {
        const unsigned bits = size * 8;
        const auto sign = [=](uint64_t value) { return to_signed(value, size); };
        const auto number = [](auto value) { return Maybe(uint64_t(value)); };
        test_value(m_mov, size, 0, size, [](uint64_t a, uint64_t) { return Maybe(a); });
        test_value(m_neg, size, 0, size, [](uint64_t a, uint64_t) { return Maybe(0 - a); });
        test_value(m_lnot, size, 0, 1, [](uint64_t a, uint64_t) { return Maybe(a == 0); });
        test_value(m_bnot, size, 0, size, [](uint64_t a, uint64_t) { return Maybe(~a); });
        for (const unsigned other : sizes)
        {
            if (other > size)
            {
                test_value(m_xds, size, 0, other,
                           [=](uint64_t a, uint64_t) { return number(sign(a)); });
                test_value(m_xdu, size, 0, other, [](uint64_t a, uint64_t) { return Maybe(a); });
            }
            if (other < size)
            {
                test_value(m_low, size, 0, other, [](uint64_t a, uint64_t) { return Maybe(a); });
                test_value(m_high, size, 0, other,
                           [=](uint64_t a, uint64_t) { return Maybe(a >> (bits - other * 8)); });
            }
        }
        test_value(m_add, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a + b); });
        test_value(m_sub, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a - b); });
        test_value(m_mul, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a * b); });
        test_value(m_or, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a | b); });
        test_value(m_and, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a & b); });
        test_value(m_xor, size, size, size, [](uint64_t a, uint64_t b) { return Maybe(a ^ b); });
        // A division by zero has no result.
        test_value(m_udiv, size, size, size,
                   [](uint64_t a, uint64_t b) { return b ? Maybe(a / b) : std::nullopt; });
        test_value(m_umod, size, size, size,
                   [](uint64_t a, uint64_t b) { return b ? Maybe(a % b) : std::nullopt; });
        // The least number divided by -1 is not in the range, and C++ does not define it.
        test_value(
            m_sdiv, size, size, size,
            [=](uint64_t a, uint64_t b)
            {
                return b == 0 ? Maybe() : sign(b) == -1 ? Maybe(0 - a) : number(sign(a) / sign(b));
            });
        test_value(
            m_smod, size, size, size, [=](uint64_t a, uint64_t b)
            { return b == 0          ? Maybe()
                     : sign(b) == -1 ? Maybe(0)
                                     : number(sign(a) % sign(b)); });
        test_value(m_shl, size, 1, size,
                   [=](uint64_t a, uint64_t b) { return Maybe(b < bits ? a << b : 0); });
        test_value(m_shr, size, 1, size,
                   [=](uint64_t a, uint64_t b) { return Maybe(b < bits ? a >> b : 0); });
        test_value(m_sar, size, 1, size,
                   [=](uint64_t a, uint64_t b) { return number(sign(a) >> (b < 63 ? b : 63)); });
        // Flags, bit by bit.
        test_value(m_cfadd, size, size, 1,
                   [=](uint64_t a, uint64_t b)
                   {
                       bool carry = false;
                       for (unsigned at = 0; at < bits; ++at)
                           carry = (a >> at & 1) + (b >> at & 1) + carry > 1;
                       return Maybe(carry);
                   });
        const auto overflows = [=](uint64_t a, uint64_t b, uint64_t result, bool is_sum)
        {
            const bool first = sign(a) < 0, second = sign(b) < 0, last = sign(result) < 0;
            return Maybe((is_sum ? first == second : first != second) && last != first);
        };
        test_value(m_ofadd, size, size, 1,
                   [=](uint64_t a, uint64_t b) { return overflows(a, b, a + b, true); });
        test_value(m_seto, size, size, 1,
                   [=](uint64_t a, uint64_t b) { return overflows(a, b, a - b, false); });
        test_value(m_cfshl, size, 1, 1, [=](uint64_t a, uint64_t b)
                   { return Maybe(b != 0 && b <= bits ? a >> (bits - b) & 1 : 0); });
        test_value(m_cfshr, size, 1, 1, [=](uint64_t a, uint64_t b)
                   { return Maybe(b != 0 && b <= bits ? a >> (b - 1) & 1 : 0); });
        test_value(m_sets, size, 0, 1, [=](uint64_t a, uint64_t) { return Maybe(sign(a) < 0); });
        test_value(m_setp, size, size, 1,
                   [](uint64_t a, uint64_t b)
                   {
                       unsigned ones = 0;
                       for (unsigned at = 0; at < 8; ++at)
                           ones += (a - b) >> at & 1;
                       return Maybe(ones % 2 == 0);
                   });

        // Comparisons, as values and as conditions of jumps.
        struct Comparison
        {
            mcode_t value, jump;
            std::function<bool(uint64_t, uint64_t)> make;
        };
        const std::vector<Comparison> comparisons = {
            {m_setnz, m_jnz, [](uint64_t a, uint64_t b) { return a != b; }},
            {m_setz, m_jz, [](uint64_t a, uint64_t b) { return a == b; }},
            {m_setae, m_jae, [](uint64_t a, uint64_t b) { return a >= b; }},
            {m_setb, m_jb, [](uint64_t a, uint64_t b) { return a < b; }},
            {m_seta, m_ja, [](uint64_t a, uint64_t b) { return a > b; }},
            {m_setbe, m_jbe, [](uint64_t a, uint64_t b) { return a <= b; }},
            {m_setg, m_jg, [=](uint64_t a, uint64_t b) { return sign(a) > sign(b); }},
            {m_setge, m_jge, [=](uint64_t a, uint64_t b) { return sign(a) >= sign(b); }},
            {m_setl, m_jl, [=](uint64_t a, uint64_t b) { return sign(a) < sign(b); }},
            {m_setle, m_jle, [=](uint64_t a, uint64_t b) { return sign(a) <= sign(b); }}};
        for (const Comparison &comparison : comparisons)
        {
            test_value(comparison.value, size, size, 1,
                       [&](uint64_t a, uint64_t b) { return Maybe(comparison.make(a, b)); });
            tested_operations.insert(comparison.jump);
            for (int round = 0; round < 40; ++round)
            {
                Run run;
                const uint64_t a = cut(random_numbers.number(), size);
                const uint64_t b = round % 4 ? cut(random_numbers.number(), size) : a;
                run.set(rbx, a, size);
                run.set(rcx, b, size);
                const minsn_t jump =
                    make(comparison.jump, reg(rbx, int(size)), reg(rcx, int(size)), mop_t());
                const MaybeNumber found = run.execute([&](Translator &translator)
                                                      { return translator.find_condition(jump); });
                if (!check(found == Number(1, comparison.make(a, b)),
                           "jump " + std::to_string(int(comparison.jump))))
                    break;
            }
        }
        tested_operations.insert(m_jcnd);
        for (const uint64_t value : {uint64_t(0), uint64_t(1), uint64_t(1) << (bits - 1)})
        {
            Run run;
            run.set(rbx, value, size);
            const minsn_t jump = make(m_jcnd, reg(rbx, int(size)), mop_t(), mop_t());
            check(run.execute([&](Translator &translator)
                              { return translator.find_condition(jump); }) == Number(1, value != 0),
                  "jcnd");
        }
    }
}

// Floating point keeps its name, its operands and their size.
void test_floating_point()
{
    const std::vector<std::pair<mcode_t, std::string>> operations = {
        {m_f2i, "f2i"},   {m_f2u, "f2u"},   {m_i2f, "i2f"},   {m_u2f, "u2f"},   {m_f2f, "f2f"},
        {m_fneg, "fneg"}, {m_fadd, "fadd"}, {m_fsub, "fsub"}, {m_fmul, "fmul"}, {m_fdiv, "fdiv"}};
    std::set<std::string> names;
    for (const auto &[opcode, name] : operations)
    {
        tested_operations.insert(opcode);
        const bool has_two = opcode >= m_fadd;
        Run run;
        run.set(rbx, 5, 8);
        run.set(rcx, 6, 8);
        run.execute(make(opcode, reg(rbx, 8), has_two ? reg(rcx, 8) : mop_t(), reg(rax, 4)));
        check(run.outside.names == std::vector<std::string>{name + ".64"} &&
                  run.is(rax, 4, 0x5b5b5b5b),
              name + " has another name");
        if (check(run.outside.operands.size() == 1 &&
                      run.outside.operands[0].size() == (has_two ? 2u : 1u),
                  name + " has other operands"))
            check(run.outside.operands[0][0] == Number(64, 5) &&
                      (!has_two || run.outside.operands[0][1] == Number(64, 6)),
                  name + " has wrong operands");
    }
    // The same format again is only a move.
    Run same;
    same.set(rbx, 77, 8);
    same.execute(make(m_f2f, reg(rbx, 8), mop_t(), reg(rax, 8)));
    check(same.outside.names.empty() && same.is(rax, 8, 77), "f2f to the same format");

    // The same operations compare numbers of both kinds.
    const std::vector<std::tuple<mcode_t, mcode_t, std::string>> comparisons = {
        {m_setp, m_setp, "funordered"},    {m_setz, m_jz, "fequal"},
        {m_setnz, m_jnz, "fnot_equal"},    {m_setae, m_jae, "fgreater_or_equal"},
        {m_setb, m_jb, "fless"},           {m_seta, m_ja, "fgreater"},
        {m_setbe, m_jbe, "fless_or_equal"}};
    for (const auto &[value, jump, name] : comparisons)
    {
        minsn_t instruction = make(value, reg(rbx, 4), reg(rcx, 4), reg(rax, 1));
        instruction.set_fpinsn();
        Run run;
        run.execute(instruction);
        check(run.outside.names == std::vector<std::string>{name + ".32"}, name);
        if (jump == value)
            continue;
        instruction = make(jump, reg(rbx, 4), reg(rcx, 4), mop_t());
        instruction.set_fpinsn();
        Run other;
        other.execute([&](Translator &translator)
                      { return translator.find_condition(instruction); });
        check(other.outside.names == run.outside.names, name + " of a jump");
    }
}

void test_operands()
{
    const auto read = [](Run &run, const mop_t &operand, const Translator::Instruction &around = {})
    {
        tested_kinds.insert(operand.t);
        return run.execute([&](Translator &translator) { return translator.read(operand); },
                           around);
    };
    Translator::Instruction with_address;
    with_address.addresses = {0x4000};
    {
        Run run;
        run.set(rbx, 0x1122334455667788, 8);
        check(read(run, reg(rbx, 8)) == Number(64, 0x1122334455667788), "a register");
        check(read(run, reg(rbx + 1, 2)) == Number(16, 0x6677), "a part of a register");
        // Hex-Rays has XMM0 and YMM0 at two places, which are one register.
        run.set(ymm0, 0x99, 8);
        check(read(run, reg(xmm0, 8)) == Number(64, 0x99), "the lower half of a vector");
    }
    {
        Run run;
        check(read(run, num(0x4000, 8)) == Number(64, 0x4000), "a number");
        check(read(run, num(~uint64_t(0), 2)) == Number(16, 0xffff), "a short number");
        check(read(run, num(0x4000, 8), with_address) == Number(64, 0x4000 + slide),
              "a number that is an address");
        check(read(run, num(0x4000, 4), with_address) == Number(32, 0x4000),
              "a number with fewer bits than an address");
        mop_t next = num(0x1005, 8);
        next.oprops |= OPROP_CCFLAGS;
        check(read(run, next) == Number(64, 0x1005 + slide), "the address of the next instruction");
    }
    {
        Run run;
        run.outside.put(0x4000 + slide, 0xaabbccdd, 4);
        check(read(run, global(0x4000, 4), with_address) == Number(32, 0xaabbccdd),
              "something in memory");
        mop_t address;
        address.t = mop_a;
        address.a = keep(new mop_addr_t(global(0x4000, 4), 4, 4));
        address.size = 8;
        check(read(run, address, with_address) == Number(64, 0x4000 + slide), "an address");
        address.a = keep(new mop_addr_t(reg(rbx, 4), 4, 4));
        read(run, address);
        check(run.outside.names.size() == 1, "the address of a register is not known");
    }
    {
        Run run;
        run.set(rbx, 0x0102, 2);
        run.set(rcx, 0x0304, 2);
        check(read(run, pair(reg(rbx, 2), reg(rcx, 2))) == Number(32, 0x03040102), "a pair");
        run.execute(make(m_mov, num(0x55667788, 4), mop_t(), pair(reg(rdx, 2), reg(rax, 2))));
        check(run.is(rdx, 2, 0x7788) && run.is(rax, 2, 0x5566), "a pair that is written");
    }
    {
        // ~(rbx + 3)
        Run run;
        run.set(rbx, 10, 4);
        const mop_t sum = nested(make(m_add, reg(rbx, 4), num(3, 4), mop_t()), 4);
        check(read(run, nested(make(m_bnot, sum, mop_t(), mop_t()), 4)) == Number(32, ~13u),
              "a nested operand");
        mop_t deep = reg(rbx, 4);
        for (int at = 0; at < 1000; ++at)
            deep = nested(make(m_bnot, deep, mop_t(), mop_t()), 4);
        read(run, deep);
        check(run.outside.names == std::vector<std::string>{"nested operand"},
              "operands that are too deep");
    }
    {
        Run run;
        const auto read_float = [&](double number, int size)
        {
            fnumber_t *const value = keep(new fnumber_t);
            value->fnum.from_double(number);
            value->nbytes = size;
            mop_t operand;
            operand.t = mop_fn;
            operand.fpc = value;
            operand.size = size;
            return read(run, operand);
        };
        check(read_float(1.5, 8) == Number(64, 0x3ff8000000000000), "a double");
        check(read_float(-1.5, 4) == Number(32, 0xbfc00000), "a float");
        // An explicit one, then the fraction.
        const MaybeNumber wide = read_float(1.5, 10);
        check(wide && wide->word(0) == 0xc000000000000000 && wide->word(1) == 0x3fff,
              "80 bits of floating point");
        check(run.outside.names.empty(), "numbers of floating point are known");
        read_float(1.5, 1);
        check(run.outside.names == std::vector<std::string>{"constant 1.5"},
              "a number of an unknown format");
    }
    {
        Run run;
        read(run, text(mop_str, "text", 8));
        read(run, text(mop_h, "__ATOMIC_SEQ_CST", 4));
        check(run.outside.names == std::vector<std::string>{"string text", "__ATOMIC_SEQ_CST"},
              "names");
    }
    // These are not values, or exist only later. They must not stop the translation.
    for (const mopt_t kind : {mop_z, mop_S, mop_b, mop_f, mop_l, mop_c, mop_sc})
    {
        mop_t operand;
        operand.t = kind;
        operand.size = 4;
        operand.g = 0;
        Run run;
        read(run, operand);
        check(run.outside.names ==
                  std::vector<std::string>{"operand of kind " + std::to_string(int(kind))},
              "kind " + std::to_string(int(kind)) + " needs a name");
        if (kind == mop_z)
            continue;
        Run other;
        other.execute(make(m_mov, num(1, 4), mop_t(), operand));
        check(other.outside.calls.size() == 1 && other.outside.calls[0].writes_memory,
              "a write to kind " + std::to_string(int(kind)) + " is an effect");
    }
    for (int kind = mop_z; kind <= mop_sc; ++kind)
        check(tested_kinds.count(kind) != 0,
              "operands of kind " + std::to_string(kind) + " are not tested");
}

void test_memory()
{
    tested_operations.insert({m_ldx, m_stx, m_ldc, m_push, m_pop, m_nop, m_ijmp});
    for (const unsigned size : sizes)
    {
        const std::string text = std::to_string(size) + " bytes";
        const uint64_t value = cut(0x8877665544332211, size);
        Run run;
        run.set(rbx, 0x7000, 8);
        run.outside.put(0x7000, value, size);
        run.execute(make(m_ldx, reg(selector_ds, 2), reg(rbx, 8), reg(rax, int(size))));
        check(run.is(rax, size, value), "ldx of " + text);
        run.set(rbx, 0x7100, 8);
        run.execute(make(m_stx, reg(rax, int(size)), reg(selector_ds, 2), reg(rbx, 8)));
        check(run.outside.get(0x7100, 8) == value, "stx of " + text);
        run.execute(make(m_mov, num(value, int(size)), mop_t(), global(0x7200, int(size))));
        check(run.outside.get(0x7200, 8) == value, "mov to memory of " + text);
        run.execute(make(m_ldc, num(value, int(size)), mop_t(), reg(rdx, int(size))));
        check(run.is(rdx, size, value), "ldc of " + text);
    }
    {
        Run run;
        run.set(rbx, 0x10, 8);
        const Place start = *run.map.fs_base();
        run.registers.write(start.offset, Number(64, 0x9000));
        run.outside.put(0x9010, 0x1234, 2);
        run.execute(make(m_ldx, reg(selector_fs, 2), reg(rbx, 8), reg(rax, 2)));
        check(run.is(rax, 2, 0x1234), "ldx from FS");
        // A number is no segment, except zero.
        run.outside.put(0x10, 0x77, 1);
        run.execute(make(m_ldx, num(0, 2), reg(rbx, 8), reg(rax, 1)));
        check(run.is(rax, 1, 0x77), "ldx without segments");
        run.execute(make(m_ldx, mop_t(), reg(rbx, 8), reg(rax, 1)));
        check(run.is(rax, 1, 0x77) && run.outside.names.empty(), "ldx without a selector");
        run.execute(make(m_ldx, reg(selector_other, 2), reg(rbx, 8), reg(rax, 1)));
        check(run.outside.names == std::vector<std::string>{"start of a segment"},
              "ldx from an unknown segment");
    }
    {
        Run run;
        run.set(rsp, 0x8000, 8);
        run.set(rbx, 0x1122334455667788, 8);
        run.execute(make(m_push, reg(rbx, 8), mop_t(), mop_t()));
        check(run.is(rsp, 8, 0x7ff8) && run.outside.get(0x7ff8, 8) == 0x1122334455667788, "push");
        run.execute(make(m_pop, mop_t(), mop_t(), reg(rax, 8)));
        check(run.is(rsp, 8, 0x8000) && run.is(rax, 8, 0x1122334455667788), "pop");
        // The new value of the stack pointer comes from memory.
        run.outside.put(0x8000, 0x6000, 8);
        run.execute(make(m_pop, mop_t(), mop_t(), reg(rsp, 8)));
        check(run.is(rsp, 8, 0x6000), "pop of the stack pointer");
        const MaybeNumber before = run.get(rbx, 8);
        run.execute(make(m_nop, mop_t(), mop_t(), mop_t()));
        check(run.get(rbx, 8) == before && run.outside.calls.empty(), "nop");
        const minsn_t jump = make(m_ijmp, mop_t(), reg(selector_ds, 2), reg(rbx, 8));
        check(run.execute([&](Translator &translator) { return translator.find_target(jump); }) ==
                  before,
              "ijmp");
    }
}

void test_others()
{
    tested_operations.insert({m_und, m_ext, m_call, m_icall});
    {
        Run run;
        run.execute(make(m_und, mop_t(), mop_t(), reg(rax, 4)));
        check(!run.get(rax, 4) && run.get(rbx, 8), "und");
    }
    Translator::Instruction cpuid;
    cpuid.find_name = [](uint64_t) { return std::string("cpuid"); };
    {
        Run run;
        run.set(rbx, 3, 4);
        run.execute(make(m_ext, reg(rbx, 4), mop_t(), reg(rax, 4)), nullptr, cpuid);
        check(run.outside.names == std::vector<std::string>{"cpuid.m8"} &&
                  run.outside.operands[0] == std::vector<MaybeNumber>{Number(32, 3)},
              "ext with a result");
        run.execute(make(m_ext, reg(rbx, 4), mop_t(), mop_t()), nullptr, cpuid);
        check(run.outside.calls.size() == 1 && run.outside.calls[0].name == "cpuid" &&
                  run.outside.calls[0].kind == Call::Kind::instruction &&
                  run.outside.arguments[0] == std::vector<MaybeNumber>{Number(32, 3)},
              "ext with an effect");
    }
    // A call of a function, with facts from the database.
    CallFacts facts;
    facts.name = "function";
    facts.arguments.resize(2);
    facts.arguments[0].location.set_reg1(R_bx);
    facts.arguments[0].size = 4;
    facts.arguments[0].name = "count";
    facts.arguments[1].location.set_stkoff(8);
    facts.arguments[1].size = 2;
    facts.results = {{rax, 4}};
    facts.free = {{uint32_t(rax), 8}, {uint32_t(rdx), 8}};
    for (const bool is_direct : {true, false})
    {
        Run run;
        run.set(rbx, 0xfedcba9876543210, 8);
        run.set(rsp, 0x8000, 8);
        run.set(rcx, 0x5000, 8);
        run.outside.put(0x8008, 0xabcd, 2);
        run.execute(is_direct ? make(m_call, global(0x5000, NOSIZE), mop_t(), mop_t())
                              : make(m_icall, reg(selector_ds, 2), reg(rcx, 8), mop_t()),
                    &facts);
        if (!check(run.outside.calls.size() == 1, "a call"))
            continue;
        const Call &call = run.outside.calls[0];
        check(run.outside.targets[0] == Number(64, 0x5000 + (is_direct ? slide : 0)) &&
                  call.name == "function" && call.kind == Call::Kind::function,
              "the target of a call");
        check(run.outside.arguments[0] ==
                      std::vector<MaybeNumber>{Number(32, 0x76543210), Number(16, 0xabcd)} &&
                  call.arguments[0].name == "count",
              "the arguments of a call");
        check(call.results == std::vector<Place>{{uint32_t(rax), 4}} &&
                  // RDX comes right behind RAX.
                  call.spoiled == std::vector<Place>{{uint32_t(rax) + 4, 12}},
              "the registers after a call");
        check(!run.get(rax, 4) && !run.get(rdx, 8) && run.is(rbx, 8, 0xfedcba9876543210),
              "a call changes only free registers");
    }
    for (const bool has_known : {false, true})
    {
        // A function without a type, and one with any number of arguments. Registers with the
        // same value are still different arguments.
        CallFacts open;
        open.has_more_arguments = open.has_unknown_result = true;
        const mreg_t first = reg2mreg(R_di), second = reg2mreg(R_si), third = reg2mreg(R_dx);
        if (has_known)
        {
            open.arguments.resize(1);
            open.arguments[0].location.set_reg1(R_di);
            open.arguments[0].size = 4;
        }
        Run run;
        run.set(first, 7, 8);
        run.execute(make(m_mov, reg(first, 8), mop_t(), reg(second, 8)));
        run.execute(make(m_call, global(0x5000, NOSIZE), mop_t(), mop_t()), &open);
        const Call &call = run.outside.calls.at(0);
        check(call.more.size() == (has_known ? 5 : 6) && call.arguments.size() == has_known &&
                  call.more[has_known ? 0 : 1] == Place{uint32_t(second), 8} &&
                  call.more[has_known ? 1 : 2] == Place{uint32_t(third), 8},
              "the registers for more arguments");
    }
    {
        // An argument with 16 bytes is in two of them.
        CallFacts open;
        open.has_more_arguments = true;
        open.arguments.resize(1);
        open.arguments[0].location.set_reg2(R_di, R_si);
        open.arguments[0].size = 16;
        Run run;
        run.execute(make(m_call, global(0x5000, NOSIZE), mop_t(), mop_t()), &open);
        const Call &call = run.outside.calls.at(0);
        check(call.more.size() == 4 && call.more[0] == Place{uint32_t(reg2mreg(R_dx)), 8},
              "the registers behind an argument in two of them");
    }
    {
        // Without facts, a call can do everything except choose what the code reads.
        Run run;
        run.execute(make(m_call, reg(rcx, 8), mop_t(), mop_t()));
        check(run.outside.calls.size() == 1 && run.outside.calls[0].writes_memory &&
                  run.outside.calls[0].reads_memory,
              "a call without facts");
    }
    // Functions of Hex-Rays: with a model, without one, and a call of the system.
    {
        Run run;
        run.set(rbx, 0x80000001, 4);
        run.execute(make(m_call, text(mop_h, "__ROL4__", NOSIZE), mop_t(),
                         call_facts({reg(rbx, 4), num(4, 1)}, {reg(rax, 4)})));
        check(run.is(rax, 4, 0x18) && run.outside.calls.empty(), "a helper with a model");
        run.execute(make(m_mov,
                         nested(make(m_call, text(mop_h, "__ROL4__", NOSIZE), mop_t(),
                                     call_facts({reg(rbx, 4), num(8, 1)}, {})),
                                4),
                         mop_t(), reg(rdx, 4)));
        check(run.is(rdx, 4, 0x180), "a helper as an operand");
    }
    {
        Run run;
        run.set(rbx, 9, 4);
        run.execute(make(m_call, text(mop_h, "unknown_helper", NOSIZE), mop_t(),
                         call_facts({reg(rbx, 4)}, {reg(rax, 4)}, FCI_PURE)));
        check(run.outside.names == std::vector<std::string>{"unknown_helper"} &&
                  run.outside.operands[0] == std::vector<MaybeNumber>{Number(32, 9)} &&
                  run.outside.calls.empty() && run.is(rax, 4, 0x5b5b5b5b),
              "a pure helper without a model");
        run.execute(make(m_call, text(mop_h, "unknown_helper", NOSIZE), mop_t(),
                         call_facts({reg(rbx, 4)}, {reg(rax, 4)})));
        check(run.outside.calls.size() == 1 && !run.outside.calls[0].writes_memory,
              "a helper with effects that are not known");
        run.execute(make(m_call, text(mop_h, "sys_write", NOSIZE), mop_t(),
                         call_facts({reg(rbx, 4)}, {reg(rax, 8)})));
        check(run.outside.calls.size() == 2 && run.outside.calls[1].kind == Call::Kind::system &&
                  run.outside.calls[1].writes_memory && !run.get(rcx, 8),
              "a system call");
    }
    // Hex-Rays never makes operands of these, but they must not stop the translation.
    for (const mcode_t opcode : {m_goto, m_jtbl, m_ret})
    {
        tested_operations.insert(opcode);
        Run run;
        run.execute(make(opcode, num(1, 4), mop_t(), reg(rax, 4)));
        check(run.outside.names ==
                  std::vector<std::string>{"operation " + std::to_string(int(opcode))},
              "operation " + std::to_string(int(opcode)) + " has no result");
    }
}

// What belongs to the machine instruction around the micro instructions.
void test_surroundings()
{
    {
        // SHL EAX, CL does not change flags when the lowest five bits of CL are zero.
        Translator::Instruction shift;
        shift.shift_register = rcx;
        shift.shift_mask = 31;
        for (const uint64_t distance : {0u, 1u, 32u, 33u, 255u})
        {
            Run run;
            run.set(rcx, distance, 1);
            run.set(rax, 0x80000000, 4);
            run.set(mr_cf, 1, 1);
            run.set(mr_zf, 1, 1);
            run.execute(
                [&](Translator &translator)
                {
                    translator.execute(make(m_cfshl, reg(rax, 4), reg(rcx, 1), reg(mr_cf, 1)),
                                       nullptr);
                    translator.execute(make(m_shl, reg(rax, 4), reg(rcx, 1), reg(rax, 4)), nullptr);
                    translator.execute(make(m_setz, reg(rax, 4), num(0, 4), reg(mr_zf, 1)),
                                       nullptr);
                    return Step::none;
                },
                shift);
            const unsigned used = distance & 31;
            const uint32_t result = uint32_t(uint64_t(0x80000000) << used);
            check(run.is(rax, 8, result), "a shift by " + std::to_string(distance));
            check(run.is(mr_cf, 1, used == 0 || used == 1) &&
                      run.is(mr_zf, 1, used == 0 || result == 0),
                  "the flags of a shift by " + std::to_string(distance));
        }
    }
    {
        Run run;
        run.set(rax, ~uint64_t(0), 8);
        run.execute(make(m_mov, num(5, 4), mop_t(), reg(rax, 4)));
        check(run.is(rax, 8, 5), "32 bits clear the upper half of a register");
        run.set(rax, ~uint64_t(0), 8);
        run.execute(make(m_mov, num(5, 2), mop_t(), reg(rax, 2)));
        check(run.is(rax, 8, 0xffffffffffff0005), "16 bits keep the others");
    }
    for (const bool clears : {false, true})
        // XMM0 can have its own place in the microcode, or be the lower half of YMM0.
        for (const mreg_t first : {xmm0, ymm0})
        {
            Translator::Instruction vector;
            vector.clears_vectors = clears;
            Run run;
            const Place upper{uint32_t(ymm0) + 16, 8};
            run.registers.write(upper.offset, Number(64, 7));
            run.execute(make(m_mov, reg(xmm0 + 16, 16), mop_t(), reg(first, 16)), nullptr, vector);
            check(run.registers.read(upper) == Number(64, clears ? 0 : 7),
                  "the upper half of a vector register");
        }
    {
        // Two operands with the same number, but only one of them is an address.
        Translator::Instruction both;
        both.addresses = {0x4000};
        both.has_other_number = true;
        Run run;
        check(run.execute([](Translator &translator) { return translator.immediate(64, 0x4000); },
                          both) == Number(64, 0x4000),
              "a number that is equal to an address");
    }
    {
        // An instruction without a model.
        Run run;
        run.execute(
            [](Translator &translator)
            {
                Translator::Effects effects;
                effects.registers = {{rax, 2}};
                effects.reads_memory = true;
                translator.forget("unknown", effects);
                return Step::none;
            });
        check(run.outside.calls.size() == 1 && run.outside.calls[0].reads_memory &&
                  !run.outside.calls[0].writes_memory &&
                  !run.registers.read({uint32_t(rax) + 7, 1}) && run.get(rbx, 8) &&
                  run.registers.read({uint32_t(ymm0), 32}),
              "an instruction without a model");
        run.execute(
            [](Translator &translator)
            {
                Translator::Effects effects;
                effects.changes_vectors = true;
                translator.forget("unknown", effects);
                return Step::none;
            });
        check(run.get(rbx, 8) && !run.registers.read({uint32_t(ymm0), 1}) &&
                  !run.registers.read({uint32_t(ymm0) + 63, 1}),
              "an instruction that changes vectors");
    }
    // The load of a value that is written over is left out.
    const minsn_t load = make(m_ldx, reg(selector_ds, 2), reg(rbx, 8), reg(temporary, 8));
    const minsn_t over = make(m_mov, reg(rcx, 8), mop_t(), reg(temporary, 8));
    const minsn_t use = make(m_mov, reg(temporary, 4), mop_t(), reg(rax, 4));
    const minsn_t part = make(m_mov, reg(rcx, 4), mop_t(), reg(temporary, 4));
    const minsn_t real = make(m_ldx, reg(selector_ds, 2), reg(rbx, 8), reg(rax, 8));
    const minsn_t real_over = make(m_mov, reg(rcx, 8), mop_t(), reg(rax, 8));
    check(is_overwritten({&load, &over}, 0), "nothing uses the value");
    check(!is_overwritten({&load, &use, &over}, 0), "something uses the value");
    check(!is_overwritten({&load, &part}, 0), "a part of the value is left");
    check(!is_overwritten({&load}, 0), "the value is left");
    check(!is_overwritten({&real, &real_over}, 0), "a register that others see");
}

// x86 instructions that Hex-Rays leaves out.

insn_t x86(uint16 kind, unsigned size)
{
    insn_t instruction;
    instruction.itype = kind;
    instruction.cs = 0;
    instruction.auxpref = aux_use64 | aux_natad | (size == 2 ? 0 : aux_natop);
    if (size == 8)
        instruction.rex = REX_W;
    return instruction;
}
op_dtype_t dtype(unsigned size)
{
    switch (size)
    {
    case 1:
        return dt_byte;
    case 2:
        return dt_word;
    case 4:
        return dt_dword;
    case 8:
        return dt_qword;
    case 16:
        return dt_byte16;
    default:
        return dt_byte32;
    }
}
void set_register(op_t &operand, int number, unsigned size)
{
    operand.type = o_reg;
    operand.reg = uint16(number);
    operand.dtype = dtype(size);
}
void set_number(op_t &operand, uint64_t value, unsigned size)
{
    operand.type = o_imm;
    operand.value = uval_t(value);
    operand.dtype = dtype(size);
}
// [RBP + distance], or [RBP + RCX * 4 + distance].
void set_memory(op_t &operand, int64_t distance, unsigned size, bool has_index = false)
{
    operand.type = o_displ;
    operand.phrase = R_bp;
    operand.addr = ea_t(distance);
    operand.dtype = dtype(size);
    if (has_index)
    {
        operand.hasSIB = 1;
        operand.sib = char(2 << 6 | R_cx << 3 | R_bp);
    }
}

void execute(Run &run, const insn_t &instruction)
{
    check(find_x86_rule(instruction).kind == X86Rule::Kind::plain,
          "instruction " + std::to_string(instruction.itype) + " has no rule");
    run.execute(
        [&](Translator &translator)
        {
            add_x86_steps(translator, instruction);
            return Step::none;
        });
}

struct Flags
{
    bool carry, zero, sign, overflow, parity;
};
bool has_flags(const Run &run, const Flags &flags)
{
    return run.is(mr_cf, 1, flags.carry) && run.is(mr_zf, 1, flags.zero) &&
           run.is(mr_sf, 1, flags.sign) && run.is(mr_of, 1, flags.overflow) &&
           run.is(mr_pf, 1, flags.parity);
}

void test_x86_calculations()
{
    for (const uint16 kind :
         {NN_add, NN_sub, NN_cmp, NN_and, NN_test, NN_or, NN_xor, NN_inc, NN_dec})
        for (const unsigned size : sizes)
            for (int round = 0; round < 60; ++round)
            {
                const bool is_step = kind == NN_inc || kind == NN_dec;
                const bool is_memory = round % 3 == 0, is_number = round % 3 == 1;
                const uint64_t a = cut(random_numbers.number(), size);
                const uint64_t b = is_step ? 1 : cut(random_numbers.number(), size);
                Run run;
                const uint64_t whole = random_numbers.next();
                run.set(rax, whole, 8);
                run.set(rax, a, size);
                run.set(rdx, b, size);
                run.set(rbp, 0x7000, 8);
                run.outside.put(0x7010, a, size);
                const bool old_carry = random_numbers.next() % 2;
                run.set(mr_cf, old_carry, 1);
                insn_t instruction = x86(kind, size);
                if (is_memory)
                    set_memory(instruction.Op1, 0x10, size);
                else
                    set_register(instruction.Op1, R_ax, size);
                if (!is_step && is_number)
                    set_number(instruction.Op2, b, size);
                else if (!is_step)
                    set_register(instruction.Op2, R_dx, size);
                execute(run, instruction);

                const bool is_sum = kind == NN_add || kind == NN_inc;
                const bool is_difference = kind == NN_sub || kind == NN_cmp || kind == NN_dec;
                const uint64_t result = cut(is_sum           ? a + b
                                            : is_difference  ? a - b
                                            : kind == NN_or  ? a | b
                                            : kind == NN_xor ? a ^ b
                                                             : a & b,
                                            size);
                const bool first = to_signed(a, size) < 0, second = to_signed(b, size) < 0,
                           last = to_signed(result, size) < 0;
                unsigned ones = 0;
                for (unsigned at = 0; at < 8; ++at)
                    ones += result >> at & 1;
                Flags flags;
                flags.carry = is_step         ? old_carry
                              : is_sum        ? result < a
                              : is_difference ? a < b
                                              : false;
                flags.overflow = is_sum          ? first == second && last != first
                                 : is_difference ? first != second && last != first
                                                 : false;
                flags.zero = result == 0;
                flags.sign = last;
                flags.parity = ones % 2 == 0;
                const std::string name = "instruction " + std::to_string(kind) + " with " +
                                         std::to_string(size) + " bytes";
                const uint64_t written = kind == NN_cmp || kind == NN_test ? a : result;
                // 32 bits clear the others.
                const uint64_t expected = written == a && (kind == NN_cmp || kind == NN_test)
                                              ? (whole & ~mask_of(size)) | a
                                          : size == 4 ? written
                                                      : (whole & ~mask_of(size)) | written;
                if (!check(has_flags(run, flags), name + " has wrong flags") ||
                    !check(is_memory ? run.outside.get(0x7010, size) == written
                                     : run.is(rax, 8, expected),
                           name + " has a wrong result"))
                    break;
            }
}

// Those with a carry, and those that read and write memory in one step.
void test_x86_exchanges()
{
    for (const uint16 kind : {NN_adc, NN_sbb, NN_neg, NN_not, NN_xadd, NN_cmpxchg})
        for (const unsigned size : sizes)
            for (int round = 0; round < 200; ++round)
            {
                const uint64_t mask = mask_of(size);
                const bool is_memory = round % 2 == 0, is_sum = kind == NN_adc || kind == NN_xadd;
                // Numbers at the ends of the range have a carry of their own.
                const auto pick = [&]
                {
                    const uint64_t ends[] = {0, 1, mask, mask - 1, mask >> 1, (mask >> 1) + 1};
                    const uint64_t number = random_numbers.next();
                    return number % 3 == 0 ? random_numbers.next() & mask : ends[number / 3 % 6];
                };
                const uint64_t old = pick(), other = pick();
                const uint64_t accumulator = round % 4 < 2 ? old : pick();
                const bool carry = random_numbers.next() % 2;
                const uint64_t whole = random_numbers.next(), high = random_numbers.next();
                Run run;
                run.set(rax, whole, 8);
                run.set(rax, accumulator, size);
                run.set(rcx, high, 8);
                run.set(rcx, old, size);
                run.set(rdx, high, 8);
                run.set(rdx, other, size);
                run.set(rbp, 0x7000, 8);
                run.outside.put(0x7010, old, size);
                run.set(mr_cf, carry, 1);
                insn_t instruction = x86(kind, size);
                if (is_memory)
                    set_memory(instruction.Op1, 0x10, size);
                else
                    set_register(instruction.Op1, R_cx, size);
                if (kind != NN_neg && kind != NN_not)
                    set_register(instruction.Op2, R_dx, size);
                check(find_x86_rule(instruction).replaces_microcode ==
                          (kind != NN_neg && kind != NN_not),
                      "a rule instead of the microcode");
                execute(run, instruction);

                const uint64_t taken = kind == NN_adc || kind == NN_sbb ? carry : 0;
                const uint64_t a = kind == NN_neg ? 0 : kind == NN_cmpxchg ? accumulator : old;
                const uint64_t b = kind == NN_neg || kind == NN_cmpxchg ? old : other;
                const uint64_t result = (is_sum ? a + b + taken : a - b - taken) & mask;
                Flags flags;
                // The carry is what does not fit, step by step from the lowest bit on.
                bool rest = taken != 0;
                for (unsigned at = 0; at < size * 8; ++at)
                {
                    const int x = int(a >> at & 1), y = int(b >> at & 1);
                    rest = is_sum ? x + y + int(rest) > 1 : x - y - int(rest) < 0;
                }
                flags.carry = rest;
                const bool first = to_signed(a, size) < 0, second = to_signed(b, size) < 0,
                           last = to_signed(result, size) < 0;
                flags.overflow =
                    is_sum ? first == second && last != first : first != second && last != first;
                flags.zero = result == 0;
                flags.sign = last;
                unsigned ones = 0;
                for (unsigned at = 0; at < 8; ++at)
                    ones += result >> at & 1;
                flags.parity = ones % 2 == 0;

                const bool is_equal = accumulator == old;
                const uint64_t written = kind == NN_not       ? ~old & mask
                                         : kind == NN_cmpxchg ? (is_equal ? other : old)
                                                              : result;
                const auto joined = [&](uint64_t upper, uint64_t value)
                { return size == 4 ? value : (upper & ~mask) | value; };
                // CMPXCHG does not write to this register when the numbers are different.
                const uint64_t whole_result =
                    kind == NN_cmpxchg && !is_equal ? (high & ~mask) | old : joined(high, written);
                const std::string name = "instruction " + std::to_string(kind) + " with " +
                                         std::to_string(size) + " bytes";
                if (!check(kind == NN_not ? run.is(mr_cf, 1, carry) : has_flags(run, flags),
                           name + " has wrong flags") ||
                    !check(is_memory ? run.outside.get(0x7010, size) == written
                                     : run.is(rcx, 8, whole_result),
                           name + " has a wrong result") ||
                    !check(run.is(rdx, 8,
                                  kind == NN_xadd ? joined(high, old) : (high & ~mask) | other),
                           name + " has a wrong second operand") ||
                    !check(run.is(rax, 8,
                                  kind == NN_cmpxchg && !is_equal ? joined(whole, old)
                                                                  : (whole & ~mask) | accumulator),
                           name + " has a wrong accumulator"))
                    break;
            }

    // The microcode for LOCK does not have the flags.
    insn_t locked = x86(NN_and, 8);
    set_memory(locked.Op1, 0x10, 8);
    set_number(locked.Op2, 1, 8);
    check(!find_x86_rule(locked).replaces_microcode, "AND");
    locked.auxpref |= aux_lock;
    check(find_x86_rule(locked).replaces_microcode, "AND with LOCK");
    Run run;
    run.set(rax, 5, 8);
    insn_t twice = x86(NN_xadd, 8);
    set_register(twice.Op1, R_ax, 8);
    set_register(twice.Op2, R_ax, 8);
    execute(run, twice);
    check(run.is(rax, 8, 10), "XADD with the same register twice");
}

bool has_even_ones(uint64_t value)
{
    unsigned ones = 0;
    for (unsigned at = 0; at < 8; ++at)
        ones += value >> at & 1;
    return ones % 2 == 0;
}

// A flag, or nothing where the processor can leave anything.
using MaybeFlag = std::optional<bool>;
struct MaybeFlags
{
    MaybeFlag carry, zero, sign, overflow, parity;
};
bool has_flags(const Run &run, const MaybeFlags &flags)
{
    const auto is_right = [&](mreg_t name, const MaybeFlag &flag)
    { return flag ? run.is(name, 1, *flag) : !run.get(name, 1); };
    return is_right(mr_cf, flags.carry) && is_right(mr_zf, flags.zero) &&
           is_right(mr_sf, flags.sign) && is_right(mr_of, flags.overflow) &&
           is_right(mr_pf, flags.parity);
}

// Random numbers in the registers and flags, and the same in the plain calculation.
struct Setting
{
    std::map<mreg_t, uint64_t> whole;
    bool carry = false, zero = false, sign = false, overflow = false, parity = false;

    explicit Setting(Run &run)
    {
        for (const mreg_t name : {rax, rcx, rdx, rbx})
            run.set(name, whole[name] = random_numbers.number(), 8);
        for (const auto &[name, flag] :
             {std::pair(mr_cf, &carry), std::pair(mr_zf, &zero), std::pair(mr_sf, &sign),
              std::pair(mr_of, &overflow), std::pair(mr_pf, &parity)})
            run.set(name, *flag = random_numbers.next() % 2, 1);
        run.set(rbp, 0x7000, 8);
        run.set(rsp, 0x8000, 8);
        for (uint64_t at = 0x6f00; at < 0x7100; at += 8)
            run.outside.put(at, random_numbers.number(), 8);
    }
    MaybeFlags flags() const { return {carry, zero, sign, overflow, parity}; }
    uint64_t get(mreg_t name, unsigned size) const { return cut(whole.at(name), size); }
    // The register after a write. 32 bits clear the others.
    uint64_t put(mreg_t name, uint64_t value, unsigned size) const
    {
        return size >= 4 ? value : (whole.at(name) & ~mask_of(size)) | value;
    }
};

bool get_bit(uint64_t value, unsigned at) { return at < 64 && (value >> at & 1) != 0; }

void test_x86_single_bits()
{
    for (const uint16 kind : {NN_bt, NN_bts, NN_btr, NN_btc})
        for (const unsigned size : {2u, 4u, 8u})
            for (int round = 0; round < 200; ++round)
            {
                Run run;
                const Setting before(run);
                const bool is_memory = round % 2 == 0, is_number = round % 4 < 2;
                insn_t instruction = x86(kind, size);
                // In memory, the distance counts from the address in both directions.
                int64_t distance = int64_t(random_numbers.next() % 400) - 200;
                run.set(rdx, uint64_t(distance), size);
                if (is_number)
                    set_number(instruction.Op2, uint64_t(distance &= 0xff), 1);
                else
                    set_register(instruction.Op2, R_dx, size);
                if (is_memory)
                    set_memory(instruction.Op1, 0x10, size);
                else
                    set_register(instruction.Op1, R_cx, size);
                if (!is_memory || is_number)
                    distance &= int64_t(size * 8 - 1);
                const uint64_t place = 0x7010 * 8 + uint64_t(distance);
                std::map<uint64_t, uint8_t> memory = run.outside.memory;
                const bool old = is_memory ? get_bit(memory[place / 8], unsigned(place % 8))
                                           : get_bit(before.whole.at(rcx), unsigned(distance));
                const bool bit =
                    kind == NN_bts || (kind == NN_bt && old) || (kind == NN_btc && !old);
                const uint64_t changed =
                    (before.get(rcx, size) & ~(uint64_t(1) << (distance & 63))) |
                    uint64_t(bit) << (distance & 63);
                if (is_memory)
                    memory[place / 8] =
                        uint8_t((memory[place / 8] & ~(1 << place % 8)) | bit << place % 8);
                execute(run, instruction);
                const std::string name = "a test of a bit, instruction " + std::to_string(kind) +
                                         " with " + std::to_string(size) + " bytes";
                if (!check(run.outside.memory == memory, name + ": wrong memory") ||
                    !check(run.is(rcx, 8,
                                  is_memory || kind == NN_bt ? before.whole.at(rcx)
                                                             : before.put(rcx, changed, size)),
                           name + ": wrong register") ||
                    !check(has_flags(run, MaybeFlags{old, before.zero, {}, {}, {}}),
                           name + ": wrong flags"))
                    break;
            }
    for (const uint16 kind : {NN_bsf, NN_bsr})
        for (const unsigned size : {2u, 4u, 8u})
            for (int round = 0; round < 100; ++round)
            {
                Run run;
                const Setting before(run);
                insn_t instruction = x86(kind, size);
                set_register(instruction.Op1, R_cx, size);
                set_register(instruction.Op2, R_dx, size);
                const uint64_t value = before.get(rdx, size);
                uint64_t found = 0;
                for (unsigned at = 0; at < size * 8; ++at)
                    if (get_bit(value, kind == NN_bsf ? size * 8 - 1 - at : at))
                        found = kind == NN_bsf ? size * 8 - 1 - at : at;
                execute(run, instruction);
                if (!check(run.is(rcx, 8,
                                  value ? before.put(rcx, found, size) : before.whole.at(rcx)) &&
                               has_flags(run, MaybeFlags{{}, value == 0, {}, {}, {}}),
                           "a search for a bit in " + std::to_string(size) + " bytes"))
                    break;
            }
}

void test_x86_shifts()
{
    for (const uint16 kind : {NN_sar, NN_shld, NN_shrd, NN_rcl, NN_rcr})
        for (const unsigned size : sizes)
            for (int round = 0; round < 400; ++round)
            {
                if ((kind == NN_sar && size > 2) ||
                    ((kind == NN_shld || kind == NN_shrd) && size == 1))
                    continue;
                Run run;
                const Setting before(run);
                const bool is_memory = round % 2 == 0;
                const bool is_number = round % 4 < 2 && (kind == NN_rcl || kind == NN_rcr);
                insn_t instruction = x86(kind, size);
                if (is_memory)
                    set_memory(instruction.Op1, 0x10, size);
                else
                    set_register(instruction.Op1, R_ax, size);
                op_t &by = kind == NN_shld || kind == NN_shrd ? instruction.Op3 : instruction.Op2;
                if (kind == NN_shld || kind == NN_shrd)
                    set_register(instruction.Op2, R_dx, size);
                unsigned distance = unsigned(random_numbers.next() % 256);
                run.set(rcx, distance, 1);
                if (is_number)
                    set_number(by, distance, 1);
                else
                    set_register(by, R_cx, 1);
                distance &= size == 8 ? 63 : 31;
                const unsigned bits = size * 8;
                const uint64_t old =
                    is_memory ? run.outside.get(0x7010, size) : before.get(rax, size);
                uint64_t result = old, others = before.get(rdx, size);
                bool carry = before.carry;
                // One bit after the other.
                for (unsigned at = 0; at < distance; ++at)
                {
                    const bool is_left = kind == NN_shld || kind == NN_rcl;
                    const bool out = get_bit(result, is_left ? bits - 1 : 0);
                    const bool in = kind == NN_sar    ? get_bit(result, bits - 1)
                                    : kind == NN_shld ? get_bit(others, bits - 1)
                                    : kind == NN_shrd ? get_bit(others, 0)
                                                      : carry;
                    if (is_left)
                    {
                        result = cut(result << 1, size) | uint64_t(in);
                        others = cut(others << 1, size);
                    }
                    else
                    {
                        result = result >> 1 | uint64_t(in) << (bits - 1);
                        others >>= 1;
                    }
                    carry = out;
                }
                MaybeFlags flags = before.flags();
                const bool is_unknown =
                    (kind == NN_shld || kind == NN_shrd) && size == 2 && distance > 16;
                if (distance != 0)
                {
                    flags.carry = carry;
                    flags.overflow =
                        distance == 1 ? MaybeFlag(get_bit(old ^ result, bits - 1)) : std::nullopt;
                    if (kind != NN_rcl && kind != NN_rcr)
                    {
                        flags.zero = result == 0;
                        flags.sign = get_bit(result, bits - 1);
                        flags.parity = has_even_ones(result);
                    }
                    if (is_unknown)
                        flags = MaybeFlags();
                }
                execute(run, instruction);
                const std::string name =
                    "shift " + std::to_string(kind) + " with " + std::to_string(size) + " bytes";
                for (const mreg_t flag : {mr_cf, mr_zf, mr_sf, mr_of, mr_pf})
                    check(!run.needs_undefined(flag, 16), name + ": a flag of an unknown result");
                const bool is_right =
                    is_unknown  ? is_memory ? !run.outside.load(Number(64, 0x7010), 16)
                                            : !run.get(rax, 2) &&
                                                  run.is(rax + 2, 6, before.whole.at(rax) >> 16)
                    : is_memory ? run.outside.get(0x7010, size) == result
                                : run.is(rax, 8, before.put(rax, result, size));
                if (!check(is_right, name + ": wrong result") ||
                    !check(has_flags(run, flags), name + ": wrong flags"))
                    break;
            }
    for (const uint16 kind : {NN_sarx, NN_shlx, NN_shrx})
        for (const unsigned size : {4u, 8u})
            for (int round = 0; round < 100; ++round)
            {
                Run run;
                const Setting before(run);
                insn_t instruction = x86(kind, size);
                set_register(instruction.Op1, R_ax, size);
                set_register(instruction.Op2, R_cx, size);
                set_register(instruction.Op3, R_dx, size);
                const unsigned distance = unsigned(before.whole.at(rdx) % (size * 8));
                const uint64_t value = before.get(rcx, size);
                const uint64_t wanted =
                    cut(kind == NN_shlx   ? value << distance
                        : kind == NN_shrx ? value >> distance
                                          : uint64_t(to_signed(value, size) >> distance),
                        size);
                execute(run, instruction);
                if (!check(run.is(rax, 8, wanted) && has_flags(run, before.flags()),
                           "a shift without flags"))
                    break;
            }
}

void test_x86_bits()
{
    test_x86_single_bits();
    for (const uint16 kind : {NN_andn, NN_bextr, NN_blsi, NN_blsmsk, NN_blsr, NN_bzhi, NN_mulx,
                              NN_pdep, NN_pext, NN_adcx, NN_adox})
        for (const unsigned size : {4u, 8u})
            for (int round = 0; round < 200; ++round)
            {
                Run run;
                Setting before(run);
                if (kind == NN_bextr || kind == NN_bzhi)
                    run.set(rdx,
                            before.whole[rdx] =
                                random_numbers.next() % 80 | (random_numbers.next() % 80) << 8,
                            8);
                const bool is_single = kind == NN_blsi || kind == NN_blsmsk || kind == NN_blsr;
                const bool is_sum = kind == NN_adcx || kind == NN_adox;
                insn_t instruction = x86(kind, size);
                set_register(instruction.Op1, is_sum ? R_cx : R_ax, size);
                // Here the lower half of a product goes to RBX.
                set_register(instruction.Op2, kind == NN_mulx ? R_bx : is_sum ? R_dx : R_cx, size);
                if (!is_single && !is_sum)
                    set_register(instruction.Op3, kind == NN_mulx ? R_cx : R_dx, size);
                const uint64_t value = before.get(rcx, size), other = before.get(rdx, size);
                const unsigned bits = size * 8;
                MaybeFlags flags = before.flags();
                uint64_t result = 0;
                bool carry = false;
                unsigned lowest = 0;
                while (lowest < bits && !get_bit(value, lowest))
                    ++lowest;
                for (unsigned at = 0; at < bits; ++at)
                {
                    const unsigned first = other & 0xff, count = other >> 8 & 0xff;
                    const bool bit = get_bit(value, at);
                    const bool wanted = kind == NN_andn     ? !bit && get_bit(other, at)
                                        : kind == NN_bextr  ? at < count && at + first < bits &&
                                                                  get_bit(value, at + first)
                                        : kind == NN_blsi   ? at == lowest
                                        : kind == NN_blsmsk ? at <= lowest
                                        : kind == NN_blsr   ? bit && at != lowest
                                                            : bit && at < first;
                    result |= uint64_t(wanted) << at;
                }
                if (is_sum)
                {
                    carry = kind == NN_adcx ? before.carry : before.overflow;
                    result = 0;
                    for (unsigned at = 0; at < bits; ++at)
                    {
                        const int sum = get_bit(value, at) + get_bit(other, at) + carry;
                        result |= uint64_t(sum & 1) << at;
                        carry = sum > 1;
                    }
                    (kind == NN_adcx ? flags.carry : flags.overflow) = carry;
                }
                else if (kind == NN_mulx)
                {
                    // Long multiplication with 32 bits for each digit.
                    const uint64_t half = 0xffffffff;
                    const uint64_t a = value & half, b = value >> 32, c = other & half,
                                   d = other >> 32;
                    const uint64_t middle = a * d + (a * c >> 32);
                    const uint64_t second = b * c + (middle & half);
                    const uint64_t low = value * other;
                    result = size == 4 ? low >> 32 : b * d + (middle >> 32) + (second >> 32);
                    before.whole[rbx] = cut(low, size);
                }
                else if (kind == NN_pdep || kind == NN_pext)
                    // The calculation has only a name, and the test gives it this value.
                    result = cut(0x5b5b5b5b5b5b5b5b, size);
                else
                {
                    carry = kind == NN_blsi                        ? value != 0
                            : kind == NN_blsmsk || kind == NN_blsr ? value == 0
                            : kind == NN_bzhi                      ? (other & 0xff) >= bits
                                                                   : false;
                    flags = {carry,
                             result == 0,
                             kind == NN_bextr ? MaybeFlag() : get_bit(result, bits - 1),
                             false,
                             {}};
                }
                execute(run, instruction);
                const std::string name = "instruction " + std::to_string(kind) + " with " +
                                         std::to_string(size) + " bytes";
                if (!check(run.is(is_sum ? rcx : rax, 8, result) &&
                               run.is(rbx, 8, before.whole[rbx]),
                           name + " has a wrong result") ||
                    !check(has_flags(run, flags), name + " has wrong flags") ||
                    !check(run.outside.names ==
                               (kind == NN_pdep || kind == NN_pext
                                    ? std::vector<std::string>{(kind == NN_pdep ? "_pdep_u"
                                                                                : "_pext_u") +
                                                               std::to_string(bits)}
                                    : std::vector<std::string>()),
                           name + " has a wrong name"))
                    break;
            }
}

// Pairs of registers, flags as a number, and moves under a condition.
void test_x86_pairs()
{
    for (const auto &[kind, size] :
         {std::pair(NN_cwd, 2u), std::pair(NN_cdq, 4u), std::pair(NN_cqo, 8u)})
        for (const uint64_t value : {uint64_t(5), uint64_t(1) << (size * 8 - 1)})
        {
            Run run;
            Setting before(run);
            const uint64_t accumulator = (before.whole[rax] & ~mask_of(size)) | value;
            run.set(rax, accumulator, 8);
            execute(run, x86(kind, size));
            check(run.is(rax, 8, accumulator) &&
                      run.is(rdx, 8, before.put(rdx, value == 5 ? 0 : mask_of(size), size)) &&
                      has_flags(run, before.flags()),
                  "a sign in another register");
        }
    for (const unsigned size : {8u, 16u})
        for (int round = 0; round < 60; ++round)
        {
            Run run;
            Setting before(run);
            const unsigned half = size / 2;
            const uint64_t low = run.outside.get(0x7010, half);
            const uint64_t high = run.outside.get(0x7010 + half, half);
            // Sometimes both are equal, and sometimes only one of them.
            if (round % 4 != 1)
                run.set(rax, low, half);
            if (round % 4 != 2)
                run.set(rdx, high, half);
            const uint64_t old_a = run.get(rax, 8)->low(), old_d = run.get(rdx, 8)->low();
            const bool is_equal = cut(old_a, half) == low && cut(old_d, half) == high;
            insn_t instruction = x86(size == 8 ? NN_cmpxchg8b : NN_cmpxchg16b, half);
            set_memory(instruction.Op1, 0x10, size);
            execute(run, instruction);
            MaybeFlags flags = before.flags();
            flags.zero = is_equal;
            if (!check(run.is(rax, 8, is_equal ? old_a : low) &&
                           run.is(rdx, 8, is_equal ? old_d : high) && has_flags(run, flags),
                       "registers of an exchange of two") ||
                !check(run.outside.get(0x7010, half) == (is_equal ? before.get(rbx, half) : low) &&
                           run.outside.get(0x7010 + half, half) ==
                               (is_equal ? before.get(rcx, half) : high),
                       "memory of an exchange of two"))
                break;
        }
    for (int round = 0; round < 40; ++round)
    {
        Run run;
        Setting before(run);
        const bool is_down = random_numbers.next() % 2;
        run.set(mr_df, is_down, 1);
        // The other bits have no exact meaning here, so that the whole number is not known.
        execute(run, x86(NN_pushfq, 8));
        check(run.is(rsp, 8, 0x7ff8) &&
                  run.outside.names == std::vector<std::string>{"__readeflags"},
              "flags on the stack");
        const uint64_t pushed = run.outside.get(0x7ff8, 8);
        const uint64_t known = uint64_t(before.carry) | uint64_t(before.parity) << 2 |
                               uint64_t(before.zero) << 6 | uint64_t(before.sign) << 7 |
                               uint64_t(is_down) << 10 | uint64_t(before.overflow) << 11;
        check(pushed == (known | (0x5b5b5b5b5b5b5b5b & ~uint64_t(0xcc5))), "the flags as a number");
        const uint64_t wanted = random_numbers.next();
        run.outside.put(0x7ff8, wanted, 8);
        execute(run, x86(round % 2 ? NN_popfw : NN_popfq, round % 2 ? 2 : 8));
        check(run.is(rsp, 8, round % 2 ? 0x7ffa : 0x8000) && run.outside.calls.size() == 1 &&
                  run.outside.calls[0].name == "__writeeflags" &&
                  !run.outside.calls[0].reads_memory && !run.outside.calls[0].writes_memory,
              "other flags from the stack");
        check(has_flags(run, MaybeFlags{get_bit(wanted, 0), get_bit(wanted, 6), get_bit(wanted, 7),
                                        get_bit(wanted, 11), get_bit(wanted, 2)}) &&
                  run.is(mr_df, 1, get_bit(wanted, 10)),
              "flags from the stack");
    }
    for (const uint16 kind : {NN_clc, NN_stc, NN_cmc, NN_cld, NN_std})
        for (const bool old : {false, true})
        {
            Run run;
            const Setting before(run);
            MaybeFlags flags = before.flags();
            run.set(mr_cf, old, 1);
            run.set(mr_df, old, 1);
            execute(run, x86(kind, 4));
            flags.carry = kind == NN_stc || (kind == NN_cmc && !old) ||
                          ((kind == NN_cld || kind == NN_std) && old);
            check(has_flags(run, flags) &&
                      run.is(mr_df, 1, kind == NN_std || (kind != NN_cld && old)),
                  "an instruction for one flag");
        }
    using Condition = std::function<bool(const Setting &)>;
    const std::vector<std::pair<uint16, Condition>> conditions = {
        {NN_cmovo, [](const Setting &f) { return f.overflow; }},
        {NN_cmovno, [](const Setting &f) { return !f.overflow; }},
        {NN_cmovb, [](const Setting &f) { return f.carry; }},
        {NN_cmovnb, [](const Setting &f) { return !f.carry; }},
        {NN_cmovz, [](const Setting &f) { return f.zero; }},
        {NN_cmovnz, [](const Setting &f) { return !f.zero; }},
        {NN_cmovbe, [](const Setting &f) { return f.carry || f.zero; }},
        {NN_cmova, [](const Setting &f) { return !f.carry && !f.zero; }},
        {NN_cmovs, [](const Setting &f) { return f.sign; }},
        {NN_cmovns, [](const Setting &f) { return !f.sign; }},
        {NN_cmovp, [](const Setting &f) { return f.parity; }},
        {NN_cmovnp, [](const Setting &f) { return !f.parity; }},
        {NN_cmovl, [](const Setting &f) { return f.sign != f.overflow; }},
        {NN_cmovge, [](const Setting &f) { return f.sign == f.overflow; }},
        {NN_cmovle, [](const Setting &f) { return f.zero || f.sign != f.overflow; }},
        {NN_cmovg, [](const Setting &f) { return !f.zero && f.sign == f.overflow; }}};
    for (const auto &[kind, condition] : conditions)
        for (const unsigned size : {2u, 4u, 8u})
            for (int round = 0; round < 40; ++round)
            {
                Run run;
                const Setting before(run);
                insn_t instruction = x86(kind, size);
                set_register(instruction.Op1, R_cx, size);
                if (round % 2)
                    set_register(instruction.Op2, R_dx, size);
                else
                    set_memory(instruction.Op2, 0x10, size);
                const uint64_t value =
                    round % 2 ? before.get(rdx, size) : run.outside.get(0x7010, size);
                execute(run, instruction);
                if (!check(run.is(rcx, 8,
                                  before.put(rcx, condition(before) ? value : before.get(rcx, size),
                                             size)) &&
                               has_flags(run, before.flags()),
                           "a move under condition " + std::to_string(kind)))
                    break;
            }
}

void test_x86_vectors()
{
    for (const uint16 kind : {NN_ptest, NN_vptest})
        for (int round = 0; round < 16; ++round)
        {
            Run run;
            const Setting before(run);
            const unsigned size = kind == NN_ptest ? 16 : 32;
            insn_t instruction = x86(kind, 4);
            set_register(instruction.Op1, kind == NN_ptest ? R_xmm0 : R_ymm0, size);
            set_register(instruction.Op2, kind == NN_ptest ? R_xmm0 + 1 : R_ymm0 + 1, size);
            // The bits of the second one are in the first one, outside of it, or both.
            const uint64_t first = 0xf0, second = (round & 1 ? 0x30 : 0) | (round & 2 ? 3 : 0);
            const unsigned lane = round & 4 ? size - 8 : 0;
            for (const uint32_t start : {uint32_t(ymm0), uint32_t(ymm0) + 32})
                run.registers.write(start, Number(256));
            run.registers.write(uint32_t(ymm0) + lane, Number(64, first));
            run.registers.write(uint32_t(ymm0) + 32 + lane, Number(64, second));
            execute(run, instruction);
            check(has_flags(run, Flags{(round & 2) == 0, (round & 1) == 0, false, false, false}),
                  "a test of vectors");
        }
    struct Text
    {
        uint16 kind;
        const char *name;
        const char *end;
        size_t operands;
    };
    for (const Text &text :
         {Text{NN_pcmpistri, "_mm_cmpistr", "i", 3}, Text{NN_vpcmpistri, "_mm_cmpistr", "i", 3},
          Text{NN_pcmpistrm, "_mm_cmpistr", "m", 3}, Text{NN_vpcmpistrm, "_mm_cmpistr", "m", 3},
          Text{NN_pcmpestri, "_mm_cmpestr", "i", 5}, Text{NN_vpcmpestri, "_mm_cmpestr", "i", 5},
          Text{NN_pcmpestrm, "_mm_cmpestr", "m", 5}, Text{NN_vpcmpestrm, "_mm_cmpestr", "m", 5}})
    {
        Run run;
        const Setting before(run);
        insn_t instruction = x86(text.kind, 4);
        set_register(instruction.Op1, R_xmm0, 16);
        set_register(instruction.Op2, R_xmm0 + 1, 16);
        set_number(instruction.Op3, 0xc, 1);
        const MaybeNumber first = run.registers.read({uint32_t(ymm0), 16});
        const MaybeNumber second = run.registers.read({uint32_t(ymm0) + 32, 16});
        execute(run, instruction);
        std::vector<std::string> names;
        for (const char *end : {"c", "z", "s", "o", text.end})
            names.push_back(std::string(text.name) + end);
        check(run.outside.names == names, "the names of a comparison of strings");
        std::vector<MaybeNumber> operands{first};
        if (text.operands == 5)
            operands.push_back(Number(32, before.get(rax, 4)));
        operands.push_back(second);
        if (text.operands == 5)
            operands.push_back(Number(32, before.get(rdx, 4)));
        operands.push_back(Number(8, 0xc));
        check(run.outside.operands == std::vector<std::vector<MaybeNumber>>(5, operands),
              "the operands of a comparison of strings");
        check(run.is(mr_pf, 1, 0) &&
                  (*text.end == 'i' ? run.is(rcx, 8, 0x5b5b5b5b)
                                    : run.registers.read({uint32_t(ymm0), 8}) ==
                                              MaybeNumber(Number(64, 0x5b5b5b5b5b5b5b5b)) &&
                                          run.is(rcx, 8, before.whole.at(rcx))),
              "the result of a comparison of strings");
    }
    for (const unsigned size : {1u, 2u, 4u, 8u})
        for (const unsigned whole : {4u, 8u})
        {
            Run run;
            const Setting before(run);
            insn_t instruction = x86(NN_crc32, whole);
            set_register(instruction.Op1, R_cx, whole);
            set_register(instruction.Op2, R_dx, size);
            execute(run, instruction);
            check(run.outside.names ==
                          std::vector<std::string>{"_mm_crc32_u" + std::to_string(size * 8)} &&
                      run.outside.operands ==
                          std::vector<std::vector<MaybeNumber>>{
                              {Number(32, before.get(rcx, 4)),
                               Number(size * 8, before.get(rdx, size))}} &&
                      run.is(rcx, 8, 0x5b5b5b5b) && has_flags(run, before.flags()),
                  "a checksum");
        }
}

// The microcode for strings has a fixed direction, and SCAS compares the other way round.
void test_x86_strings()
{
    for (const bool is_down : {false, true})
        for (const uint64_t step : {uint64_t(4), ~uint64_t(3)})
        {
            Run run;
            run.set(mr_df, is_down, 1);
            Translator::Instruction around;
            around.string_step = 4;
            around.direction = mr_df;
            run.execute(make(m_mov, num(step, 8), mop_t(), reg(temporary, 8)), nullptr, around);
            check(run.is(temporary, 8, is_down ? ~uint64_t(3) : 4), "the direction of a string");
            run.execute(make(m_mov, num(8, 8), mop_t(), reg(temporary, 8)), nullptr, around);
            check(run.is(temporary, 8, 8), "a number that is not the direction");
            run.execute(make(m_mov, num(4, 4), mop_t(), reg(temporary, 4)), nullptr, around);
            check(run.is(temporary, 4, 4), "a number that is no distance");
            around.direction = mr_none;
            run.execute(make(m_mov, num(step, 8), mop_t(), reg(temporary, 8)), nullptr, around);
            check(run.is(temporary, 8, step), "a processor without a direction");
        }
    for (const bool is_scas : {false, true})
    {
        Run run;
        run.set(rax, 3, 8);
        run.set(rcx, 5, 8);
        Translator::Instruction around;
        if (is_scas)
            around.compared_register = rax;
        run.execute(make(m_sub, reg(rcx, 4), reg(rax, 4), reg(temporary, 4)), nullptr, around);
        check(run.is(temporary, 4, is_scas ? 0xfffffffe : 2), "the difference of SCAS");
        run.execute(make(m_setb, reg(rcx, 4), reg(rax, 4), reg(mr_cf, 1)), nullptr, around);
        check(run.is(mr_cf, 1, is_scas), "the carry of SCAS");
        run.execute(make(m_sub, reg(rcx, 8), num(1, 8), reg(rcx, 8)), nullptr, around);
        check(run.is(rcx, 8, 4), "the number of rounds of SCAS");
    }
}

void test_x86_moves()
{
    {
        Run run;
        run.set(rsp, 0x8000, 8);
        run.set(rax, 0x1111, 8);
        insn_t push = x86(NN_push, 8);
        set_register(push.Op1, R_ax, 8);
        execute(run, push);
        check(run.is(rsp, 8, 0x7ff8) && run.outside.get(0x7ff8, 8) == 0x1111, "push of a register");
        set_register(push.Op1, R_sp, 8);
        execute(run, push);
        check(run.outside.get(0x7ff0, 8) == 0x7ff8, "push of the old stack pointer");
        push = x86(NN_push, 4);
        set_number(push.Op1, 0xffffffff, 4);
        execute(run, push);
        check(run.is(rsp, 8, 0x7fe8) && run.outside.get(0x7fe8, 8) == ~uint64_t(0),
              "push of a number with a sign");
        check(find_x86_rule(push).changes_frame, "push changes the frame");
        insn_t pop = x86(NN_pop, 8);
        set_register(pop.Op1, R_dx, 8);
        execute(run, pop);
        check(run.is(rdx, 8, ~uint64_t(0)) && run.is(rsp, 8, 0x7ff0), "pop");
        // The address uses the new stack pointer.
        set_memory(pop.Op1, 0x20, 8);
        pop.Op1.phrase = R_sp;
        run.outside.put(0x7ff0, 0x2222, 8);
        execute(run, pop);
        check(run.is(rsp, 8, 0x7ff8) && run.outside.get(0x8018, 8) == 0x2222, "pop to memory");
        check(find_x86_rule(pop).changes_frame, "pop to memory changes the frame");
    }
    {
        Run run;
        run.set(rsp, 0x8000, 8);
        run.set(rbp, 0x1234, 8);
        insn_t enter = x86(NN_enter, 8);
        set_number(enter.Op1, 0x20, 2);
        set_number(enter.Op2, 0, 1);
        execute(run, enter);
        check(run.is(rbp, 8, 0x7ff8) && run.is(rsp, 8, 0x7fd8), "enter");
        execute(run, x86(NN_leave, 8));
        check(run.is(rbp, 8, 0x1234) && run.is(rsp, 8, 0x8000), "leave");

        for (const uint32_t kept : {16u, 0u})
        {
            execute(run, x86(kept == 0 ? NN_vzeroall : NN_vzeroupper, 8));
            for (const uint32_t start : {uint32_t(ymm0), uint32_t(ymm0) + 32})
                check(run.registers.read({start + kept, 32 - kept}) == Number((32 - kept) * 8, 0) &&
                          run.registers.read({start, 16}) != MaybeNumber(Number(128, 0)) ==
                              (kept != 0),
                      "zeros in vector registers");
        }
        check(restores_x86_vectors(NN_fxrstor) && !restores_x86_vectors(NN_mov),
              "instructions that restore vectors");

        // An address without a register. What IDA leaves in its fields must not matter.
        insn_t load = x86(NN_mov, 8);
        set_register(load.Op1, R_dx, 8);
        set_memory(load.Op2, 0x5000, 8);
        load.Op2.type = o_mem;
        run.outside.put(0x5000, 0x4242, 8);
        execute(run, load);
        check(run.is(rdx, 8, 0x4242), "a load from an address alone");
        set_memory(load.Op2, 0x4fc0, 8, true);
        load.Op2.type = o_mem;
        run.set(rcx, 0x10, 8);
        run.set(rdx, 0, 8);
        execute(run, load);
        check(run.is(rdx, 8, 0x4242), "a load from an address and an index");
        enter.Op2.value = 1;
        check(find_x86_rule(enter).kind == X86Rule::Kind::none, "enter with a level");
    }
    {
        Run run;
        run.set(rbp, 0x7000, 8);
        run.set(rcx, 0x10, 8);
        run.set(rax, 0xffffffffffffffff, 8);
        insn_t lea = x86(NN_lea, 8);
        set_register(lea.Op1, R_ax, 8);
        set_memory(lea.Op2, -8, 8, true);
        // It does not use the segment.
        lea.segpref = R_fs;
        execute(run, lea);
        check(run.is(rax, 8, 0x7038), "lea");
        run.registers.write(run.map.fs_base()->offset, Number(64, 0x100));
        run.outside.put(0x7138, 0xab, 1);
        // The table begins at RBX, and AL has no sign.
        run.outside.put(0x91ff, 0xcd, 1);
        run.outside.put(0x92ff, 0xef, 1);
        run.set(rbx, 0x9100, 8);
        for (const bool has_segment : {false, true})
        {
            run.set(rax, 0x12345678000000ff, 8);
            insn_t table = x86(NN_xlat, 4);
            table.segpref = has_segment ? R_fs : 0;
            execute(run, table);
            check(run.is(rax, 8, 0x1234567800000000 | (has_segment ? 0xef : 0xcd)),
                  "a byte from a table");
        }
        insn_t load = x86(NN_mov, 1);
        set_register(load.Op1, R_dx, 1);
        set_memory(load.Op2, -8, 1, true);
        load.segpref = R_fs;
        execute(run, load);
        check(run.is(rdx, 1, 0xab), "mov from FS");
        set_memory(load.Op1, 0x40, 1);
        set_register(load.Op2, R_dx, 1);
        load.segpref = 0;
        execute(run, load);
        check(run.outside.get(0x7040, 8) == 0xab, "mov to memory");
    }
    for (const uint16 kind : {NN_movzx, NN_movsx, NN_movsxd})
    {
        const unsigned from = kind == NN_movsxd ? 4 : 1;
        const uint64_t value = kind == NN_movsxd ? 0x80000000 : 0x80;
        Run run;
        run.set(rcx, value, 8);
        insn_t instruction = x86(kind, 8);
        set_register(instruction.Op1, R_ax, 8);
        set_register(instruction.Op2, R_cx, from);
        execute(run, instruction);
        check(run.is(rax, 8, kind == NN_movzx ? value : uint64_t(to_signed(value, from))),
              "a move with more bits");
    }
    for (const uint16 kind :
         {NN_movaps, NN_movups, NN_movapd, NN_movupd, NN_movdqa, NN_movdqu, NN_vmovaps, NN_vmovups,
          NN_vmovapd, NN_vmovupd, NN_vmovdqa, NN_vmovdqu})
    {
        Run run;
        run.set(rbp, 0x7000, 8);
        insn_t instruction = x86(kind, 4);
        set_register(instruction.Op1, R_xmm0, 16);
        set_register(instruction.Op2, R_xmm0 + 1, 16);
        const MaybeNumber wanted = run.registers.read({uint32_t(ymm0) + 32, 16});
        execute(run, instruction);
        check(run.registers.read({uint32_t(ymm0), 16}) == wanted, "a move of a vector");
        set_memory(instruction.Op1, 0, 16);
        execute(run, instruction);
        check(run.outside.load(Number(64, 0x7000), 128) == wanted, "a vector in memory");
        instruction.auxpref |= aux_evex;
        check(find_x86_rule(instruction).kind == X86Rule::Kind::none, "a move with a mask");
    }
    {
        // Something without a model writes to a known place.
        Run run;
        run.set(rbp, 0x7000, 8);
        insn_t instruction = x86(NN_fnstcw, 2);
        set_memory(instruction.Op1, 4, 2);
        bool is_known = false;
        run.outside.put(0x7000, 0x1111111111111111, 8);
        run.execute(
            [&](Translator &translator)
            {
                is_known = forget_x86_memory(translator, instruction, instruction.Op1, "fnstcw");
                return Step::none;
            });
        check(is_known && run.outside.names == std::vector<std::string>{"fnstcw"} &&
                  run.outside.get(0x7000, 8) == 0x11115b5b11111111,
              "two bytes with an unknown value");
        instruction.auxpref &= ~uint32(aux_natad);
        run.execute(
            [&](Translator &translator)
            {
                is_known = forget_x86_memory(translator, instruction, instruction.Op1, "fnstcw");
                return Step::none;
            });
        check(!is_known, "an address with another size");
    }
}

// Linux sets the start of a segment only for the right request, and only when it agrees.
void test_x86_system_call(bool has_microcode, uint64_t number, uint64_t request, bool succeeds)
{
    Run run;
    run.set(rax, number, 8);
    // The kernel reads only half of it.
    run.set(rdi, 0x7700000000 | request, 8);
    run.set(rsi, 0x9000, 8);
    const Place fs = *run.map.fs_base(), gs = *run.map.gs_base();
    run.registers.write(fs.offset, Number(64, 0x100));
    run.registers.write(gs.offset, Number(64, 0x200));
    run.outside.answer = succeeds ? 0 : ~uint64_t(0);
    if (has_microcode)
        run.execute(make(m_call, text(mop_h, "sys_arch_prctl", NOSIZE), mop_t(),
                         call_facts({reg(rdi, 4), reg(rsi, 8)}, {reg(rax, 8)})));
    else
    {
        execute(run, x86(NN_syscall, 8));
        const std::vector<MaybeNumber> &arguments = run.outside.arguments.at(0);
        check(arguments.size() == 7 && arguments[0] == Number(64, number) &&
                  arguments[2] == Number(64, 0x9000),
              "the arguments of a system call");
        check(run.is(rax, 8, *run.outside.answer), "the result of a system call");
    }

    const bool is_done = number == 158 && succeeds;
    const std::string name = std::string(has_microcode ? "arch_prctl" : "syscall") + " " +
                             std::to_string(number) + " with " + std::to_string(request);
    const std::vector<Call> &calls = run.outside.calls;
    check(calls.size() == 1 && calls[0].kind == Call::Kind::system && calls[0].reads_memory &&
              calls[0].writes_memory,
          name + " can change memory");
    check(!run.get(rcx, 8) && !run.get(r11, 8), name + " changes RCX and R11");
    check(run.registers.read(fs) == Number(64, is_done && request == 0x1002 ? 0x9000 : 0x100),
          name + " and FS");
    check(run.registers.read(gs) == Number(64, is_done && request == 0x1001 ? 0x9000 : 0x200),
          name + " and GS");
}

void test_x86_system_calls()
{
    for (const uint64_t request : {0x1001, 0x1002, 0x1003})
        for (const bool succeeds : {true, false})
        {
            test_x86_system_call(true, 158, request, succeeds);
            test_x86_system_call(false, 158, request, succeeds);
            test_x86_system_call(false, 39, request, succeeds);
        }
}

// The status word, whose bits Hex-Rays has in several registers.
constexpr uint64_t condition_bits = 1 << 8 | 1 << 10 | 1 << 14;
void set_status(Run &run, uint64_t value)
{
    run.set(status, value ^ (random_numbers.next() & condition_bits), 2);
    run.set(c0, value >> 8 & 1, 1);
    run.set(c2, value >> 10 & 1, 1);
    run.set(c3, value >> 14 & 1, 1);
}
bool has_status(Run &run, std::optional<uint64_t> value)
{
    run.execute(make(m_mov, reg(status, 2), mop_t(), reg(rbx, 2)));
    return value ? run.is(rbx, 2, *value) : !run.get(rbx, 2);
}

void test_x87_status()
{
    for (int round = 0; round < 50; ++round)
    {
        const uint64_t value = cut(random_numbers.next(), 2), other = cut(random_numbers.next(), 2);
        Run run;
        set_status(run, value);
        check(has_status(run, value), "the status word has the bits of comparisons");
        run.set(rax, other, 2);
        run.execute(make(m_mov, reg(rax, 2), mop_t(), reg(status, 2)));
        check(run.is(c0, 1, other >> 8 & 1) && run.is(c2, 1, other >> 10 & 1) &&
                  run.is(c3, 1, other >> 14 & 1) && has_status(run, other),
              "the bits of comparisons come from the status word");
        // A comparison writes only one of them.
        run.execute(make(m_mov, num(1, 1), mop_t(), reg(c2, 1)));
        check(has_status(run, other | 1 << 10), "a comparison changes the status word");

        set_status(run, value);
        execute(run, x86(round % 2 ? NN_fclex : NN_fnclex, 4));
        check(has_status(run, value & 0x7f00), "FCLEX keeps the conditions");
        execute(run, x86(round % 2 ? NN_finit : NN_fninit, 4));
        check(has_status(run, 0), "FINIT");
    }
    const auto complete = [](Run &run, uint16 kind)
    {
        run.outside.names.clear();
        run.execute(
            [&](Translator &translator)
            {
                add_x87_status(translator, x86(kind, 4));
                return Step::none;
            });
        return run.outside.names.size();
    };
    for (const uint16 kind :
         {NN_fcom,    NN_fcom2,  NN_fcomp,   NN_fcomp3,  NN_fcomp5,   NN_fcompp,
          NN_ficom,   NN_ficomp, NN_ftst,    NN_fucom,   NN_fucomp,   NN_fucompp,
          NN_fcomi,   NN_fcomip, NN_fucomi,  NN_fucomip, NN_fcmovb,   NN_fcmove,
          NN_fcmovbe, NN_fcmovu, NN_fcmovnb, NN_fcmovne, NN_fcmovnbe, NN_fcmovnu})
    {
        Run run;
        set_status(run, 1 << 10);
        // The number for everything unknown is 0x5b5b.
        check(complete(run, kind) == 1 && has_status(run, (0x5b5b & ~condition_bits) | 1 << 10),
              "a comparison changes the other bits of the status word, too");
    }
    Run run;
    set_status(run, 0);
    check(complete(run, NN_fxam) == 1 && has_status(run, 0x5b5b), "FXAM sets all conditions");
    set_status(run, 7);
    check(complete(run, NN_fadd) == 0 && has_status(run, 7), "the microcode has the others");
}

void test_x87_memory()
{
    Translator::Instruction around;
    around.has_ten_bytes = true;
    constexpr mreg_t last = st0 + 7 * 16;
    for (const bool is_global : {false, true})
    {
        constexpr uint64_t place = 0x7000;
        Run run;
        run.set(rax, 0x7000, 8);
        // There is nothing behind the ten bytes.
        run.outside.put(place, 0x123456789abcdef0, 8);
        run.outside.put(place + 8, 0x4001, 2);
        run.execute(is_global ? make(m_mov, global(0x7000, 16), mop_t(), reg(last, 16))
                              : make(m_ldx, reg(selector_ds, 2), reg(rax, 8), reg(last, 16)),
                    nullptr, around);
        check(run.is(last, 8, 0x123456789abcdef0) && run.is(last + 8, 8, 0x4001),
              "a number with ten bytes is loaded");
        for (const uint64_t at : {place, place + 8})
            run.outside.put(at, 0xeeeeeeeeeeeeeeee, 8);
        run.execute(is_global ? make(m_mov, reg(last, 16), mop_t(), global(0x7000, 16))
                              : make(m_stx, reg(last, 16), reg(selector_ds, 2), reg(rax, 8)),
                    nullptr, around);
        check(run.outside.get(place, 8) == 0x123456789abcdef0 &&
                  run.outside.get(place + 8, 8) == 0xeeeeeeeeeeee4001,
              "a number with ten bytes is stored");
        // Smaller ones keep their size.
        run.execute(make(m_ldx, reg(selector_ds, 2), reg(rax, 8), reg(rcx, 4)), nullptr, around);
        check(is_global || run.is(rcx, 8, 0x9abcdef0), "a smaller number in the same instruction");
    }
    Run run;
    run.set(rax, 0x7000, 8);
    run.set(last, 5, 8);
    run.set(last + 8, 0, 8);
    run.outside.put(0x7008, 0xeeeeeeeeeeeeeeee, 8);
    run.execute(make(m_call, text(mop_h, "__FBSTP__", 0), mop_t(),
                     call_facts({reg(rax, 8), reg(last, 16)}, {})));
    check(run.outside.get(0x7000, 8) == 0x5b5b5b5b5b5b5b5b &&
              run.outside.get(0x7008, 8) == 0xeeeeeeeeeeee0000 && run.outside.calls.empty(),
          "FBSTP stores ten bytes");

    insn_t instruction = x86(NN_fld, 4);
    set_memory(instruction.Op2, 0x10, 4);
    check(!has_long_double(instruction), "FLD with 32 bits");
    for (const op_dtype_t type : {dt_tbyte, dt_packreal})
    {
        instruction.Op2.dtype = type;
        check(has_long_double(instruction), "FLD with 80 bits");
    }
    instruction.Op2.type = o_reg;
    check(!has_long_double(instruction), "FLD with a register");
}

// The environment of x87, and all of its registers.
void test_x87_state()
{
    const auto is_known = [](const Run &run)
    {
        bool result = false;
        for (mreg_t number = 0; number < 8; ++number)
            result |= run.get(st0 + number * 16, 16).has_value();
        return result;
    };
    for (const unsigned size : {2, 4})
        for (const uint16 kind : {NN_fstenv, NN_fnstenv, NN_fsave, NN_fnsave})
        {
            const bool has_registers = kind == NN_fsave || kind == NN_fnsave;
            const uint64_t bytes = 7 * size + (has_registers ? 80 : 0);
            const std::string name =
                "instruction " + std::to_string(kind) + " with " + std::to_string(bytes) + " bytes";
            Run run;
            run.set(rbp, 0x7000, 8);
            set_status(run, 0x4523);
            for (uint64_t at = 0x7000; at < 0x7100; ++at)
                run.outside.put(at, 0xee, 1);
            insn_t instruction = x86(kind, size);
            set_memory(instruction.Op1, 0x10, 1);
            check(find_x86_rule(instruction).replaces_microcode, name + " has a rule");
            execute(run, instruction);
            check(run.outside.get(0x7010 + size, 2) == 0x4523, name + " stores the status word");
            uint64_t changed = 0;
            for (uint64_t at = 0x7000; at < 0x7100; ++at)
                if (run.outside.get(at, 1) != 0xee)
                    ++changed;
                else
                    check(at < 0x7010 || at >= 0x7010 + bytes, name + " leaves a byte");
            check(changed == bytes, name + " stores " + std::to_string(changed));
            check(has_status(run, has_registers ? 0 : 0x4523), name + " has another status word");
        }
    for (const unsigned size : {2, 4})
        for (const uint16 kind : {NN_fldenv, NN_frstor})
        {
            Run run;
            run.set(rbp, 0x7000, 8);
            set_status(run, 0);
            for (mreg_t at = 0; at < 16; ++at)
                run.set(st0 + at * 8, 1, 8);
            run.outside.put(0x7010, 0x37f, 2);
            run.outside.put(0x7010 + size, 0xc481, 2);
            insn_t instruction = x86(kind, size);
            set_memory(instruction.Op1, 0x10, 1);
            check(find_x86_rule(instruction).replaces_microcode && is_known(run), "FLDENV");
            execute(run, instruction);
            // The exception is masked.
            check(has_status(run, 0x4401) && !is_known(run) && run.get(rax, 8) &&
                      run.outside.calls.size() == 1 && run.outside.calls[0].reads_memory &&
                      !run.outside.calls[0].writes_memory,
                  "FLDENV and FRSTOR load the status word, and change all registers");
        }
    // Bits 7 and 15 tell whether an exception is not masked.
    for (int round = 0; round < 200; ++round)
    {
        const uint64_t old = cut(random_numbers.next(), 2), loaded = cut(random_numbers.next(), 2),
                       control = cut(random_numbers.next(), 2);
        const auto summarize = [](uint64_t word, uint64_t masks)
        { return (word & 0x7f7f) | ((word & ~masks & 0x3f) != 0 ? 0x8080 : 0); };
        insn_t instruction = x86(NN_fldenv, 4);
        set_memory(instruction.Op1, 0x10, 1);
        Run run;
        run.set(rbp, 0x7000, 8);
        set_status(run, old);
        run.outside.put(0x7010, control, 2);
        run.outside.put(0x7014, loaded, 2);
        execute(run, instruction);
        check(has_status(run, summarize(loaded, control)), "FLDENV with an exception");
        set_status(run, old);
        instruction.itype = NN_fldcw;
        instruction.Op1.dtype = dt_word;
        run.execute(
            [&](Translator &translator)
            {
                add_x87_status(translator, instruction);
                return Step::none;
            });
        check(has_status(run, summarize(old, control)), "FLDCW with an exception");
        set_status(run, old);
        instruction.itype = NN_fnstenv;
        execute(run, instruction);
        check(run.outside.get(0x7014, 2) == old && has_status(run, old & 0x7f7f),
              "FNSTENV with an exception");
    }

    Run run;
    set_status(run, 0);
    run.execute(
        [](Translator &translator)
        {
            Translator::Effects effects;
            effects.changes_x87 = true;
            translator.forget("unknown", effects);
            return Step::none;
        });
    check(!is_known(run) && !run.get(status, 2) && !run.get(c0, 1) && !run.get(c3, 1) &&
              run.get(rax, 8),
          "an instruction that changes x87");
    for (const uint16 kind : {NN_fxrstor, NN_fxrstor64, NN_xrstor, NN_xrstors})
        check(restores_x86_vectors(kind) && !changes_x87_stack(kind), "FXRSTOR");
    for (const uint16 kind : {NN_fxtract, NN_fincstp, NN_fdecstp})
        check(changes_x87_stack(kind) && !restores_x86_vectors(kind), "FINCSTP");
    check(!restores_x86_vectors(NN_fxsave) && !changes_x87_stack(NN_fxch), "FXSAVE and FXCH");
    insn_t instruction = x86(NN_fld, 4);
    set_memory(instruction.Op2, 0x10, 4);
    instruction.Op1.type = o_fpreg;
    check(is_x87_instruction(instruction, "fld") &&
              is_x87_instruction(x86(NN_fincstp, 4), "fincstp") &&
              is_x87_instruction(x86(NN_fld1, 4), "fld1"),
          "instructions of x87");
    std::swap(instruction.Op1, instruction.Op2);
    instruction.Op2.type = o_void;
    check(!is_x87_instruction(instruction, "fldcw") &&
              !is_x87_instruction(x86(NN_cpuid, 4), "cpuid"),
          "instructions without registers of x87");

    // What a function that is called can change, when something uses it here.
    const RegisterMap map = make_registers();
    const auto list = [&](const std::map<mreg_t, uint32_t> &used)
    {
        std::vector<std::pair<uint32_t, uint32_t>> places;
        for (const Place &place : map.list_floating_unit(used))
            places.emplace_back(place.offset, place.size);
        return places;
    };
    using Places = std::vector<std::pair<uint32_t, uint32_t>>;
    check(list({{rax, 8}, {ymm0, 32}, {mm0 + 64, 4}}).empty(), "nothing uses x87");
    check(list({{st0 + 20, 2}, {mm0 + 56, 8}}) == Places{{st0 + 16, 16}, {mm0 + 56, 8}},
          "only some registers of x87 and MMX are used");
    for (const mreg_t used : {status, c0, c2, c3})
        check(list({{used, 1}}) == Places{{status, 2}, {c0, 1}, {c2, 1}, {c3, 1}},
              "the status word is used");
}

void test_x86_jumps()
{
    // By all names that IDA has for them.
    using Condition = std::function<bool(const Flags &)>;
    const std::vector<std::pair<std::vector<uint16>, Condition>> conditions = {
        {{NN_jo}, [](const Flags &f) { return f.overflow; }},
        {{NN_jno}, [](const Flags &f) { return !f.overflow; }},
        {{NN_jb, NN_jc, NN_jnae}, [](const Flags &f) { return f.carry; }},
        {{NN_jae, NN_jnb, NN_jnc}, [](const Flags &f) { return !f.carry; }},
        {{NN_je, NN_jz}, [](const Flags &f) { return f.zero; }},
        {{NN_jne, NN_jnz}, [](const Flags &f) { return !f.zero; }},
        {{NN_jbe, NN_jna}, [](const Flags &f) { return f.carry || f.zero; }},
        {{NN_ja, NN_jnbe}, [](const Flags &f) { return !f.carry && !f.zero; }},
        {{NN_js}, [](const Flags &f) { return f.sign; }},
        {{NN_jns}, [](const Flags &f) { return !f.sign; }},
        {{NN_jp, NN_jpe}, [](const Flags &f) { return f.parity; }},
        {{NN_jnp, NN_jpo}, [](const Flags &f) { return !f.parity; }},
        {{NN_jl, NN_jnge}, [](const Flags &f) { return f.sign != f.overflow; }},
        {{NN_jge, NN_jnl}, [](const Flags &f) { return f.sign == f.overflow; }},
        {{NN_jle, NN_jng}, [](const Flags &f) { return f.zero || f.sign != f.overflow; }},
        {{NN_jg, NN_jnle}, [](const Flags &f) { return !f.zero && f.sign == f.overflow; }}};
    size_t names = 0;
    for (const auto &[kinds, condition] : conditions)
        for (const uint16 kind : kinds)
        {
            ++names;
            insn_t jump = x86(kind, 8);
            jump.Op1.type = o_near;
            jump.Op1.addr = 0x2000;
            check(find_x86_rule(jump).kind == X86Rule::Kind::branch &&
                      find_x86_rule(jump).target == 0x2000,
                  "a jump with a condition");
            for (unsigned bits = 0; bits < 32; ++bits)
            {
                const Flags flags{bool(bits & 1), bool(bits & 2), bool(bits & 4), bool(bits & 8),
                                  bool(bits & 16)};
                Run run;
                run.set(mr_cf, flags.carry, 1);
                run.set(mr_zf, flags.zero, 1);
                run.set(mr_sf, flags.sign, 1);
                run.set(mr_of, flags.overflow, 1);
                run.set(mr_pf, flags.parity, 1);
                if (!check(run.execute([&](Translator &translator)
                                       { return find_x86_condition(translator, jump); }) ==
                               Number(1, condition(flags)),
                           "the condition of jump " + std::to_string(kind)))
                    break;
            }
        }
    check(names == 30, "all names of the conditions are tested");
    insn_t other = x86(NN_jmp, 8);
    other.Op1.type = o_near;
    other.Op1.addr = 0x3000;
    check(find_x86_rule(other).kind == X86Rule::Kind::jump && find_x86_rule(other).target == 0x3000,
          "jmp");
    other.itype = NN_call;
    check(find_x86_rule(other).kind == X86Rule::Kind::call, "call");
    set_register(other.Op1, R_ax, 8);
    check(find_x86_rule(other).kind == X86Rule::Kind::none, "a near call needs an address");

    const auto find_target = [](Run &run, const insn_t &instruction)
    {
        return run.execute([&](Translator &translator)
                           { return find_x86_target(translator, instruction); });
    };
    for (const auto &[itype, kind] : {std::make_pair(NN_jmpni, X86Rule::Kind::computed_jump),
                                      std::make_pair(NN_callni, X86Rule::Kind::computed_call)})
    {
        Run run;
        run.set(rbp, 0x7000, 8);
        run.set(rcx, 0x10, 8);
        run.outside.put(0x7000 + 0x40 - 8, 0x402000, 8);
        insn_t computed = x86(itype, 8);
        set_register(computed.Op1, R_ax, 8);
        run.set(rax, 0x401000, 8);
        check(find_x86_rule(computed).kind == kind, "a computed jump or call");
        check(find_target(run, computed) == Number(64, 0x401000), "a target in a register");
        set_memory(computed.Op1, -8, 8, true);
        check(find_x86_rule(computed).kind == kind, "a computed jump or call through memory");
        check(find_target(run, computed) == Number(64, 0x402000), "a target in memory");
        set_memory(computed.Op1, -8, 4, true);
        check(find_x86_rule(computed).kind == X86Rule::Kind::none, "a target of another size");
    }
    {
        Run run;
        run.set(rsp, 0x8000, 8);
        run.outside.put(0x8000, 0x401234, 8);
        run.outside.put(0x8008, 0x405678, 8);
        insn_t leave = x86(NN_retn, 8);
        check(find_x86_rule(leave).kind == X86Rule::Kind::leave, "a return");
        check(find_target(run, leave) == Number(64, 0x401234) && run.is(rsp, 8, 0x8008),
              "a return takes the address from the stack");
        set_number(leave.Op1, 0x18, 2);
        check(find_target(run, leave) == Number(64, 0x405678) && run.is(rsp, 8, 0x8028),
              "a return can remove arguments");
    }
    for (const uint16 kind : {NN_jcxz, NN_jecxz, NN_jrcxz, NN_cpuid, NN_imul})
        check(find_x86_rule(x86(kind, 8)).kind == X86Rule::Kind::none,
              "an instruction without a rule");
    insn_t old = x86(NN_leave, 8);
    old.auxpref = aux_natad | aux_natop;
    check(find_x86_rule(old).kind == X86Rule::Kind::none, "code with 16 bits");
}
} // namespace

int main()
{
    test_calculations();
    test_floating_point();
    test_operands();
    test_memory();
    test_others();
    test_surroundings();
    test_x86_calculations();
    test_x86_exchanges();
    test_x86_bits();
    test_x86_shifts();
    test_x86_pairs();
    test_x86_vectors();
    test_x86_strings();
    test_x86_moves();
    test_x86_system_calls();
    test_x87_status();
    test_x87_memory();
    test_x87_state();
    test_x86_jumps();
    constexpr int operations = m_fdiv + 1;
    static_assert(operations == 73, "Hex-Rays has other operations");
    for (int opcode = 0; opcode < operations; ++opcode)
        check(tested_operations.count(opcode) != 0,
              "operation " + std::to_string(opcode) + " is not tested");
    if (failures == 0)
        std::cout << "symbolic rules: all " << operations << " operations and "
                  << tested_kinds.size() << " kinds of operands passed\n";
    return failures != 0;
}
