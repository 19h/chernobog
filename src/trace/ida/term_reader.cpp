#include "term_reader.hpp"
#include "database.hpp"
#include "instructions.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include <ua.hpp>
#include "../../common/warn_on.h"

namespace chernobog::trace::ida
{
namespace
{
using Op = Term::Op;

bool contains(const minsn_t &instruction, const minsn_t &part);
bool contains(const mop_t &operand, const minsn_t &part)
{
    if (operand.t == mop_d)
        return contains(*operand.d, part);
    if (operand.t == mop_f)
        for (const mcallarg_t &argument : operand.f->args)
            if (contains(argument, part))
                return true;
    return false;
}
bool contains(const minsn_t &instruction, const minsn_t &part)
{
    return &instruction == &part || contains(instruction.l, part) ||
           contains(instruction.r, part) || contains(instruction.d, part);
}

const minsn_t *find_whole(const mblock_t &block, const minsn_t &part)
{
    for (const minsn_t *instruction = block.head; instruction != nullptr;
         instruction = instruction->next)
        if (contains(*instruction, part))
            return instruction;
    return nullptr;
}

struct Operation
{
    mcode_t code;
    Op op;
};
constexpr Operation operations[] = {
    {m_add, Op::add},         {m_sub, Op::subtract},
    {m_mul, Op::multiply},    {m_udiv, Op::divide},
    {m_and, Op::bit_and},     {m_or, Op::bit_or},
    {m_xor, Op::bit_xor},     {m_bnot, Op::bit_not},
    {m_neg, Op::negate},      {m_xdu, Op::zero_extend},
    {m_xds, Op::sign_extend}, {m_low, Op::low},
    {m_high, Op::high},       {m_shl, Op::shift_left},
    {m_shr, Op::shift_right}, {m_sar, Op::shift_right_signed},
    {m_setz, Op::equal},      {m_setnz, Op::unequal},
    {m_setb, Op::below},      {m_setl, Op::less},
};

class TermReader
{
  public:
    TermReader(const mblock_t &block, const minsn_t &whole) : block_(block), whole_(whole) {}

    std::optional<Claim> run()
    {
        const mop_t &result = whole_.d;
        if (result.t != mop_r || result.size < 1 || result.size > 8 || whole_.ea < block_.start ||
            whole_.ea >= block_.end)
            return std::nullopt;
        const std::string name = name_target(whole_.ea, result.r, size_t(result.size));
        std::optional<Term> term = name.empty() ? std::nullopt : read(whole_);
        // Everybody knows what a plain copy does.
        if (!term || term->op == Op::input || claim_.inputs.empty())
            return std::nullopt;
        check_term(*term, claim_.inputs.size());
        claim_.kind = Claim::Kind::equal;
        claim_.address = uint64_t(whole_.ea);
        claim_.code = read_code(whole_.ea);
        claim_.place = name + ":after";
        claim_.term = std::move(*term);
        return std::move(claim_);
    }

  private:
    static DatabaseCode read_code(ea_t address)
    {
        return CurrentDatabase().read(uint64_t(address), get_item_size(address));
    }

    // The name of a register that an instruction of the program sets, whatever happens.
    static std::string name_target(ea_t address, mreg_t number, size_t size)
    {
        const std::optional<insn_t> instruction = decode(address);
        if (!instruction || is_predicated(*instruction) || is_conditional_move(*instruction) ||
            !sets_register(*instruction, number, size))
            return "";
        return name_decompiler_register(number, size);
    }

    std::optional<Term> read(const minsn_t &instruction)
    {
        const int size = instruction.d.size;
        if (size < 1 || size > 8 || size_t(size_) >= Term::most_terms)
            return std::nullopt;
        ++size_;
        if (instruction.opcode == m_mov)
            return read(instruction.l);
        for (const Operation &operation : operations)
        {
            if (operation.code != instruction.opcode)
                continue;
            Term term;
            term.op = operation.op;
            term.bits = uint8_t(8 * size);
            std::optional<Term> left = read(instruction.l);
            if (!left)
                return std::nullopt;
            term.of.push_back(std::move(*left));
            if (count_operands(term.op) == 1)
                return term;
            std::optional<Term> right =
                is_shift(term.op) ? read_count(instruction.r, term.bits) : read(instruction.r);
            if (!right)
                return std::nullopt;
            term.of.push_back(std::move(*right));
            return term;
        }
        return std::nullopt;
    }

    static bool is_shift(Op op)
    {
        return op == Op::shift_left || op == Op::shift_right || op == Op::shift_right_signed;
    }

    // Processors do different things when all bits are shifted out.
    static std::optional<Term> read_count(const mop_t &operand, unsigned bits)
    {
        if (operand.t != mop_n || operand.nnn->value >= bits)
            return std::nullopt;
        return Term{Op::number, 8, operand.nnn->value, {}};
    }

    std::optional<Term> read(const mop_t &operand)
    {
        if (operand.size < 1 || operand.size > 8)
            return std::nullopt;
        const uint8_t bits = uint8_t(8 * operand.size);
        if (operand.t == mop_n)
            return Term{Op::number, bits, operand.nnn->value & ~uint64_t(0) >> (64 - bits), {}};
        if (operand.t == mop_d)
            return read(*operand.d);
        if (operand.t != mop_r)
            return std::nullopt;
        const std::optional<size_t> input = find_input(operand.r, size_t(operand.size));
        return input ? std::optional<Term>(Term{Op::input, bits, *input, {}}) : std::nullopt;
    }

    // Where the program has the value that the microcode finds in a register. An assignment
    // that the microcode does not have any more can have changed the register meanwhile.
    std::optional<size_t> find_input(mreg_t number, size_t size)
    {
        const rlist_t wanted(number, int(size));
        const minsn_t *source = whole_.prev;
        while (source != nullptr &&
               !block_.build_def_list(*source, MAY_ACCESS).reg.has_common(wanted))
            source = source->prev;
        Claim::Input input;
        if (source == nullptr)
        {
            // Every execution of the block begins there.
            input.address = uint64_t(block_.start);
            input.place = name_decompiler_register(number, size);
            input.name = input.place;
            if (input.place.empty() || !decode(block_.start))
                return std::nullopt;
        }
        else
        {
            if (source->d.t != mop_r || source->d.r != number || size_t(source->d.size) < size ||
                source->ea < block_.start || source->ea > whole_.ea)
                return std::nullopt;
            input.address = uint64_t(source->ea);
            input.name = name_target(source->ea, number, size);
            if (input.name.empty())
                return std::nullopt;
            input.place = input.name + ":after";
        }
        for (size_t at = 0; at < claim_.inputs.size(); ++at)
            if (claim_.inputs[at].address == input.address &&
                claim_.inputs[at].place == input.place)
                return at;
        input.code = read_code(ea_t(input.address));
        claim_.inputs.push_back(std::move(input));
        return claim_.inputs.size() - 1;
    }

    const mblock_t &block_;
    const minsn_t &whole_;
    Claim claim_;
    size_t size_ = 0;
};
} // namespace

std::optional<Claim> read_term(const mblock_t &block, const minsn_t &part)
{
    const minsn_t *whole = find_whole(block, part);
    return whole != nullptr ? TermReader(block, *whole).run() : std::nullopt;
}
} // namespace chernobog::trace::ida
