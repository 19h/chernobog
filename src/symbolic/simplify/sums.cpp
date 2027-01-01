#include "deobf/analysis/mba_smt.hpp"
#include "shorten.hpp"
#include <algorithm>
#include <map>

// Sums that hide behind operations on bits, such as (a ^ b) + 2 * (a & b). The search for them
// is the one that Chernobog uses for microcode, which knows programs with registers. A term
// becomes such a program with one assignment.
namespace chernobog::symbolic
{
namespace
{
// Fewer operations are as short as they can be, or the rules know them.
constexpr size_t least_operations = 3, most_operations = 100;
constexpr size_t most_parts = mba_smt::limits::synthesis_inputs;
// Bits below a sum that was multiplied by 2, 4 or 8.
constexpr uint32_t most_joined = 3;
// Most results come much earlier.
constexpr unsigned most_milliseconds = 400, most_milliseconds_each = 150;

bool is_on_bits(Op op)
{
    return op == Op::bit_and || op == Op::bit_or || op == Op::bit_xor || op == Op::bit_not;
}
bool is_number(Term term) { return term->op == Op::number; }

class Converter
{
  public:
    Converter(Terms &terms, uint32_t bits) : t_(terms), bits_(bits) {}

    // Nothing when it is too large.
    mba_smt::Term convert(Term term)
    {
        if (const auto found = known_.find(term); found != known_.end())
        {
            is_shared_ = is_shared_ || !is_number(term);
            operations_ += found->second.operations;
            return operations_ > most_operations ? nullptr : found->second.term;
        }
        const size_t before = operations_;
        const mba_smt::Term converted = convert_new(term);
        if (converted)
            known_[term] = {converted, operations_ - before};
        return operations_ > most_operations ? nullptr : converted;
    }

    // Whether a search has a chance: a part occurs more than once, and there are operations on
    // bits. The rules sort all others.
    bool is_worth_it() const
    {
        return has_bits_ && is_shared_ && operations_ >= least_operations &&
               parts_.size() <= most_parts;
    }

    Term restore(const mba_smt::Term &term) const
    {
        using mba_smt::Op;
        const auto left = [&] { return restore(term->left); };
        const auto right = [&] { return restore(term->right); };
        // A comparison has 8 bits there.
        const auto widen = [&](Term truth)
        { return truth ? t_.resize(truth, term->bits) : nullptr; };
        const auto apply = [&](symbolic::Op op) -> Term
        {
            const Term a = left(), b = right();
            return a && b ? t_.make(op, term->bits, {a, b}) : nullptr;
        };
        const auto compare = [&](symbolic::Op op) -> Term
        {
            const Term a = left(), b = right();
            return a && b ? t_.make(op, 1, {a, b}) : nullptr;
        };
        switch (term->op)
        {
        case Op::Constant:
            return t_.number(term->bits, term->value & mask_of(term->bits));
        case Op::Variable:
            return term->value < parts_.size() ? parts_[size_t(term->value)] : nullptr;
        case Op::Add:
            return apply(symbolic::Op::add);
        case Op::Sub:
            return apply(symbolic::Op::subtract);
        case Op::Mul:
            return apply(symbolic::Op::multiply);
        case Op::And:
            return apply(symbolic::Op::bit_and);
        case Op::Or:
            return apply(symbolic::Op::bit_or);
        case Op::Xor:
            return apply(symbolic::Op::bit_xor);
        case Op::Shl:
            return apply(symbolic::Op::shift_left);
        case Op::Shr:
            return apply(symbolic::Op::shift_right);
        case Op::Sar:
            return apply(symbolic::Op::shift_right_signed);
        case Op::Equal:
            return widen(compare(symbolic::Op::equal));
        case Op::UnsignedLess:
            return widen(compare(symbolic::Op::below));
        case Op::SignedLess:
            return widen(compare(symbolic::Op::less));
        case Op::NotEqual:
        {
            const Term is_equal = compare(symbolic::Op::equal);
            return is_equal ? widen(t_.bit_not(is_equal)) : nullptr;
        }
        case Op::Not:
        {
            const Term a = left();
            return a ? t_.bit_not(a) : nullptr;
        }
        case Op::Neg:
        {
            const Term a = left();
            return a ? t_.negate(a) : nullptr;
        }
        case Op::ZeroExtend:
        case Op::Low:
        {
            const Term a = left();
            return a ? t_.resize(a, term->bits) : nullptr;
        }
        case Op::SignExtend:
        {
            const Term a = left();
            return a ? t_.resize_signed(a, term->bits) : nullptr;
        }
        case Op::High:
        {
            const Term a = left();
            return a ? t_.extract(a, a->bits - term->bits, term->bits) : nullptr;
        }
        case Op::UnsignedDivide:
        case Op::Load:
            return nullptr;
        }
        return nullptr;
    }

    const std::vector<Term> &parts() const { return parts_; }
    std::vector<unsigned> widths() const { return std::vector<unsigned>(parts_.size(), bits_); }

  private:
    struct Known
    {
        mba_smt::Term term;
        size_t operations = 0;
    };

    mba_smt::Term number(uint64_t value) const
    {
        return mba_smt::constant(value & mask_of(bits_), bits_);
    }
    mba_smt::Term combine(mba_smt::Op op, mba_smt::Term a, mba_smt::Term b)
    {
        ++operations_;
        return a && b ? mba_smt::expression(op, std::move(a), std::move(b)) : nullptr;
    }
    mba_smt::Term make_part(Term term)
    {
        parts_.push_back(term);
        return mba_smt::variable(parts_.size() - 1, bits_);
    }

    mba_smt::Term convert_new(Term term)
    {
        if (is_number(term))
            return number(term->value);
        has_bits_ = has_bits_ || is_on_bits(term->op);
        switch (term->op)
        {
        case Op::add:
        case Op::multiply:
        case Op::bit_and:
        case Op::bit_or:
        case Op::bit_xor:
        {
            mba_smt::Term all = convert(term->of[0]);
            for (size_t at = 1; at < term->of.size() && all; ++at)
                all = combine(operation_of(term->op), all, convert(term->of[at]));
            return all;
        }
        case Op::bit_not:
        {
            ++operations_;
            mba_smt::Term of = convert(term->of[0]);
            return of ? mba_smt::expression(mba_smt::Op::Not, std::move(of)) : nullptr;
        }
        case Op::join:
        {
            // The rules make one from a sum when the numbers have no bit in common, such as
            // 2 * x + 1.
            const uint32_t low = term->of.back()->bits;
            if (low > most_joined)
                return make_part(term);
            const Term below = t_.extract(term, 0, low);
            const mba_smt::Term high =
                combine(mba_smt::Op::Mul, convert_low(t_.extract(term, low, bits_ - low)),
                        number(uint64_t(1) << low));
            return combine(mba_smt::Op::Add, high,
                           low == 1 ? convert_bit(below) : convert(t_.resize(below, bits_)));
        }
        case Op::zero_extend:
            return term->of[0]->bits == 1 ? convert_bit(term->of[0]) : make_part(term);
        case Op::sign_extend:
            return term->of[0]->bits == 1
                       ? combine(mba_smt::Op::Mul, convert_bit(term->of[0]), number(~uint64_t(0)))
                       : make_part(term);
        case Op::choose:
            if (!is_number(term->of[1]) || !is_number(term->of[2]))
                return make_part(term);
            return combine(mba_smt::Op::Add,
                           combine(mba_smt::Op::Mul, convert_bit(term->of[0]),
                                   number(term->of[1]->value - term->of[2]->value)),
                           number(term->of[2]->value));
        default:
            return make_part(term);
        }
    }

    static mba_smt::Op operation_of(Op op)
    {
        switch (op)
        {
        case Op::add:
            return mba_smt::Op::Add;
        case Op::multiply:
            return mba_smt::Op::Mul;
        case Op::bit_and:
            return mba_smt::Op::And;
        case Op::bit_or:
            return mba_smt::Op::Or;
        default:
            return mba_smt::Op::Xor;
        }
    }

    // A number with the same lowest bits as a smaller term. The others can be anything.
    mba_smt::Term convert_low(Term term)
    {
        if (term->op == Op::extract && term->value == 0 && term->of[0]->bits <= 64)
            return convert(t_.resize(term->of[0], bits_));
        if (!is_on_bits(term->op) && term->op != Op::add && term->op != Op::multiply)
            return convert(t_.resize(term, bits_));
        mba_smt::Term all = convert_low(term->of[0]);
        has_bits_ = has_bits_ || is_on_bits(term->op);
        if (term->op == Op::bit_not)
        {
            ++operations_;
            return all ? mba_smt::expression(mba_smt::Op::Not, std::move(all)) : nullptr;
        }
        for (size_t at = 1; at < term->of.size() && all; ++at)
            all = combine(operation_of(term->op), all, convert_low(term->of[at]));
        return operations_ > most_operations ? nullptr : all;
    }

    // One bit as a number.
    mba_smt::Term convert_bit(Term bit)
    {
        has_bits_ = true;
        if (bit->op == Op::bit_not)
            return combine(mba_smt::Op::Sub, number(1), convert_bit(bit->of[0]));
        if (bit->op == Op::bit_and)
        {
            mba_smt::Term all = convert_bit(bit->of[0]);
            for (size_t at = 1; at < bit->of.size(); ++at)
                all = combine(mba_smt::Op::And, all, convert_bit(bit->of[at]));
            return all;
        }
        if (bit->op == Op::extract && bit->value == 0 && bit->of[0]->bits <= 64)
            return combine(mba_smt::Op::And, convert(t_.resize(bit->of[0], bits_)), number(1));
        // A part that is 0 or 1. The search does not know about that, so it gets a number of
        // which only the lowest bit counts.
        const auto [found, is_new] = known_.try_emplace(bit);
        if (is_new)
            found->second.term = make_part(t_.resize(bit, bits_));
        else
            is_shared_ = true;
        return combine(mba_smt::Op::And, found->second.term, number(1));
    }

    Terms &t_;
    const uint32_t bits_;
    std::vector<Term> parts_;
    std::unordered_map<Term, Known> known_;
    size_t operations_ = 0;
    bool has_bits_ = false, is_shared_ = false;
};
} // namespace

namespace
{
// A sum in which each part has one factor. Operations of a part with a mask become a sum with
// the part and the fewer bits of both: x & ~1 is x - (x & 1).
class LinearSum
{
  public:
    explicit LinearSum(uint32_t bits) : bits_(bits) {}

    void add(const mba_smt::Term &term, uint64_t factor)
    {
        using mba_smt::Op;
        const bool has_number = term->right && term->right->op == Op::Constant;
        const uint64_t number = has_number ? term->right->value & mask_of(bits_) : 0;
        switch (term->op)
        {
        case Op::Constant:
            number_ += factor * term->value;
            return;
        case Op::Add:
            add(term->left, factor);
            add(term->right, factor);
            return;
        case Op::Sub:
            add(term->left, factor);
            add(term->right, 0 - factor);
            return;
        case Op::Neg:
            add(term->left, 0 - factor);
            return;
        case Op::Not:
            number_ -= factor;
            add(term->left, 0 - factor);
            return;
        case Op::Mul:
            if (has_number)
                return add(term->left, factor * number);
            if (term->left->op == Op::Constant)
                return add(term->right, factor * term->left->value);
            break;
        case Op::And:
            if (has_number)
                return add_masked(term->left, number, factor);
            break;
        case Op::Or:
        case Op::Xor:
            if (!has_number)
                break;
            number_ += factor * number;
            add(term->left, factor);
            return add_masked(term->left, number, (term->op == Op::Or ? 0 : 0 - factor) - factor);
        default:
            break;
        }
        add_part(term, factor);
    }

    mba_smt::Term make() const
    {
        using mba_smt::Op;
        mba_smt::Term all;
        const auto append = [&](mba_smt::Term term)
        { all = all ? mba_smt::expression(Op::Add, all, std::move(term)) : std::move(term); };
        for (const auto &[key, part] : parts_)
            if (const uint64_t factor = part.second & mask_of(bits_); factor == 1)
                append(part.first);
            else if (factor != 0)
                append(mba_smt::expression(Op::Mul, part.first, mba_smt::constant(factor, bits_)));
        if (const uint64_t number = number_ & mask_of(bits_); number != 0 || !all)
            append(mba_smt::constant(number, bits_));
        return all;
    }

  private:
    void add_masked(const mba_smt::Term &term, uint64_t mask, uint64_t factor)
    {
        const uint64_t others = ~mask & mask_of(bits_);
        const bool is_inverted = Number(bits_, mask).count_ones() > bits_ / 2;
        if (is_inverted)
            add(term, factor);
        if (const uint64_t few = is_inverted ? others : mask; few != 0)
            add_part(mask_with(term, few), is_inverted ? 0 - factor : factor);
    }
    mba_smt::Term mask_with(const mba_smt::Term &term, uint64_t mask) const
    {
        return mba_smt::expression(mba_smt::Op::And, term, mba_smt::constant(mask, bits_));
    }
    void add_part(const mba_smt::Term &term, uint64_t factor)
    {
        parts_.emplace(mba_smt::key(term), std::pair(term, uint64_t(0))).first->second.second +=
            factor;
    }

    const uint32_t bits_;
    uint64_t number_ = 0;
    std::map<std::string, std::pair<mba_smt::Term, uint64_t>> parts_;
};
} // namespace

std::optional<SumGuess> guess_sum(Terms &terms, Term term, unsigned patience)
{
    if (term->bits < 8 || term->bits > 64 || term->bits % 8 != 0 ||
        !(is_on_bits(term->op) || term->op == Op::add || term->op == Op::multiply))
        return {};
    Converter converter(terms, term->bits);
    const mba_smt::Term converted = converter.convert(term);
    if (!converted || !converter.is_worth_it())
        return {};
    SumGuess guess;
    for (Term part : converter.parts())
    {
        // Two parts can be different bits of one term, or the same ones with another size.
        while ((part->op == Op::extract || part->op == Op::zero_extend ||
                part->op == Op::sign_extend) &&
               part->of[0]->bits <= 64)
            part = part->of[0];
        if (std::find(guess.sources.begin(), guess.sources.end(), part) == guess.sources.end())
            guess.sources.push_back(part);
    }
    const auto consider = [&](const mba_smt::Term &each)
    {
        const Term result = converter.restore(each);
        if (result &&
            (!guess.result || Shortener::cost_of(result) < Shortener::cost_of(guess.result)))
            guess.result = result;
    };
    const auto consider_sum = [&](const mba_smt::Term &each)
    {
        LinearSum sum(term->bits);
        sum.add(each, 1);
        consider(sum.make());
    };
    if (patience == 0)
    {
        consider_sum(converted);
        return guess;
    }
    mba_smt::Program program;
    program.widths = converter.widths();
    program.widths.push_back(term->bits);
    program.blocks.resize(1);
    program.blocks[0].statements.push_back(
        mba_smt::Statement::assign(program.widths.size() - 1, converted));
    mba_smt::Options options;
    options.budget_ms = most_milliseconds * patience;
    options.query_ms = most_milliseconds_each * patience;
    for (const mba_smt::Proposal &each :
         mba_smt::Analysis(std::move(program), std::move(options)).run())
    {
        consider(each.replacement);
        consider_sum(each.replacement);
    }
    return guess;
}
} // namespace chernobog::symbolic
