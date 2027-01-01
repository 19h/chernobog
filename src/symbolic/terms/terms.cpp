#include "terms.hpp"
#include "rules.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
// Known bits of a term with up to 64 bits.
struct Bits
{
    uint64_t zeros = 0, ones = 0;
};

Bits known_of(uint64_t value, uint64_t mask) { return {~value & mask, value & mask}; }

// How many of the lowest bits are 0 for every input.
uint32_t count_low_zeros(Bits bits)
{
    uint32_t count = 0;
    while (count < 64 && (bits.zeros >> count & 1))
        ++count;
    return count;
}

Bits add_bits(Bits a, Bits b, uint64_t mask)
{
    // The smallest and the largest sum have the same carries wherever the bits are known.
    const uint64_t least = a.ones + b.ones;
    const uint64_t most = (~a.zeros & mask) + (~b.zeros & mask);
    const uint64_t carry_zeros = ~(most ^ a.zeros ^ b.zeros);
    const uint64_t carry_ones = least ^ a.ones ^ b.ones;
    const uint64_t known =
        (a.zeros | a.ones) & (b.zeros | b.ones) & (carry_zeros | carry_ones) & mask;
    return {~least & known, least & known};
}

// What is known about the bits of a term, from those of its operands.
Bits find_bits(const TermNode &term)
{
    const uint32_t bits = term.bits;
    if (bits == 0 || bits > 64)
        return {};
    const uint64_t mask = mask_of(bits);
    const auto of = [&](size_t at) { return Bits{term.of[at]->zeros, term.of[at]->ones}; };
    const auto is_short = [&](size_t at) { return term.of[at]->bits <= 64; };
    // The highest bits that a number up to this one does not use.
    const auto above = [&](uint64_t most)
    {
        uint64_t used = 0;
        while (used < most)
            used = used << 1 | 1;
        return ~used & mask;
    };
    Bits result;
    switch (term.op)
    {
    case Op::number:
        return known_of(term.value, mask);
    case Op::add:
        result = of(0);
        for (size_t at = 1; at < term.of.size(); ++at)
            result = add_bits(result, of(at), mask);
        return result;
    case Op::multiply:
    {
        // The zeros at the end add up, and so do the lengths.
        uint32_t zeros = 0, length = 0;
        for (size_t at = 0; at < term.of.size(); ++at)
        {
            zeros += count_low_zeros(of(at));
            const uint64_t possible = ~of(at).zeros & mask;
            length += 64 - (possible ? Number(64, possible).count_leading_zeros() : 64);
        }
        result.zeros = mask_of(std::min(zeros, bits)) | (mask & ~mask_of(length));
        return result;
    }
    case Op::divide:
    case Op::remainder:
        return {above(~of(0).zeros & mask), 0};
    case Op::bit_and:
        result = of(0);
        for (size_t at = 1; at < term.of.size(); ++at)
            result = {result.zeros | of(at).zeros, result.ones & of(at).ones};
        return result;
    case Op::bit_or:
        result = of(0);
        for (size_t at = 1; at < term.of.size(); ++at)
            result = {result.zeros & of(at).zeros, result.ones | of(at).ones};
        return result;
    case Op::bit_xor:
        result = of(0);
        for (size_t at = 1; at < term.of.size(); ++at)
        {
            const Bits other = of(at);
            result = {(result.zeros & other.zeros) | (result.ones & other.ones),
                      (result.zeros & other.ones) | (result.ones & other.zeros)};
        }
        return result;
    case Op::bit_not:
        return {of(0).ones, of(0).zeros};
    case Op::zero_extend:
        return {of(0).zeros | (mask & ~mask_of(term.of[0]->bits)), of(0).ones};
    case Op::sign_extend:
    {
        const uint64_t sign = uint64_t(1) << (term.of[0]->bits - 1);
        const uint64_t high = mask & ~mask_of(term.of[0]->bits);
        result = of(0);
        if (result.zeros & sign)
            result.zeros |= high;
        if (result.ones & sign)
            result.ones |= high;
        return result;
    }
    case Op::extract:
        if (is_short(0))
            return {of(0).zeros >> term.value & mask, of(0).ones >> term.value & mask};
        return {};
    case Op::join:
        for (size_t at = 0; at < term.of.size(); ++at)
        {
            const uint32_t width = term.of[at]->bits;
            const Bits part = of(at);
            // The only operand with 64 bits would be the only one at all.
            result = {result.zeros << width | part.zeros, result.ones << width | part.ones};
        }
        return result;
    case Op::choose:
        return {of(1).zeros & of(2).zeros, of(1).ones & of(2).ones};
    case Op::leading_zeros:
    case Op::trailing_zeros:
    case Op::ones:
        return {above(bits), 0};
    default:
        return {};
    }
}
} // namespace

size_t Terms::Hash::operator()(Term term) const
{
    size_t hash = size_t(term->op) * 0x9e3779b97f4a7c15u ^ term->bits;
    const auto mix = [&](uint64_t value)
    {
        hash ^= value + 0x9e3779b97f4a7c15u + (hash << 6) + (hash >> 2);
        hash *= 0xff51afd7ed558ccdu;
        hash ^= hash >> 32;
    };
    mix(term->value);
    for (Term operand : term->of)
        mix(operand->number);
    return hash;
}

bool Terms::IsSame::operator()(Term a, Term b) const
{
    return a->op == b->op && a->bits == b->bits && a->value == b->value && a->of == b->of;
}

Term Terms::intern(TermNode &&node)
{
    if (const auto found = known_.find(&node); found != known_.end())
        return *found;
    if (nodes_.size() % terms_between_checks == 0)
        deadline.check();
    for (Term operand : node.of)
        node.depth = std::max(node.depth, operand->depth + 1);
    if (node.op != Op::input)
    {
        const Bits bits = find_bits(node);
        node.zeros = bits.zeros;
        node.ones = bits.ones;
    }
    node.number = uint32_t(nodes_.size());
    nodes_.push_back(std::move(node));
    const Term term = &nodes_.back();
    known_.insert(term);
    return term;
}

uint64_t Terms::find_name(const std::string &name)
{
    const auto [found, is_new] = name_ids_.try_emplace(name, names_.size());
    if (is_new)
        names_.push_back(name);
    return found->second;
}

std::string Terms::find_new_name(const std::string &name)
{
    for (;;)
    {
        const uint32_t number = new_names_[name]++;
        std::string found = number ? name + "." + std::to_string(number + 1) : name;
        if (name_ids_.count(found) == 0)
            return found;
    }
}

Term Terms::number(const Number &value)
{
    TermNode node;
    node.bits = uint16_t(value.bits());
    node.value = value.low();
    if (value.bits() > 64)
    {
        const auto [found, is_new] = long_number_ids_.try_emplace({value.bits(), value.to_text()},
                                                                  uint64_t(long_numbers_.size()));
        if (is_new)
            long_numbers_.push_back(value);
        node.value = found->second;
    }
    const Term term = intern(std::move(node));
    term->simplest = term;
    return term;
}

Number Terms::number_of(Term term) const
{
    if (term->op != Op::number)
        throw std::invalid_argument("the term is not a number");
    return term->bits <= 64 ? Number(term->bits, term->value)
                            : long_numbers_.at(size_t(term->value));
}

std::optional<Number> Terms::find_number(Term term) const
{
    if (term->op != Op::number)
        return std::nullopt;
    return number_of(term);
}

Term Terms::input(const std::string &name, uint32_t bits) { return input(name, bits, 0, 0); }

Term Terms::input(const std::string &name, uint32_t bits, uint64_t zeros, uint64_t ones)
{
    TermNode node;
    node.op = Op::input;
    node.bits = uint16_t(bits);
    node.value = find_name(name);
    node.zeros = zeros;
    node.ones = ones;
    const Term term = intern(std::move(node));
    term->simplest = term;
    return term;
}

Term Terms::new_input(const std::string &name, uint32_t bits)
{
    return input(find_new_name(name), bits);
}

Term Terms::memory(const std::string &name)
{
    TermNode node;
    node.op = Op::memory;
    node.value = find_name(name);
    const Term term = intern(std::move(node));
    term->simplest = term;
    return term;
}

Term Terms::new_memory(const std::string &name) { return memory(find_new_name(name)); }

Term Terms::address(uint32_t bits, uint64_t value) { return make(Op::address, bits, {}, value); }

Term Terms::keep(Op op, uint32_t bits, std::vector<Term> of, uint64_t value)
{
    TermNode node;
    node.op = op;
    node.bits = uint16_t(bits);
    node.value = value;
    node.of = std::move(of);
    return intern(std::move(node));
}

Term Terms::make(Op op, uint32_t bits, std::vector<Term> of, uint64_t value)
{
    const Term term = keep(op, bits, std::move(of), value);
    return is_plain ? term : simplify(term);
}

Term Terms::named(const std::string &name, uint32_t bits, std::vector<Term> of)
{
    return make(Op::named, bits, std::move(of), find_name(name));
}

Term Terms::simplify(Term term)
{
    if (term->simplest)
        return term->simplest;
    // A rule that comes back to this term gets the term itself.
    term->simplest = term;
    for (const Rule &rule : list_rules(term->op))
    {
        const Term after = rule.apply(*this, term);
        if (!after || after == term)
            continue;
        term->simplest = after;
        if (watch)
            watch({rule.name, term, after});
        break;
    }
    return term->simplest;
}

Term Terms::resize(Term a, uint32_t bits)
{
    if (bits == a->bits)
        return a;
    return bits > a->bits ? make(Op::zero_extend, bits, {a}) : extract(a, 0, bits);
}

Term Terms::resize_signed(Term a, uint32_t bits)
{
    if (bits == a->bits)
        return a;
    return bits > a->bits ? make(Op::sign_extend, bits, {a}) : extract(a, 0, bits);
}

std::vector<Term> list_terms(const std::vector<Term> &roots, size_t most)
{
    std::unordered_set<Term> seen;
    std::vector<Term> found, open(roots);
    while (!open.empty())
    {
        const Term term = open.back();
        open.pop_back();
        if (!term || !seen.insert(term).second)
            continue;
        if (found.size() >= most)
            return {};
        found.push_back(term);
        open.insert(open.end(), term->of.begin(), term->of.end());
    }
    std::sort(found.begin(), found.end(), IsOlder());
    return found;
}

Number calculate_term(Op op, uint32_t bits, uint64_t value, const std::vector<Number> &of)
{
    const Number &a = of.at(0);
    if (of.size() == 2 && of[1].is_zero())
    {
        if (op == Op::divide || op == Op::divide_signed)
            return Number(bits);
        if (op == Op::remainder || op == Op::remainder_signed)
            return a;
    }
    Step step;
    step.op = op;
    step.bits = uint16_t(bits);
    step.value = value;
    const auto calculate_one = [&](const Number *second, const Number *third, const Number &first)
    {
        const std::optional<Number> result = calculate(step, &first, second, third);
        if (!result)
            throw std::invalid_argument(std::string("no result for ") + name_of(op));
        return *result;
    };
    if (op == Op::choose)
        return calculate_one(&of.at(1), &of.at(2), a);
    if (of.size() == 1)
        return calculate_one(nullptr, nullptr, a);
    Number result = a;
    for (size_t at = 1; at < of.size(); ++at)
        result = calculate_one(&of[at], nullptr, result);
    return result;
}

std::string to_text(const Terms &terms, Term term)
{
    return to_text(terms, term, [&](Term operand) { return to_text(terms, operand); });
}

std::string to_text(const Terms &terms, Term term,
                    const std::function<std::string(Term)> &write_operand)
{
    if (term->op == Op::number)
        return "0x" + terms.number_of(term).to_text();
    if (term->op == Op::input || term->op == Op::memory)
        return terms.name_of(term);
    std::string text = "(";
    text += term->op == Op::named ? terms.name_of(term) : name_of(term->op);
    if (term->op == Op::extract || term->op == Op::address)
        text += " " + std::to_string(term->value);
    // These do not follow from the operands.
    if (term->op == Op::extract || term->op == Op::zero_extend || term->op == Op::sign_extend ||
        term->op == Op::load || term->op == Op::named || term->op == Op::address)
        text += ":" + std::to_string(term->bits);
    for (Term operand : term->of)
        text += " " + write_operand(operand);
    return text + ")";
}
} // namespace chernobog::symbolic
