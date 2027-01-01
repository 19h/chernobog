// Shorter terms. Sums are hidden behind operations on bits, and ranges behind calculations, and
// the search has to find them again. All conditions about a value of 8 bits are calculated for
// each value, so that it is known which of them are ranges.
#include "symbolic/simplify/shorten.hpp"
#include "symbolic_random.hpp"

#include <algorithm>
#include <functional>
#include <iostream>
#include <optional>

using namespace symbolic_tests;

namespace
{
// Random parts of a term, and sometimes all zeros or ones in each of them.
class PartInputs : public RandomInputs
{
  public:
    explicit PartInputs(uint64_t seed) : RandomInputs(seed), seed_(seed) {}

    Number input(const std::string &name, uint32_t bits) override
    {
        const uint64_t value = hash(name);
        if (seed_ % 3 == 0)
            return value % 2 == 0 ? Number(bits) : Number::ones(bits);
        return seed_ % 3 == 1 ? Number(bits, value & mask_of(bits))
                              : RandomInputs::input(name, bits);
    }

  private:
    uint64_t seed_;
};

void check_equal(const Terms &terms, Term before, Term after, const std::string &name)
{
    if (!check(before->bits == after->bits, name + ": another size"))
        return;
    for (uint64_t seed = 0; before != after && seed < 60; ++seed)
    {
        PartInputs inputs(seed);
        Evaluation evaluation(terms, inputs);
        if (!check(evaluation.value_of(before) == evaluation.value_of(after),
                   name + ": " + to_text(terms, before) + " is not " + to_text(terms, after)))
            return;
    }
}

// What somebody reads in the end.
void test_known_answers()
{
    Terms t;
    const auto expect = [&](const std::string &name, Term before, Term after)
    {
        Shortener shorten(t);
        const Term found = shorten(before);
        check(found == after, name + ": " + to_text(t, found) + " instead of " + to_text(t, after));
        check(shorten(found) == found, name + ": another result the second time");
    };
    const Term x = t.input("x", 32), y = t.input("y", 32), zero = t.number(32, 0);
    const auto number = [&](uint64_t value) { return t.number(32, value); };
    const auto twice = [&](Term of) { return t.multiply(number(2), of); };
    const auto sum_of = [&](Term a, Term b)
    { return t.add(t.bit_xor(a, b), twice(t.bit_and(a, b))); };

    expect("sum", t.add(t.bit_xor(x, y), twice(t.bit_and(x, y))), t.add(x, y));
    const Term difference = t.subtract(x, y);
    expect("sum of a difference",
           t.add(t.bit_xor(difference, number(5)), twice(t.bit_and(difference, number(5)))),
           t.add(difference, number(5)));
    // A bit as a number, as the whole result of a choice, and as the sign of everything.
    const auto expect_bits = [&](const std::string &name, Term value, Term bit)
    {
        const Term parts[] = {value,
                              t.bit_or(value, number(1)),
                              t.bit_and(value, number(0xfffffffe)),
                              t.resize_signed(bit, 32),
                              t.choose(bit, number(2), zero),
                              t.resize(t.bit_not(bit), 32)};
        Term sum = zero;
        for (Term part : parts)
            sum = t.add(sum, part);
        const Term odd = twice(t.bit_and(value, number(1)));
        expect(name, sum, t.add(t.subtract(t.multiply(value, number(3)), odd), number(2)));
    };
    expect_bits("bits as numbers", x, t.extract(x, 0, 1));
    // The bit is one of the register, which has another size than the value.
    const Term all = t.input("register", 64), low = t.extract(all, 0, 32);
    expect_bits("bits of a register", low, t.extract(all, 0, 1));
    expect("a condition about a register",
           t.bit_and(t.below(low, number(77)), t.bit_not(t.extract(all, 31, 1))),
           t.below(low, number(77)));
    // What decides has nothing to do with the parts, and can be anything.
    const Term is_less = t.less(x, y);
    expect("a condition as a number",
           t.add(t.choose(is_less, number(7), number(4)), t.resize_signed(is_less, 32)),
           t.add(twice(t.resize(is_less, 32)), number(4)));
    // Nothing is shorter than an operation with one operand.
    const Term few = t.bit_not(t.extract(x, 0, 3));
    expect("the opposite of three bits", few, few);
    const Term truth = t.resize(is_less, 32);
    expect("a condition in a sum", t.add(t.add(t.bit_xor(x, y), truth), twice(t.bit_and(x, y))),
           t.add(t.add(x, y), truth));
    // Two parts of a register decide, and the higher one cannot be left out.
    const Term two_parts =
        t.bit_and(t.below(t.extract(all, 0, 8), t.number(8, 5)), t.is_zero(t.extract(all, 40, 8)));
    expect("two parts of a register", two_parts, two_parts);
    const Term second = t.extract(all, 8, 8);
    const auto byte = [&](uint64_t value) { return t.number(8, value); };
    expect("two bytes of a register",
           t.bit_and(t.is_zero(second), t.below(t.extract(all, 0, 8), byte(5))),
           t.below(t.extract(all, 0, 16), t.number(16, 5)));
    expect("the second byte of a register",
           t.below(t.add(t.bit_xor(second, byte(0x5a)),
                         t.multiply(byte(2), t.bit_and(second, byte(0x5a)))),
                   byte(0x5b)),
           t.bit_and(t.bit_not(t.less(second, byte(0xa6))), t.less(second, byte(1))));
    expect("a sum in a product", t.multiply(t.input("z", 32), sum_of(x, y)),
           t.multiply(t.input("z", 32), t.add(x, y)));
    // Numbers around zero are best read with a sign, and others without.
    const auto between = [&](uint64_t first, uint64_t length)
    { return make_condition(t, x, {32, first, length}); };
    check(between(0xfffffffb, 15) ==
              t.bit_and(t.bit_not(t.less(x, number(0xfffffffb))), t.less(x, number(11))),
          "a range around zero: " + to_text(t, between(0xfffffffb, 15)));
    check(between(5, 15) == t.bit_and(t.bit_not(t.below(x, number(5))), t.below(x, number(21))),
          "a range above zero: " + to_text(t, between(5, 15)));
    // Nobody can read the same memory in two ways.
    const Term memory = t.memory("m"), loaded = t.load(memory, t.resize(x, 64), 32);
    expect("parts from memory", t.add(t.bit_xor(loaded, y), twice(t.bit_and(loaded, y))),
           t.add(loaded, y));

    const Term hidden = t.add(t.bit_xor(x, number(90)), twice(t.bit_and(t.bit_not(x), number(90))));
    expect("one value", t.equal(hidden, number(93)), t.equal(x, number(0xffffff97)));
    expect("all but one", t.bit_not(t.equal(hidden, number(93))),
           t.bit_not(t.equal(x, number(0xffffff97))));
    // Around a sum of two parts that is the same everywhere in the condition.
    const Term part = t.add(x, y), turned = t.bit_xor(part, number(0x80000000));
    expect("a range with a sign", t.bit_not(t.below(turned, number(0x80000010))),
           t.bit_not(t.less(part, number(16))));
    // The lowest bits of a square are never 3, and no example can show that.
    const Term is_three = t.equal(t.multiply(part, part), number(3));
    expect("never", is_three, t.truth(false));
    expect("always", t.bit_not(is_three), t.truth(true));
    // Two values are no range, and one of them is hard to find.
    const Term two = t.bit_or(t.equal(x, number(5)),
                              t.equal(t.bit_xor(x, number(0x12345678)), number(0x3a7e19d4)));
    expect("two values", two, two);
}

// A term, and another one with the same value that is longer.
class Hider
{
  public:
    Hider(Terms &terms, uint64_t seed) : t_(terms), random_{seed} {}

    Term make_plain(const std::vector<Term> &parts)
    {
        const uint32_t bits = parts[0]->bits;
        Term all = parts[0];
        for (size_t at = 1; at < parts.size(); ++at)
            switch (random_.below(5))
            {
            case 0:
                all = t_.add(all, parts[at]);
                break;
            case 1:
                all = t_.subtract(all, parts[at]);
                break;
            case 2:
                all = t_.bit_xor(all, parts[at]);
                break;
            case 3:
                all = t_.bit_or(all, parts[at]);
                break;
            default:
                all = t_.bit_and(all, parts[at]);
                break;
            }
        return random_.happens(2) ? t_.add(all, t_.number(bits, random_.below(100))) : all;
    }

    Term hide(Term term, uint32_t depth)
    {
        if (depth == 0 || term->of.size() != 2 || term->of[1]->op == Op::number)
            return term;
        const Term a = hide(term->of[0], depth - 1), b = hide(term->of[1], depth - 1);
        const auto twice = [&](Term of) { return t_.multiply(of, t_.number(of->bits, 2)); };
        const bool which = random_.happens(2);
        switch (term->op)
        {
        case Op::add:
            return which ? t_.add(t_.bit_xor(a, b), twice(t_.bit_and(a, b)))
                         : t_.add(t_.bit_or(a, b), t_.bit_and(a, b));
        case Op::bit_xor:
            return which ? t_.subtract(t_.bit_or(a, b), t_.bit_and(a, b))
                         : t_.subtract(t_.add(a, b), twice(t_.bit_and(a, b)));
        case Op::bit_or:
            return which ? t_.add(t_.bit_and(a, t_.bit_not(b)), b)
                         : t_.subtract(t_.add(a, b), t_.bit_and(a, b));
        case Op::bit_and:
            return which ? t_.subtract(t_.add(a, b), t_.bit_or(a, b))
                         : t_.subtract(t_.bit_or(t_.bit_not(a), b), t_.bit_not(a));
        default:
            return term;
        }
    }

  private:
    Terms &t_;
    Random random_;
};

void test_sums(size_t count, bool is_detailed)
{
    size_t hidden = 0, found = 0;
    for (uint64_t seed = 0; seed < count; ++seed)
    {
        Terms terms;
        const uint32_t bits = 8u << seed % 4;
        std::vector<Term> parts;
        for (const char *name : {"x", "y", "z"})
            if (parts.size() < 2 + seed / 4 % 2)
                parts.push_back(terms.input(name, bits));
        Hider hider(terms, seed);
        const Term plain = hider.make_plain(parts), longer = hider.hide(plain, 2);
        if (Shortener::cost_of(longer) <= Shortener::cost_of(plain))
            continue;
        const std::string name = "sum " + std::to_string(seed);
        Shortener shorten(terms);
        const Term result = shorten(longer);
        check_equal(terms, longer, result, name);
        check(Shortener::cost_of(result) <= Shortener::cost_of(longer), name + ": longer");
        ++hidden;
        if (Shortener::cost_of(result) <= Shortener::cost_of(plain))
            ++found;
        else if (is_detailed)
            std::cout << name << ": " << to_text(terms, plain) << " became "
                      << to_text(terms, longer) << " and then " << to_text(terms, result) << '\n';
    }
    std::cout << found << " of " << hidden << " hidden sums are as short as before\n";
    check(hidden >= count / 3 && found * 10 >= hidden * 9, "too few sums are found");
}

// Comparisons of something that is calculated from one value.
Term make_condition_about(Terms &t, Random &random, Term x, uint32_t depth)
{
    if (depth != 0 && random.happens(3))
    {
        const Term a = make_condition_about(t, random, x, depth - 1),
                   b = make_condition_about(t, random, x, depth - 1);
        return random.happens(2) ? t.bit_and(a, b) : t.bit_or(a, b);
    }
    Term value = x;
    for (uint32_t steps = 1 + random.below(3); steps != 0; --steps)
    {
        const Term number = t.number(random.number(x->bits));
        switch (random.below(7))
        {
        case 0:
        case 1:
            value = t.add(value, number);
            break;
        case 2:
        case 3:
            value = t.bit_xor(value, number);
            break;
        case 4:
            value = t.multiply(value, t.bit_or(number, t.number(x->bits, 1)));
            break;
        case 5:
            value = t.make(Op::shift_right, x->bits, {value, t.number(8, random.below(x->bits))});
            break;
        default:
            value = random.happens(2) ? t.bit_and(value, number) : t.bit_or(value, x);
            break;
        }
    }
    const Term number = t.number(random.number(x->bits));
    static const Op ops[] = {Op::equal, Op::below, Op::less};
    const Term result = random.happens(2) ? t.make(ops[random.below(3)], 1, {value, number})
                                          : t.make(ops[random.below(3)], 1, {number, value});
    return random.happens(2) ? t.bit_not(result) : result;
}

// The range of the values for which a condition holds, when it is one.
std::optional<Range> find_range(const std::vector<bool> &holds)
{
    std::vector<size_t> starts;
    for (size_t at = 0; at < holds.size(); ++at)
        if (holds[at] && !holds[(at + holds.size() - 1) % holds.size()])
            starts.push_back(at);
    if (starts.size() != 1)
        return {};
    uint64_t length = 0;
    while (holds[(starts[0] + length + 1) % holds.size()])
        ++length;
    return Range{8, starts[0], length};
}

void test_conditions(size_t count)
{
    size_t ranges = 0, constants = 0, others = 0;
    for (uint64_t seed = 0; seed < count; ++seed)
    {
        Terms terms;
        Random random{seed};
        const Term x = terms.input("x", 8);
        const Term condition = make_condition_about(terms, random, x, 2);
        const std::string name = "condition " + std::to_string(seed);
        Shortener shorten(terms);
        const Term result = shorten(condition);
        // Every value.
        std::vector<bool> holds;
        for (uint32_t value = 0; value < 256; ++value)
        {
            class Given : public RandomInputs
            {
              public:
                explicit Given(uint32_t value) : RandomInputs(0), value_(value) {}
                Number input(const std::string &, uint32_t bits) override
                {
                    return Number(bits, value_);
                }

              private:
                uint32_t value_;
            } given(value);
            Evaluation evaluation(terms, given);
            holds.push_back(!evaluation.value_of(condition).is_zero());
            if (!check(holds.back() == !evaluation.value_of(result).is_zero(),
                       name + ": " + to_text(terms, condition) + " is not " +
                           to_text(terms, result) + " for " + std::to_string(value)))
                break;
        }
        if (holds.size() != 256 || Shortener::cost_of(condition) < 3)
            continue;
        // Nothing that is a range stays long.
        const bool is_constant = std::count(holds.begin(), holds.end(), holds[0]) == 256;
        const std::optional<Range> range = find_range(holds);
        constants += is_constant;
        ranges += range.has_value();
        others += !is_constant && !range;
        const size_t shortest = is_constant ? 0
                                : range     ? Shortener::cost_of(make_condition(terms, x, *range))
                                            : Shortener::cost_of(condition);
        check(Shortener::cost_of(result) <= shortest,
              name + ": " + to_text(terms, condition) + " stays " + to_text(terms, result));
    }
    std::cout << ranges << " conditions are ranges, " << constants << " are always the same, and "
              << others << " are something else\n";
    check(std::min({ranges, constants, others}) >= count / 50, "too few conditions of a kind");
}

// A wrong guess must not get through.
void test_proofs()
{
    Terms t;
    const Term x = t.input("x", 32), y = t.input("y", 32);
    const Term sum = t.add(t.bit_xor(x, y), t.multiply(t.bit_and(x, y), t.number(32, 2)));
    const Term condition =
        t.equal(t.add(t.bit_xor(x, t.number(32, 90)),
                      t.multiply(t.bit_and(t.bit_not(x), t.number(32, 90)), t.number(32, 2))),
                t.number(32, 93));
    for (Term term : {sum, condition})
    {
        Shortener shorten(t);
        check(shorten(term) != term && shorten.counts().proved == 1, "nothing is found");
        Shortener wrong(t);
        // Different for only one value of 2^32.
        wrong.distort = [&](Term guess)
        {
            const Term part = list_terms({guess}).front();
            const Term is_special = t.equal(t.resize(part, 32), t.number(32, 0x6b3a95c1));
            return guess->bits == 1 ? t.bit_xor(guess, is_special)
                                    : t.add(guess, t.resize(is_special, guess->bits));
        };
        check(wrong(term) == term, "a wrong guess is used");
        check(wrong.counts().proved == 0 && wrong.counts().unproved == 1,
              "a wrong guess has a proof");
    }
}
} // namespace

// The number of sums, and anything else to see those that are not found.
int main(int count, char **arguments)
{
    const size_t size = count > 1 ? std::stoul(arguments[1]) : 200;
    test_known_answers();
    test_proofs();
    test_sums(size, count > 2);
    test_conditions(10 * size);
    std::cout << (failures == 0 ? "all shorter terms passed\n" : "shorter terms failed\n");
    return failures == 0 ? 0 : 1;
}
