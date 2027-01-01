// Terms, and the rules that make them simpler. Z3 proves for terms of 8, 16, 32 and 64 bits
// that a rule changes no value. Then small random programs are executed in four ways: with
// numbers, with terms, with terms that nobody has made simpler, and by Z3.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/machine.hpp"
#include "symbolic/prove/question.hpp"
#include "symbolic/prove/search.hpp"
#include "symbolic/terms/ranges.hpp"
#include "symbolic/terms/state.hpp"
#include "symbolic_random.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
#include <thread>

using namespace symbolic_tests;

namespace
{
// Rules.

struct Count
{
    size_t proved = 0, unknown = 0, tried = 0;
};
// For each rule and number of bits.
using Counts = std::map<std::pair<std::string, uint32_t>, Count>;

// Makes random terms, and keeps what rules do with them.
class RuleTest
{
  public:
    RuleTest(uint32_t bits, uint64_t seed) : bits_(bits), random_{seed}
    {
        terms_.watch = [this](const Simplification &found) { found_.push_back(found); };
    }

    // Not more than `most` proofs for each rule.
    void run(size_t count, Counts &counts, size_t most)
    {
        for (size_t at = 0; at < count; ++at)
            if (random_.happens(12))
                make_memory();
            else if (random_.happens(6))
                make_rare();
            else
                make(1 + random_.below(4), random_.happens(3) ? 1 : bits_);
        for (const Simplification &each : found_)
            examine(each, counts, most);
    }

  private:
    Term number(uint32_t bits) { return terms_.number(random_.number(bits)); }

    Term leaf(uint32_t bits)
    {
        if (random_.happens(4))
            return number(bits);
        const std::string name(1, char('a' + random_.below(3)));
        if (bits == bits_ || bits == 1)
            return terms_.input(name, bits);
        // Parts of the same inputs.
        const Term whole = terms_.input(name, bits_);
        return bits < bits_ ? terms_.extract(whole, random_.below(bits_ - bits + 1), bits)
                            : terms_.input(name, bits);
    }

    uint32_t fewer(uint32_t bits)
    {
        const uint32_t usual[] = {bits / 2, 8, 1, 1 + random_.below(bits - 1)};
        const uint32_t found = usual[random_.below(4)];
        return found == 0 || found >= bits ? bits - 1 : found;
    }

    Term make(uint32_t depth, uint32_t bits)
    {
        if (depth == 0 || random_.happens(8))
            return leaf(bits);
        const auto again = [&](uint32_t wanted) { return make(depth - 1, wanted); };
        // The same operand twice is what many rules look for.
        const auto pair = [&](uint32_t wanted)
        {
            const Term first = again(wanted);
            Term second = random_.happens(6) ? first : again(wanted);
            if (random_.happens(5))
                second = terms_.add(first, number(wanted));
            else if (random_.happens(9))
                second = terms_.bit_not(first);
            return random_.happens(2) ? std::vector<Term>{first, second}
                                      : std::vector<Term>{second, first};
        };
        if (bits == 1 && random_.happens(2))
        {
            const Op ops[] = {Op::equal, Op::below, Op::less};
            return terms_.make(ops[random_.below(3)], 1, pair(random_.happens(4) ? 1 : bits_));
        }
        static const Op ops[] = {Op::add,
                                 Op::add,
                                 Op::subtract,
                                 Op::multiply,
                                 Op::bit_and,
                                 Op::bit_and,
                                 Op::bit_or,
                                 Op::bit_or,
                                 Op::bit_xor,
                                 Op::bit_not,
                                 Op::negate,
                                 Op::shift_left,
                                 Op::shift_right,
                                 Op::extract,
                                 Op::zero_extend,
                                 Op::sign_extend,
                                 Op::extract,
                                 Op::join,
                                 Op::choose,
                                 Op::choose,
                                 Op::divide,
                                 Op::remainder,
                                 Op::parity,
                                 Op::leading_zeros,
                                 Op::trailing_zeros,
                                 Op::ones,
                                 Op::named,
                                 Op::shift_right_signed,
                                 Op::divide_signed,
                                 Op::remainder_signed};
        const Op op = ops[random_.below(sizeof ops / sizeof *ops)];
        switch (op)
        {
        case Op::bit_not:
        case Op::negate:
        case Op::leading_zeros:
        case Op::trailing_zeros:
        case Op::ones:
            return terms_.make(op, bits, {again(bits)});
        case Op::shift_left:
        case Op::shift_right:
        case Op::shift_right_signed:
        {
            const Term distance = random_.happens(2) ? terms_.number(8, random_.below(bits + 3))
                                                     : again(random_.happens(2) ? bits : 8);
            return terms_.make(op, bits, {again(bits), distance});
        }
        case Op::zero_extend:
        case Op::sign_extend:
            return bits == 1 ? leaf(1) : terms_.make(op, bits, {again(fewer(bits))});
        case Op::extract:
        {
            const uint32_t from = bits + random_.below(bits == 1 ? bits_ : bits + 1);
            return terms_.extract(again(from), random_.below(from - bits + 1), bits);
        }
        case Op::join:
        {
            if (bits == 1)
                return leaf(1);
            const uint32_t high = fewer(bits);
            if (random_.happens(3))
                return terms_.join(leaf(high), leaf(bits - high));
            return terms_.join(again(high), again(bits - high));
        }
        case Op::choose:
        {
            const std::vector<Term> both = pair(bits);
            return terms_.choose(again(1), both[0], both[1]);
        }
        case Op::parity:
            return bits == 1 ? terms_.make(op, 1, {again(bits_)}) : leaf(bits);
        case Op::named:
            return terms_.named("f", bits, {again(bits_)});
        default:
            return terms_.make(op, bits, pair(bits));
        }
    }

    // Forms that some rules look for, and that seldom come up without help.
    void make_rare()
    {
        const Term a = terms_.input("a", bits_), b = terms_.input("b", bits_);
        const Term condition = terms_.input("c", 1);
        const uint32_t power = random_.below(bits_);
        const auto either = [&](Term term)
        { return random_.happens(2) ? term : terms_.bit_not(term); };
        switch (random_.below(7))
        {
        case 0:
        {
            // Two parts next to each other.
            const uint32_t low = 1 + random_.below(bits_ - 1);
            const Term high = terms_.resize(leaf(bits_ - low), bits_);
            terms_.add(terms_.multiply(high, terms_.number(shift_left(Number(bits_, 1), low))),
                       terms_.resize(leaf(low), bits_));
            break;
        }
        case 1:
            terms_.address(bits_, random_.next() & mask_of(bits_));
            break;
        case 2:
        {
            // Two conditions for the same terms, or for the same term and near numbers.
            const uint64_t value = random_.number(bits_).low();
            const Term limit = terms_.number(Number(bits_, value));
            const Term near = terms_.number(Number(bits_, value + random_.below(3) - 1));
            const Op ops[] = {Op::equal, Op::below, Op::less};
            const auto compare = [&](Term number)
            {
                const Term right = random_.happens(2) ? number : b;
                const Op op = ops[random_.below(3)];
                return either(random_.happens(3) ? terms_.make(op, 1, {right, a})
                                                 : terms_.make(op, 1, {a, right}));
            };
            const Term first = compare(limit), second = compare(near);
            terms_.bit_or(first, second);
            terms_.bit_and(first, second);
            break;
        }
        case 3:
            terms_.choose(terms_.equal(a, b), a, b);
            terms_.choose(terms_.equal(b, a), a, b);
            break;
        case 4:
        {
            const Number bit = shift_left(Number(bits_, 1), power);
            terms_.equal(terms_.bit_and(a, terms_.number(bit)),
                         terms_.number(random_.happens(3)   ? random_.number(bits_)
                                       : random_.happens(2) ? bit
                                                            : Number(bits_)));
            break;
        }
        case 5:
        {
            // Halves of numbers are divided as whole ones.
            const uint32_t half = bits_ / 2;
            const Term left = terms_.resize_signed(leaf(half), bits_);
            const Term right = random_.happens(2) ? terms_.resize_signed(leaf(half), bits_)
                                                  : terms_.number(Number(bits_, random_.below(9)));
            terms_.extract(terms_.make(Op::divide_signed, bits_, {left, right}), 0,
                           1 + random_.below(half));
            break;
        }
        default:
        {
            const auto choose = [&](uint32_t bits)
            { return terms_.choose(condition, number(bits), number(bits)); };
            const Op ops[] = {Op::shift_left, Op::shift_right, Op::shift_right_signed};
            terms_.make(ops[random_.below(3)], bits_,
                        {random_.happens(2) ? choose(bits_) : number(bits_),
                         terms_.choose(condition, terms_.number(8, random_.below(bits_)),
                                       terms_.number(8, random_.below(bits_)))});
            break;
        }
        }
    }

    // Loads and stores at addresses that are close to each other or unknown.
    void make_memory()
    {
        const uint32_t address_bits = bits_ == 64 ? 64 : 32;
        const auto address = [&]
        {
            const Term base = terms_.input(random_.happens(4) ? "q" : "p", address_bits);
            return terms_.add(base, random_.below(8));
        };
        const auto size = [&] { return 8u << random_.below(4); };
        Term memory = terms_.memory("memory");
        const uint32_t count = 1 + random_.below(4);
        for (uint32_t at = 0; at < count; ++at)
        {
            const Term before = memory;
            const uint32_t stored = size();
            const Term place = address();
            memory = terms_.store(memory, place,
                                  random_.happens(4) ? terms_.load(memory, place, stored)
                                                     : leaf(stored));
            if (random_.happens(4))
                memory = terms_.choose(terms_.input("a", 1), memory, before);
        }
        const Term place = address();
        const Term value = terms_.load(memory, place, size());
        if (value->bits > 8)
        {
            terms_.extract(value, 8, value->bits - 8);
            const uint32_t half = value->bits / 2;
            terms_.join(terms_.load(memory, terms_.add(place, half / 8), half),
                        terms_.load(memory, place, half));
        }
    }

    // The widest term is the one that a rule is about. The operands of conditions count, too.
    static uint32_t width_of(Term term, uint32_t depth = 2)
    {
        uint32_t bits = term->bits;
        if (depth != 0)
            for (Term operand : term->of)
                bits = std::max(bits, width_of(operand, depth - 1));
        return bits;
    }

    void examine(const Simplification &found, Counts &counts, size_t most)
    {
        const Op op = found.before->op;
        const bool is_memory = op == Op::load || found.before->bits == 0 ||
                               (op == Op::extract && found.before->of[0]->op == Op::load);
        const uint32_t width = is_memory ? bits_ : width_of(found.before);
        if (width != bits_)
            return;
        const std::string rule = std::string(name_of(found.before->op)) + ": " + found.rule;
        Term before = found.before, after = found.after;
        if (before->bits == 0)
        {
            // Two states of memory are equal when every byte is.
            const uint32_t address_bits = bits_ == 64 ? 64 : 32;
            const Term any = terms_.input("any", address_bits);
            before = terms_.keep(Op::load, 8, {before, any});
            after = terms_.keep(Op::load, 8, {after, any});
        }
        const auto describe = [&]
        {
            return rule + " with " + std::to_string(bits_) + " bits: " + to_text(terms_, before) +
                   " is not " + to_text(terms_, after);
        };
        Count &count = counts[{rule, bits_}];
        ++count.tried;
        for (uint64_t seed = 1; seed <= 6; ++seed)
        {
            RandomInputs inputs(mix(seed + count.tried));
            Evaluation evaluation(terms_, inputs);
            if (!check(evaluation.value_of(before) == evaluation.value_of(after), describe()))
                return;
            // The same terms serve for ranges.
            for (Term each : {before, after})
                if (each->bits <= 64)
                    check(ranges_.range_of(each).contains(evaluation.value_of(each).low()),
                          "outside of its range: " + to_text(terms_, each));
        }
        if (count.proved >= most || count.unknown >= most * 3)
            return;
        Limits limits;
        limits.steps = 400000;
        limits.milliseconds = 1500;
        const Answer answer = ask_different(terms_, before, after, limits, true);
        check(answer != Answer::possible, describe());
        ++(answer == Answer::impossible ? count.proved : count.unknown);
    }

    uint32_t bits_;
    Random random_;
    Terms terms_;
    Ranges ranges_;
    std::vector<Simplification> found_;
};

std::set<std::string> list_all_rules()
{
    std::set<std::string> all;
    for (size_t at = 0; at <= size_t(Op::memory); ++at)
        for (const Rule &rule : list_rules(Op(at)))
            all.insert(std::string(name_of(Op(at))) + ": " + rule.name);
    return all;
}

void test_rules(bool is_verbose, size_t rounds, size_t most)
{
    constexpr uint32_t widths[] = {8, 16, 32, 64};
    constexpr size_t parts = 4;
    const std::set<std::string> rules = list_all_rules();
    // A parity has always 8 bits, once it is cut.
    const auto can_exist = [](const std::string &rule, uint32_t bits)
    {
        return (rule != "parity: parity of a byte" || bits != 8) &&
               (rule != "parity: choice of numbers" || bits == 8);
    };
    Counts counts;
    std::mutex mutex;
    // The terms depend on the order in which a compiler evaluates arguments. Rules that they did
    // not reach get more of them.
    constexpr size_t most_batches = 20;
    for (size_t batch = 0; batch < most_batches; ++batch)
    {
        std::vector<std::thread> threads;
        for (uint32_t bits : widths)
        {
            const auto is_missing = [&](const std::string &rule)
            { return can_exist(rule, bits) && counts[{rule, bits}].proved == 0; };
            if (std::none_of(rules.begin(), rules.end(), is_missing))
                continue;
            for (size_t part = 0; part < parts; ++part)
                threads.emplace_back(
                    [&, bits, part]
                    {
                        Counts own;
                        for (size_t round = batch * rounds; round < (batch + 1) * rounds; ++round)
                            RuleTest(bits, mix(bits * 100000 + part * 10000 + round))
                                .run(150, own, most);
                        const std::lock_guard<std::mutex> lock(mutex);
                        for (const auto &[key, count] : own)
                        {
                            Count &all = counts[key];
                            all.proved += count.proved;
                            all.unknown += count.unknown;
                            all.tried += count.tried;
                        }
                    });
        }
        for (std::thread &thread : threads)
            thread.join();
    }
    size_t proved = 0, unknown = 0;
    for (const std::string &rule : rules)
        for (uint32_t bits : widths)
        {
            if (!can_exist(rule, bits))
                continue;
            const Count count = counts[{rule, bits}];
            proved += count.proved;
            unknown += count.unknown;
            if (is_verbose)
                std::printf("%-45s %2u bits: %6zu used, %3zu proved, %3zu unknown\n", rule.c_str(),
                            bits, count.tried, count.proved, count.unknown);
            check(count.proved != 0,
                  "nothing was proved for " + rule + " with " + std::to_string(bits) + " bits");
        }
    std::printf("rules: %zu proofs, %zu questions without an answer\n", proved, unknown);
}

// Programs.

// Memory and names as `RandomInputs` has them, for a machine that calculates with numbers.
class RandomWorld : public World
{
  public:
    explicit RandomWorld(RandomInputs &inputs) : inputs_(inputs) {}

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        if (!address)
            return std::nullopt;
        std::vector<uint8_t> bytes(bits / 8);
        for (size_t at = 0; at < bytes.size(); ++at)
        {
            const auto found = stored.find(address->low() + at);
            if (found == stored.end())
                bytes[at] = inputs_.byte("memory", address->low() + at);
            else if (found->second)
                bytes[at] = *found->second;
            else
                return std::nullopt;
        }
        return Number::from_bytes(bytes.data(), bytes.size());
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        if (!address)
        {
            is_lost = true;
            return;
        }
        for (uint32_t at = 0; at < bits / 8; ++at)
            stored[address->low() + at] =
                value ? std::optional(uint8_t(extract(*value, at * 8, 8).low())) : std::nullopt;
    }
    void call(const Call &, const MaybeNumber &, const std::vector<MaybeNumber> &,
              RegisterFile &) override
    {
    }
    MaybeNumber name(const Step &step, const Named &named,
                     const std::vector<MaybeNumber> &operands) override
    {
        std::vector<Number> of;
        for (const MaybeNumber &operand : operands)
            if (operand)
                of.push_back(*operand);
            else
                return std::nullopt;
        return inputs_.named(named.name, step.bits, of);
    }
    uint64_t locate(uint64_t address) override { return inputs_.locate(address); }

    // Nothing where the value is not known.
    std::map<uint64_t, std::optional<uint8_t>> stored;
    // A store went to an unknown address.
    bool is_lost = false;

  private:
    RandomInputs &inputs_;
};

class NoCalls : public Effects
{
  public:
    void call(uint32_t, State &, const Call &, Term, const std::vector<Term> &) override {}
};

constexpr uint32_t register_count = 8;

// One block with one instruction.
Code make_program(Random &random, uint32_t length)
{
    Code code;
    code.name = "random";
    code.register_bytes = register_count * 8;
    for (uint32_t at = 0; at < register_count; ++at)
        code.registers.push_back({{at * 8, 8}, "r" + std::to_string(at), false});
    code.blocks.emplace_back();
    Block &block = code.blocks[0];
    block.marks.push_back({0x1000, 4, 0});
    Builder b(code, block);
    const auto place = [&](uint32_t size)
    { return Place{random.below(register_count * 8 / size) * size, size}; };
    const auto size = [&] { return 1u << random.below(5); };
    // Values that are there already, with the bits that are needed.
    std::vector<uint32_t> values;
    const auto take = [&](uint32_t bits)
    {
        if (values.empty() || random.happens(5))
        {
            if (bits % 8 == 0 && bits <= 128 && random.happens(2))
            {
                const uint32_t bytes = bits / 8;
                if ((bytes & (bytes - 1)) == 0)
                    return b.read(place(bytes));
            }
            return b.number(random.number(bits));
        }
        const uint32_t found = values[random.below(uint32_t(values.size()))];
        return random.happens(2) ? b.resize(found, bits) : b.resize_signed(found, bits);
    };
    const auto address = [&]
    {
        const uint32_t base = b.read({random.below(2) * 8, 8});
        return b.move(base, random.below(12));
    };
    for (uint32_t at = 0; at < length; ++at)
    {
        static const uint32_t widths[] = {1, 8, 16, 32, 32, 64, 64, 128};
        const uint32_t bits = widths[random.below(8)];
        static const Op pairs[] = {Op::add,           Op::subtract,
                                   Op::multiply,      Op::bit_and,
                                   Op::bit_or,        Op::bit_xor,
                                   Op::equal,         Op::below,
                                   Op::less,          Op::divide,
                                   Op::remainder,     Op::shift_left,
                                   Op::shift_right,   Op::shift_right_signed,
                                   Op::divide_signed, Op::remainder_signed};
        static const Op singles[] = {Op::bit_not, Op::negate, Op::leading_zeros, Op::trailing_zeros,
                                     Op::ones};
        switch (random.below(9))
        {
        case 0:
        case 1:
        case 2:
        case 3:
            values.push_back(b.calculate(pairs[random.below(16)], take(bits), take(bits)));
            break;
        case 4:
            values.push_back(b.calculate(singles[random.below(5)], take(bits)));
            break;
        case 5:
            values.push_back(b.choose(take(1), take(bits), take(bits)));
            break;
        case 6:
            values.push_back(b.load(address(), size() * 8));
            break;
        case 7:
        {
            const uint32_t value = take(size() * 8);
            b.store(address(), value);
            break;
        }
        default:
        {
            const Place target = place(size());
            b.write(target.offset, take(target.size * 8));
            if (random.happens(4))
                values.push_back(b.named(bits, "f", {take(64)}));
            break;
        }
        }
    }
    for (uint32_t at = 0; at < 3 && !values.empty(); ++at)
        b.write(8 * (2 + at), b.resize(values[values.size() - 1 - at % values.size()], 64));
    check_code(code);
    return code;
}

// Executes a program in all ways, and compares the registers and memory.
// `unknown` counts the questions without an answer for each reason.
void test_program(uint64_t seed, size_t &proved, std::map<std::string, size_t> &unknown)
{
    Random random{mix(seed)};
    const Code code = make_program(random, 3 + random.below(12));
    const std::string name = "program " + std::to_string(seed);
    Terms terms;
    NoCalls calls;
    const Block &block = code.blocks[0];
    State simple(terms, code);
    StepTerms(code, block, simple, calls).run();
    terms.is_plain = true;
    State plain(terms, code);
    StepTerms(code, block, plain, calls).run();
    std::vector<std::pair<Term, Term>> results;
    for (uint32_t at = 0; at < register_count; ++at)
        results.emplace_back(simple.read({at * 8, 8}), plain.read({at * 8, 8}));
    for (uint64_t input = 1; input <= 8; ++input)
    {
        RandomInputs inputs(mix(seed * 100 + input));
        RandomWorld world(inputs);
        RegisterFile registers(code.register_bytes);
        for (uint32_t at = 0; at < register_count; ++at)
            registers.write(at * 8, inputs.input("r" + std::to_string(at), 64));
        Machine(code, world, registers).execute({0, 0});
        if (world.is_lost)
            continue;
        Evaluation evaluation(terms, inputs);
        for (uint32_t at = 0; at < register_count; ++at)
        {
            const Number first = evaluation.value_of(results[at].first);
            check(first == evaluation.value_of(results[at].second),
                  name + ": simple terms have another value");
            const MaybeNumber expected = registers.read({at * 8, 8});
            check(!expected || *expected == first, name + ": the machine has another value");
        }
        for (const auto &[address, byte] : world.stored)
        {
            if (!byte)
                continue;
            const Term place = terms.number(64, address);
            for (const State *state : {&simple, &plain})
                check(evaluation.value_of(terms.keep(Op::load, 8, {state->memory, place})).low() ==
                          *byte,
                      name + ": memory has another value");
        }
    }
    // Z3 has its own idea of every operation.
    results.emplace_back(terms.keep(Op::load, 8, {simple.memory, terms.input("any", 64)}),
                         terms.keep(Op::load, 8, {plain.memory, terms.input("any", 64)}));
    Limits limits;
    limits.steps = 400000;
    limits.milliseconds = 1000;
    for (const auto &[first, second] : results)
        if (first != second)
        {
            Question question(terms, limits, true);
            question.require(
                terms.keep(Op::bit_not, 1, {terms.keep(Op::equal, 1, {first, second})}));
            const Answer answer = question.ask();
            check(answer != Answer::possible,
                  name + ": Z3 found a difference: " + to_text(terms, second) + " is not " +
                      to_text(terms, first));
            if (answer == Answer::impossible)
                ++proved;
            else
                ++unknown[question.reason()];
        }
}

void test_programs(uint64_t first, size_t count)
{
    constexpr size_t parts = 16;
    std::vector<std::thread> threads;
    std::mutex mutex;
    size_t proved = 0, unknown = 0;
    std::map<std::string, size_t> reasons;
    for (size_t part = 0; part < parts; ++part)
        threads.emplace_back(
            [&, part]
            {
                size_t own_proved = 0;
                std::map<std::string, size_t> own_unknown;
                for (size_t at = part; at < count; at += parts)
                    test_program(first + at, own_proved, own_unknown);
                const std::lock_guard<std::mutex> lock(mutex);
                proved += own_proved;
                for (const auto &[reason, times] : own_unknown)
                    reasons[reason] += times;
            });
    for (std::thread &thread : threads)
        thread.join();
    std::string text;
    for (const auto &[reason, times] : reasons)
    {
        unknown += times;
        text += ", " + std::to_string(times) + " for \"" + reason + "\"";
    }
    std::printf("%zu programs: %zu proofs, %zu questions without an answer%s\n", count, proved,
                unknown, text.c_str());
    check(proved > unknown * 4, "Z3 has too few answers for programs");
}

// Expected forms.

void test_forms()
{
    Terms t;
    const Term a = t.input("a", 32), b = t.input("b", 32), five = t.number(32, 5);
    const auto is = [&](Term term, Term expected, const std::string &what)
    {
        check(term == expected,
              what + ": " + to_text(t, term) + " instead of " + to_text(t, expected));
    };
    const Term difference = t.subtract(a, b);
    is(t.subtract(t.add(a, b), b), a, "a + b - b");
    is(t.bit_xor(t.bit_xor(a, b), a), b, "a ^ b ^ a");
    is(t.add(t.bit_and(a, b), t.bit_or(a, b)), t.add(t.bit_or(a, b), t.bit_and(a, b)),
       "the order of summands");
    is(t.bit_and(a, t.number(32, 0xff)), t.resize(t.extract(a, 0, 8), 32), "a & 0xff");
    // Flags of a comparison, as JL, JLE, JBE and JA use them.
    const Term sign = t.is_negative(difference), zero = t.is_zero(difference);
    const Term overflow = t.bit_xor(t.less(a, b), sign);
    is(t.bit_xor(sign, overflow), t.less(a, b), "SF != OF");
    is(t.bit_or(zero, t.bit_xor(sign, overflow)), t.bit_not(t.less(b, a)), "ZF or SF != OF");
    is(t.bit_or(zero, t.below(a, b)), t.bit_not(t.below(b, a)), "ZF or CF");
    is(t.bit_and(t.bit_not(zero), t.bit_not(t.below(a, b))), t.below(b, a), "neither ZF nor CF");
    is(t.bit_or(t.equal(a, five), t.less(a, five)), t.less(a, t.number(32, 6)), "a <= 5");
    is(t.equal(t.add(a, 3), five), t.equal(a, t.number(32, 2)), "a + 3 == 5");
    is(t.equal(t.multiply(a, t.number(32, 3)), t.number(32, 15)), t.equal(a, five), "a * 3 == 15");
    // Bytes that are put together again.
    Term joined = t.resize(t.extract(a, 0, 8), 32);
    for (uint32_t at = 8; at < 32; at += 8)
        joined = t.bit_or(joined, t.make(Op::shift_left, 32,
                                         {t.resize(t.extract(a, at, 8), 32), t.number(8, at)}));
    is(joined, a, "a from its bytes");
    // Signs.
    is(t.join(t.resize_signed(t.is_negative(a), 32), a), t.resize_signed(a, 64), "CDQ");
    is(t.choose(t.below(a, b), t.add(a, 4), a),
       t.add(a, t.choose(t.below(a, b), t.number(32, 4), t.number(32, 0))), "a common summand");

    // Memory.
    const Term memory = t.memory("memory"), p = t.input("p", 64), q = t.input("q", 64);
    const Term one = t.store(memory, p, a);
    is(t.load(one, p, 32), a, "the stored value");
    is(t.load(one, t.add(p, 2), 8), t.extract(a, 16, 8), "a stored byte");
    is(t.load(one, t.add(p, 4), 32), t.load(memory, t.add(p, 4), 32), "the place behind it");
    is(t.store(one, p, b), t.store(memory, p, b), "a hidden store");
    is(t.store(one, p, t.load(memory, p, 32)), t.store(memory, p, t.load(memory, p, 32)),
       "the old value");
    is(t.store(memory, p, t.load(memory, p, 32)), memory, "nothing new");
    const Term two = t.store(one, q, b);
    is(t.load(two, p, 32), t.keep(Op::load, 32, {two, p}), "a place that can be the same");
    check(ask_different(t, t.load(two, p, 32), a) == Answer::possible,
          "a store to an unknown place can change the value");
    is(t.load(t.store(two, p, five), p, 32), five, "the last store");
    // A reason from outside.
    Terms apart;
    apart.are_apart = [&](Term x, uint32_t, Term y, uint32_t) { return x != y; };
    const Term m = apart.memory("memory"), x = apart.input("p", 64), y = apart.input("q", 64);
    const Term v = apart.input("a", 32);
    check(apart.load(apart.store(apart.store(m, x, v), y, apart.input("b", 32)), x, 32) == v,
          "places that are apart");
    // Read-only memory.
    Terms constant;
    constant.read_constant = [&](uint64_t address, uint32_t bits)
    { return address == 0x2000 ? constant.number(bits, 77) : nullptr; };
    check(constant.load(constant.memory("memory"), constant.address(64, 0x2000), 32) ==
              constant.number(32, 77),
          "a constant of the program");
}

void test_ranges()
{
    Terms t;
    Ranges ranges;
    const Term i = t.input("i", 32), byte = t.input("b", 8), p = t.input("p", 64);
    const auto is = [&](Term term, uint64_t start, uint64_t length)
    {
        const Range found = ranges.range_of(term);
        check(found.start == start && found.length == length,
              "the range of " + to_text(t, term) + " starts at " + std::to_string(found.start) +
                  " and has " + std::to_string(found.length));
    };
    const auto times = [&](Term term, uint64_t by)
    { return t.multiply(term, t.number(term->bits, by)); };
    is(t.resize(i, 64), 0, 0xffffffff);
    is(t.add(times(t.resize(i, 64), 12), uint64_t(0) - 40), uint64_t(0) - 40, 0xffffffffull * 12);
    is(t.resize_signed(byte, 64), uint64_t(0) - 128, 255);
    is(times(t.resize_signed(byte, 64), uint64_t(0) - 8), uint64_t(0) - 127 * 8, 255 * 8);
    is(t.subtract(t.resize(byte, 64), t.resize(i, 64)), uint64_t(0) - 0xffffffff,
       0xffffffffull + 255);
    is(t.choose(t.is_zero(byte), t.number(64, 4), t.number(64, uint64_t(0) - 4)), uint64_t(0) - 4,
       8);
    is(t.make(Op::remainder, 64, {p, t.number(64, 10)}), 0, 9);
    is(t.make(Op::divide, 32, {t.resize(byte, 32), t.number(32, 10)}), 0, 25);
    is(p, 0, ~uint64_t(0));
    // Everything about ranges, with few enough bits to try all numbers.
    constexpr uint32_t bits = 4;
    const auto make = [&](uint32_t number)
    { return number >> 4 == 15 ? Range::all(bits) : Range{bits, number & 15, number >> 4}; };
    for (uint32_t one = 0; one < 256; ++one)
    {
        const Range a = make(one);
        for (uint32_t two = 0; two < 256; ++two)
        {
            const Range b = make(two);
            const Range sum = add(a, b), either = unite(a, b), product = multiply(a, two);
            const Range both = intersect(a, b);
            check(both.length <= std::min(a.length, b.length), "the length of intersect");
            for (uint32_t x = 0; x < 16; ++x)
            {
                check(!a.contains(x) || !b.contains(x) || both.contains(x), "intersect");
                check((!a.contains(x) && !b.contains(x)) || either.contains(x), "unite");
                check(!a.contains(x) || product.contains((x * two) & 15), "multiply");
                for (uint32_t y = 0; y < 16; ++y)
                    check(!a.contains(x) || !b.contains(y) || sum.contains((x + y) & 15), "add");
            }
            bool is_within = b.start <= b.length;
            for (uint32_t x = 0; x < 16; ++x)
                is_within = is_within && (!a.contains(x) || (b.start <= x && x <= b.length));
            check(a.is_within(b.start, b.length) == is_within, "is_within");
        }
    }
}

// Ranges under conditions, for all values of two inputs with few bits.
void test_conditions(size_t count)
{
    constexpr uint32_t bits = 5;
    size_t shorter = 0, checked = 0;
    Random random{77};
    for (size_t number = 0; number < count; ++number)
    {
        Terms t;
        const Term inputs[] = {t.input("x", bits), t.input("y", bits)};
        const auto take = [&]() -> Term
        {
            if (random.happens(3))
                return t.number(bits, random.next());
            const Term input = inputs[random.below(2)];
            switch (random.below(4))
            {
            case 0:
                return t.add(input, random.next() % 32);
            case 1:
                return t.multiply(input, t.number(bits, random.below(5)));
            default:
                return input;
            }
        };
        const auto compare = [&]
        {
            static const Op ops[] = {Op::equal, Op::below, Op::less};
            const Term found = t.make(ops[random.below(3)], 1, {take(), take()});
            return random.happens(2) ? t.bit_not(found) : found;
        };
        std::vector<Term> first, second;
        for (uint32_t at = random.below(3); at-- != 0;)
            first.push_back(compare());
        for (uint32_t at = 1 + random.below(3); at-- != 0;)
        {
            const Term condition = random.happens(4)   ? t.bit_or(compare(), compare())
                                   : random.happens(4) ? t.bit_and(compare(), compare())
                                   : random.happens(4) ? t.choose(compare(), compare(), compare())
                                                       : compare();
            second.push_back(random.happens(4) ? t.bit_not(condition) : condition);
        }
        // Those that come later add to those that are known.
        const Ranges before(first);
        Ranges ranges(second, &before), none;
        std::vector<Term> terms{inputs[0],
                                inputs[1],
                                take(),
                                t.add(take(), take()),
                                compare(),
                                t.resize(take(), 9),
                                t.resize_signed(take(), 9),
                                t.choose(compare(), take(), take()),
                                t.make(Op::leading_zeros, bits, {take()}),
                                t.make(Op::trailing_zeros, bits, {take()})};
        std::vector<Range> found;
        for (Term term : terms)
        {
            found.push_back(ranges.range_of(term));
            shorter += found.back().length < none.range_of(term).length;
        }
        std::vector<Term> conditions(first);
        conditions.insert(conditions.end(), second.begin(), second.end());
        for (uint32_t x = 0; x < 32; ++x)
            for (uint32_t y = 0; y < 32; ++y)
            {
                class Two : public RandomInputs
                {
                  public:
                    Two(uint32_t x, uint32_t y) : RandomInputs(1), x_(x), y_(y) {}
                    Number input(const std::string &name, uint32_t size) override
                    {
                        return Number(size, name == "x" ? x_ : y_);
                    }

                  private:
                    uint32_t x_, y_;
                } environment(x, y);
                Evaluation evaluation(t, environment);
                if (std::any_of(conditions.begin(), conditions.end(),
                                [&](Term each) { return evaluation.value_of(each).is_zero(); }))
                    continue;
                ++checked;
                for (size_t at = 0; at < terms.size(); ++at)
                    check(found[at].contains(evaluation.value_of(terms[at]).low()),
                          "the range of " + to_text(t, terms[at]) + " under " +
                              to_text(t, conditions.back()) + " and others");
            }
    }
    std::printf("ranges under conditions: %zu of %zu became shorter, for %zu pairs of numbers\n",
                shorter, count * 10, checked);
    check(shorter > count, "conditions make ranges shorter");
}

// When a range has a piece at each end of another one, only one of them can stay. Which one that is
// depends on the order of the conditions, and must not depend on the addresses of terms.
void test_same_ranges(size_t count)
{
    constexpr uint32_t bits = 5;
    size_t limited = 0;
    for (size_t number = 0; number < count; ++number)
    {
        std::vector<Range> first;
        for (uint32_t time = 0; time < 2; ++time)
        {
            Random random{mix(number)}, other{mix(number + count)};
            Terms t;
            const auto move_on = [&]
            {
                for (uint32_t at = time == 0 ? 0 : other.below(20); at-- != 0;)
                    t.input("other " + std::to_string(other.next()), bits);
            };
            // The same sums in both cases, each one with other limits.
            std::vector<Term> sums;
            for (uint32_t at = 3 + random.below(4); at-- != 0;)
            {
                move_on();
                sums.push_back(t.add(t.input("x", bits), random.next() % 32));
            }
            Term cases = nullptr;
            for (uint32_t at = 0; at < 2; ++at)
            {
                Term all = nullptr;
                for (Term sum : sums)
                {
                    const Term one =
                        t.make(Op::below, 1, {sum, t.number(bits, 1 + random.below(30))});
                    all = all ? t.bit_and(all, one) : one;
                }
                cases = cases ? t.bit_or(cases, all) : all;
            }
            Ranges ranges({cases});
            std::vector<Range> found;
            for (Term sum : sums)
                found.push_back(ranges.range_of(sum));
            if (time == 0)
                first = std::move(found);
            else
                for (size_t at = 0; at < sums.size(); ++at)
                {
                    check(found[at].start == first[at].start &&
                              found[at].length == first[at].length,
                          "the range of " + to_text(t, sums[at]) + " under " + to_text(t, cases) +
                              " is not the same again");
                    limited += !found[at].is_all();
                }
        }
    }
    check(limited > count, "conditions limit sums");
}

// Questions whose answers are known, with less and less to work with. An answer can be missing,
// but it is never wrong.
void test_limits()
{
    size_t answers = 0, missing = 0;
    for (uint32_t megabytes : {1u, 20u, 40u, 80u, 1024u})
        for (uint32_t steps : {1u, 1000u, 100000u, 1000000u})
        {
            Terms t;
            const Term a = t.input("a", 32), b = t.input("b", 32);
            const Term product = t.multiply(t.resize(a, 64), t.resize(b, 64));
            const Term one = t.number(32, 1);
            // 4294967291 is a prime number, and 4294049777 is 65521 * 65537.
            const auto split = [&](uint64_t value)
            {
                return std::vector<Term>{t.equal(product, t.number(64, value)), t.below(one, a),
                                         t.below(one, b)};
            };
            const Term memory = t.memory("memory"), p = t.input("p", 64), q = t.input("q", 64);
            const Term stored = t.store(t.store(memory, p, a), q, b);
            const std::pair<std::vector<Term>, bool> questions[] = {
                {split(4294967291), false},
                {split(4294049777), true},
                // The value changes only when the places touch.
                {{t.bit_not(t.equal(t.load(stored, p, 32), a)), t.below(p, t.number(64, 100)),
                  t.below(t.number(64, 200), q), t.below(q, t.number(64, 300))},
                 false},
                {{t.bit_not(t.equal(t.load(stored, p, 32), a)), t.below(p, t.number(64, 100))},
                 true}};
            for (const auto &[conditions, is_possible] : questions)
            {
                Limits limits;
                limits.steps = steps;
                limits.megabytes = megabytes;
                limits.milliseconds = 2000;
                Question question(t, limits);
                for (Term condition : conditions)
                    question.require(condition);
                const Answer answer = question.ask();
                check(answer == Answer::unknown || (answer == Answer::possible) == is_possible,
                      std::string("a wrong answer with limits: ") + name_of(answer));
                check(answer != Answer::unknown || !question.reason().empty(),
                      "an answer is missing without a reason");
                ++(answer == Answer::unknown ? missing : answers);
            }
        }
    std::printf("limits: %zu right answers, %zu missing ones\n", answers, missing);
    check(answers != 0 && missing != 0, "the limits have no effect");
}

// A question ends when the time of all work is over, and soon after another thread cancels it.
void test_deadlines()
{
    using Clock = Deadline::Clock;
    using std::chrono::milliseconds;
    const auto measure = [](const std::function<void()> &run)
    {
        const Clock::time_point start = Clock::now();
        run();
        return std::chrono::duration_cast<milliseconds>(Clock::now() - start).count();
    };
    const auto ask = [](const Deadline &deadline, std::string &reason)
    {
        Terms t;
        const Term a = t.input("a", 64), b = t.input("b", 64), one = t.number(64, 1);
        // The product of two numbers that are not small. It is 4294967291 * 4294967279, and
        // nobody finds that soon.
        const Term product = t.multiply(t.resize(a, 128), t.resize(b, 128));
        const Term wanted = t.multiply(t.number(128, 4294967291), t.number(128, 4294967279));
        t.deadline = deadline;
        Limits limits;
        limits.steps = ~0u;
        limits.milliseconds = 120000;
        Question question(t, limits);
        question.require({t.equal(product, wanted), t.below(one, a), t.below(one, b)});
        const Answer answer = question.ask();
        reason = question.reason();
        return answer;
    };
    std::string reason;
    Answer answer = Answer::possible;
    int64_t time = measure([&] { answer = ask(Deadline().within(milliseconds(200)), reason); });
    check(answer == Answer::unknown && time < 60000 && !reason.empty(),
          "a question goes on after the end: " + std::to_string(time) + " ms, " + reason);
    check(Deadline().within(milliseconds(0)).within(std::chrono::hours(1)).is_over(),
          "a part of the work has more time than all of it");
    time = measure([&] { answer = ask(Deadline().within(milliseconds(0)), reason); });
    check(answer == Answer::unknown && reason == "no time is left",
          std::string("a question without time: ") + name_of(answer) + ", " + reason);

    size_t late = 0;
    // Before, at the beginning, and in the middle.
    for (int wait : {0, 1, 3, 10, 200})
    {
        const Deadline deadline;
        std::thread other(
            [&]
            {
                std::this_thread::sleep_for(milliseconds(wait));
                deadline.cancel();
            });
        time = measure([&] { answer = ask(deadline.within(std::chrono::hours(1)), reason); });
        other.join();
        check(answer == Answer::unknown && time < 60000,
              "a question goes on although it was cancelled: " + std::to_string(time) + " ms");
        check(deadline.without_end().is_over(), "work without an end cannot be cancelled");
        late += time > 2000;
    }
    std::printf("deadlines: %zu questions went on for 2 s\n", late);

    // Z3 can forget an interrupt, so there are more of them, until nobody needs them anymore.
    std::atomic<size_t> calls{0};
    {
        const Deadline deadline;
        const Deadline::Interrupt interrupt(deadline, [&] { ++calls; });
        check(calls == 0, "an interrupt before somebody cancels the work");
        deadline.cancel();
        const Clock::time_point start = Clock::now();
        while (calls < 3 && Clock::now() - start < std::chrono::seconds(60))
            std::this_thread::sleep_for(milliseconds(1));
        check(calls >= 3, "an interrupt is not repeated");
    }
    const size_t all_calls = calls;
    std::this_thread::sleep_for(milliseconds(50));
    check(calls == all_calls, "an interrupt goes on after its end");

    // Terms, too. Those that are there stay right.
    Terms t;
    t.deadline = Deadline::after_checks(3);
    Term sum = t.input("x", 64);
    size_t count = 0;
    try
    {
        for (; count < 100000; ++count)
            sum = t.multiply(t.add(sum, t.input("y" + std::to_string(count), 64)), sum);
        check(false, "terms grow after the end");
    }
    catch (const OutOfTime &stop)
    {
        check(!stop.is_cancelled && count > 100, "the wrong end");
    }
    t.deadline = t.deadline.without_end();
    check(t.add(sum, 1) == t.add(sum, 1), "no terms after the end");
    t.deadline.cancel();
    try
    {
        for (; count < 100000; ++count)
            sum = t.multiply(t.add(sum, t.input("y" + std::to_string(count), 64)), sum);
        check(false, "terms grow although the work was cancelled");
    }
    catch (const OutOfTime &stop)
    {
        check(stop.is_cancelled, "nobody says that the work was cancelled");
    }
}

// A large question does not take the memory away from a small one.
void test_other_questions()
{
    Terms t;
    const Term a = t.input("a", 64), b = t.input("b", 64);
    Term sum = a;
    for (uint64_t at = 0; at < 200000; ++at)
        sum = t.keep(at % 2 == 0 ? Op::add : Op::bit_xor, 64, {sum, t.number(64, 2 * at + 1)});
    Question large(t, Limits(), true);
    large.require(t.equal(sum, b));
    Limits limits;
    limits.megabytes = 20;
    Question small(t, limits);
    small.require(t.below(a, b));
    small.require(t.below(b, a));
    check(small.ask() == Answer::impossible, "a small question next to a large one");
}

// Z3 does not look at the time while it compares many stores with many addresses.
void test_many_stores()
{
    Terms t;
    Term memory = t.memory("memory");
    Term sum = t.number(8, 0);
    for (size_t at = 0; at < 200; ++at)
    {
        const std::string name = std::to_string(at);
        memory = t.keep(Op::store, 0, {memory, t.input("a" + name, 64), t.input("v" + name, 8)});
        sum = t.keep(Op::add, 8, {sum, t.keep(Op::load, 8, {memory, t.input("b" + name, 64)})});
    }
    Question question(t, Limits(), true);
    question.require(t.equal(sum, t.number(8, 1)));
    check(question.ask() == Answer::unknown && question.reason() == "too many stores",
          "a question with many stores");
}

// Conditions that hold for some inputs, so that there is something to find.
class Conditions
{
  public:
    Conditions(Terms &terms, uint64_t seed) : t_(terms), random_{seed}, inputs_(seed) {}

    // An operation on inputs, or on other operations.
    Term write(Op op, uint32_t bits, uint32_t depth)
    {
        const auto next = [&](uint32_t size) { return write(size, depth); };
        switch (op)
        {
        case Op::equal:
        case Op::below:
        case Op::less:
        {
            const uint32_t size = pick_bits();
            return t_.keep(op, 1, {next(size), next(size)});
        }
        case Op::bit_not:
        case Op::negate:
        case Op::leading_zeros:
        case Op::trailing_zeros:
        case Op::ones:
            return t_.keep(op, bits, {next(bits)});
        case Op::parity:
            return t_.keep(op, 1, {next(8)});
        case Op::zero_extend:
        case Op::sign_extend:
            return t_.keep(op, bits, {next(bits == 1 ? 1 : bits / 2)});
        case Op::extract:
            return t_.keep(op, bits, {next(bits * 2)}, random_.below(bits + 1));
        case Op::join:
            return t_.keep(op, bits * 2, {next(bits), next(bits)});
        case Op::choose:
            return t_.keep(op, bits, {next(1), next(bits), next(bits)});
        case Op::named:
            return t_.named("f", bits, {next(32), next(8)});
        case Op::load:
        {
            Term memory = t_.memory("memory");
            for (uint32_t left = random_.below(4); left-- != 0;)
                memory =
                    t_.keep(Op::store, 0,
                            {random_.happens(4)
                                 ? t_.keep(Op::choose, 0, {next(1), memory, t_.memory("other")})
                                 : memory,
                             place(), next(random_.happens(2) ? 32 : 8)});
            return t_.keep(op, std::max(bits, 8u), {memory, place()});
        }
        default:
            return t_.keep(op, bits, {next(bits), next(bits)});
        }
    }
    uint32_t pick_bits()
    {
        static constexpr uint32_t sizes[] = {1, 8, 16, 32, 64, 128};
        return sizes[random_.below(6)];
    }
    // That the term has the value of some inputs, or something that follows from it.
    Term require(Term term)
    {
        Evaluation evaluation(t_, inputs_);
        const Number value = evaluation.value_of(term);
        if (term->bits == 1)
            return value.is_zero() ? t_.keep(Op::bit_not, 1, {term}) : term;
        const Number one(term->bits, 1);
        if (random_.happens(4) && !value.is_ones())
            return t_.keep(Op::below, 1, {term, t_.number(add(value, one))});
        if (random_.happens(4) && !value.is_zero())
            return t_.keep(Op::below, 1, {t_.number(subtract(value, one)), term});
        return t_.keep(Op::equal, 1, {term, t_.number(value)});
    }
    Term write(uint32_t bits, uint32_t depth)
    {
        static const Op ops[] = {
            Op::add,         Op::add,         Op::subtract,    Op::multiply, Op::divide,
            Op::remainder,   Op::bit_and,     Op::bit_or,      Op::bit_xor,  Op::bit_not,
            Op::negate,      Op::shift_left,  Op::shift_right, Op::choose,   Op::shift_right_signed,
            Op::zero_extend, Op::sign_extend, Op::load,        Op::load,     Op::named,
            Op::equal,       Op::below,       Op::less};
        if (depth == 0)
            return random_.happens(5) ? t_.number(random_.number(bits))
                                      : t_.input("i" + std::to_string(random_.below(4)), bits);
        for (;;)
            if (const Term term = write(ops[random_.below(23)], bits, depth - 1);
                term->bits == bits)
                return term;
    }

  private:
    // Near to others, so that loads find the bytes of stores.
    Term place()
    {
        return t_.keep(
            Op::add, 64,
            {t_.input(random_.happens(4) ? "q" : "p", 64), t_.number(64, random_.below(6))});
    }

    Terms &t_;
    Random random_;
    RandomInputs inputs_;
};

// Random numbers, of which some are not known. Several of them have the same known ones.
class PartlyKnown : public PartialEnvironment
{
  public:
    // With `others`, everything is known.
    PartlyKnown(uint64_t seed, std::optional<uint64_t> others)
        : seed_(seed), known_(seed), others_(others.value_or(0)), is_complete_(others.has_value())
    {
    }

    MaybeNumber find_input(const std::string &name, uint32_t bits) override
    {
        if (!is_hidden(name, 3))
            return known_.input(name, bits);
        return is_complete_ ? MaybeNumber(others_.input(name, bits)) : std::nullopt;
    }
    std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) override
    {
        if (!is_hidden(memory + std::to_string(address), 8))
            return known_.byte(memory, address);
        return is_complete_ ? std::optional(others_.byte(memory, address)) : std::nullopt;
    }
    MaybeNumber find_named(const std::string &name, uint32_t bits,
                           const std::vector<Number> &of) override
    {
        if (!is_hidden(name, 2))
            return known_.named(name, bits, of);
        return is_complete_ ? MaybeNumber(others_.named(name, bits, of)) : std::nullopt;
    }
    uint64_t locate(uint64_t address) override { return known_.locate(address); }

    // One of `often` is.
    bool is_hidden(const std::string &name, uint32_t often) const
    {
        uint64_t state = seed_;
        for (const char each : name)
            state = mix(state ^ uint64_t(uint8_t(each)));
        return state % often == 0;
    }

  private:
    uint64_t seed_;
    RandomInputs known_, others_;
    bool is_complete_;
};

// A term has a value when those that are not known make no difference. Otherwise something tells
// what is missing, and with that it has a value.
void test_unknown_values(size_t count)
{
    std::map<std::string, size_t> causes;
    size_t known = 0;
    for (size_t number = 1; number <= count; ++number)
    {
        const uint64_t seed = mix(number);
        const std::string name = "unknown values " + std::to_string(number);
        Terms t;
        Conditions conditions(t, seed);
        const Term term = conditions.write(number % 3 == 0 ? 1 : 32, 3);
        PartlyKnown some(seed, std::nullopt);
        Evaluation partial(t, some);
        const MaybeNumber found = partial.find(term);
        known += found.has_value();
        for (uint64_t other = 1; other <= 4 && found; ++other)
        {
            PartlyKnown all(seed, mix(seed + other));
            check(Evaluation(t, all).value_of(term) == *found,
                  name + ": the value depends on what is not known: " + to_text(t, term));
        }
        PartlyKnown all(seed, mix(seed + 1));
        Evaluation complete(t, all);
        for (size_t round = 0; !partial.find(term); ++round)
        {
            const Term cause = partial.find_cause(term);
            const bool is_missing = cause->op == Op::input   ? some.is_hidden(t.name_of(cause), 3)
                                    : cause->op == Op::named ? some.is_hidden("f", 2)
                                                             : cause->op == Op::load;
            if (!check(is_missing && !partial.find(cause) && round < 100,
                       name + ": another cause: " + to_text(t, cause)))
                break;
            ++causes[name_of(cause->op)];
            partial.give(cause, complete.value_of(cause));
        }
        check(partial.find(term) == complete.value_of(term),
              name + ": what was missing gives another value");
    }
    std::printf("unknown values: %zu of %zu terms have one", known, count);
    for (const auto &[what, times] : causes)
        std::printf(", %s %zu", what.c_str(), times);
    std::puts("");
    check(known * 10 >= count && causes.size() == 3, "too few values are not known");
}

// Random numbers that become others, and that are known only at times.
class Changing : public PartialEnvironment
{
  public:
    explicit Changing(uint64_t seed) : seed_(seed) {}

    // Inputs with the same name and other bits are different ones.
    static std::string key_of(const std::string &name, uint32_t bits)
    {
        return name + ':' + std::to_string(bits);
    }
    MaybeNumber find_input(const std::string &name, uint32_t bits) override
    {
        const std::string key = key_of(name, bits);
        return hidden.count(key) != 0 ? std::nullopt
                                      : MaybeNumber(numbers_of(key).input(name, bits));
    }
    // Some bytes of a hidden memory are known.
    std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) override
    {
        const std::string key = key_of(memory, 0);
        return hidden.count(key) != 0 && mix(address) % 16 >= 5 + shown[key]
                   ? std::nullopt
                   : std::optional(numbers_of(key).byte(memory, address));
    }
    MaybeNumber find_named(const std::string &name, uint32_t bits,
                           const std::vector<Number> &of) override
    {
        return RandomInputs(seed_).named(name, bits, of);
    }
    uint64_t locate(uint64_t address) override { return RandomInputs(seed_).locate(address); }

    std::set<std::string> hidden;
    // For a hidden memory, how many more of 16 bytes are known.
    std::map<std::string, uint32_t> shown;
    std::map<std::string, uint64_t> changes;

  private:
    RandomInputs numbers_of(const std::string &name)
    {
        return RandomInputs(mix(seed_ + changes[name]));
    }

    uint64_t seed_;
};

// An evaluation that goes on after changes knows the same as one that begins anew, and tells
// which values can be others.
void test_changing_values(size_t count)
{
    size_t compared = 0, known = 0, changed = 0, announced = 0;
    for (size_t number = 1; number <= count; ++number)
    {
        const uint64_t seed = mix(number);
        const std::string name = "changing values " + std::to_string(number);
        Random random{seed};
        Terms t;
        Conditions conditions(t, seed);
        std::vector<Term> roots;
        for (size_t at = 0; at < 6; ++at)
            roots.push_back(conditions.write(at % 3 == 0 ? 1 : 32, 3));
        const std::vector<Term> all = list_terms(roots);
        std::vector<Term> sources;
        std::copy_if(all.begin(), all.end(), std::back_inserter(sources),
                     [](Term each) { return each->op == Op::input || each->op == Op::memory; });
        if (sources.empty())
            continue;
        Changing environment(seed);
        Evaluation kept(t, environment);
        std::map<Term, Number, IsOlder> given;
        // What somebody got the last time.
        std::map<Term, MaybeNumber, IsOlder> last;
        std::set<Term, IsOlder> possible;
        for (Term root : roots)
            kept.watch(root);
        for (size_t round = 0; round < 40; ++round)
        {
            const Term source = sources[random.below(uint32_t(sources.size()))];
            const std::string key = Changing::key_of(t.name_of(source), source->bits);
            switch (random.below(5))
            {
            case 0:
            case 1:
                environment.hidden.erase(key);
                ++environment.changes[key];
                given.erase(source);
                kept.change(source);
                break;
            case 2:
                environment.hidden.insert(key);
                environment.shown.erase(key);
                given.erase(source);
                kept.change(source);
                break;
            case 3:
                // Nothing becomes another number.
                if (random.happens(3))
                    environment.hidden.clear();
                else
                    for (const std::string &each : environment.hidden)
                        environment.shown[each] += 1 + random.below(3);
                kept.forget_unknown();
                break;
            default:
                if (!given.empty() && random.happens(2))
                {
                    kept.change(given.begin()->first);
                    given.erase(given.begin());
                }
                else if (const Term term = all[random.below(uint32_t(all.size()))];
                         term->bits != 0 && !kept.find(term))
                {
                    const Number value = random.number(term->bits);
                    given.insert_or_assign(term, value);
                    kept.give(term, value);
                }
            }
            Evaluation fresh(t, environment);
            for (const auto &[term, value] : given)
                fresh.give(term, value);
            for (Term each : kept.take_changed())
                possible.insert(each);
            for (Term root : roots)
            {
                const MaybeNumber value = fresh.find(root);
                if (const auto before = last.find(root);
                    before == last.end() || before->second != value)
                {
                    ++changed;
                    check(possible.count(root) != 0,
                          name + ": nobody tells that a value is another one: " + to_text(t, root));
                }
                // Several changes can come together.
                if (random.happens(2))
                    continue;
                ++compared;
                known += value.has_value();
                announced += possible.erase(root);
                last[root] = value;
                check(kept.find(root) == value,
                      name + ": another value after a change: " + to_text(t, root));
            }
        }
    }
    std::printf("changing values: %zu compared, %zu of them known, %zu changed, %zu announced\n",
                compared, known, changed, announced);
    check(known * 2 >= compared && known < compared && changed * 20 >= compared &&
              announced < compared,
          "too few values change");
}

// Solutions that are found without Z3.
void test_search(size_t count)
{
    constexpr size_t most_terms = 20000;
    const auto find = [&](Search &search, Terms &t, const std::vector<Term> &conditions)
    {
        const bool is_found = search.find(t, conditions, most_terms);
        check(search.count_wrong() == 0, "the search has calculated something else than others");
        if (!is_found)
            return false;
        Evaluation evaluation(t, search.solution());
        for (Term condition : conditions)
            check(!evaluation.value_of(condition).is_zero(),
                  "a solution is none: " + to_text(t, condition));
        return true;
    };
    // Each operation alone can nearly always get a value.
    for (Op op : {Op::add,         Op::subtract,       Op::multiply,
                  Op::divide,      Op::remainder,      Op::divide_signed,
                  Op::bit_and,     Op::bit_or,         Op::bit_xor,
                  Op::bit_not,     Op::negate,         Op::shift_left,
                  Op::shift_right, Op::choose,         Op::shift_right_signed,
                  Op::zero_extend, Op::sign_extend,    Op::extract,
                  Op::join,        Op::equal,          Op::below,
                  Op::less,        Op::parity,         Op::leading_zeros,
                  Op::ones,        Op::trailing_zeros, Op::remainder_signed,
                  Op::load,        Op::named})
    {
        size_t found = 0;
        for (size_t number = 0; number < count; ++number)
        {
            Terms t;
            Conditions conditions(t, mix(number + 1) + uint64_t(op));
            Search search;
            const uint32_t bits = conditions.pick_bits();
            found += find(search, t, {conditions.require(conditions.write(op, bits, 0))});
        }
        if (!check(found * 100 >= count * 95, std::string("solutions for ") + name_of(op)))
            std::printf("%s: %zu of %zu solutions were found\n", name_of(op), found, count);
    }
    // A product with an odd number has one solution, also in a sum.
    for (uint32_t bits : {8u, 16u, 32u, 64u, 128u, 512u})
        for (uint64_t seed = 1; seed <= 20; ++seed)
        {
            Random random{mix(seed) + bits};
            Terms t;
            Search search;
            const Term x = t.input("x", bits), one = t.number(bits, 1);
            const Term factor = t.bit_or(t.number(random.number(bits)), one);
            const Term sum = t.keep(Op::add, bits,
                                    {t.keep(Op::multiply, bits, {x, factor}), t.number(bits, 77)});
            check(find(search, t, {t.keep(Op::equal, 1, {sum, t.number(random.number(bits))})}),
                  "the only solution of a product with " + std::to_string(bits) + " bits");
        }
    // Several conditions about the same inputs. One search after the other goes on with what the
    // last one has.
    size_t found = 0;
    Search search;
    for (size_t number = 0; number < count * 4; ++number)
    {
        Terms t;
        Conditions conditions(t, mix(number + 1));
        std::vector<Term> all;
        for (uint32_t at = 0; at < 3 + number % 8; ++at)
            all.push_back(conditions.require(conditions.write(at == 0 ? 32 : 1, 2)));
        if (!find(search, t, all))
            continue;
        ++found;
        const Number before = search.solution().input("i0", 32);
        check(find(search, t, all) && search.solution().input("i0", 32) == before,
              "a solution is found again at once");
    }
    std::printf("search: %zu of %zu solutions were found\n", found, count * 4);
    check(found * 100 >= count * 4 * 99, "the search finds most solutions");
    Terms t;
    const Term a = t.input("a", 64), b = t.input("b", 64);
    check(!find(search, t, {t.below(a, b), t.below(b, a)}), "there is no solution");
    // The second lowest bit of a square is never 1.
    check(!find(search, t, {t.extract(t.multiply(a, a), 1, 1)}), "a square has no such bit");
}

// What Z3 calls a solution is none.
void test_wrong_solutions()
{
    Terms t;
    const Term a = t.input("a", 32), p = t.input("p", 64), memory = t.memory("memory");
    const Term conditions[] = {
        t.equal(t.multiply(a, a), t.number(32, 1369)),
        t.equal(t.load(memory, t.add(p, t.resize(a, 64)), 32), t.number(32, 7)),
        t.equal(t.named("f", 32, {a}), t.number(32, 5)),
        t.equal(t.address(64, 0x1000), t.number(64, 0x7000)),
    };
    for (Term condition : conditions)
        for (bool is_wrong : {false, true})
        {
            Question question(t);
            question.require(condition);
            if (is_wrong)
                question.distort = [](const Number &value)
                { return add(value, Number(value.bits(), 1)); };
            const Answer answer = question.ask();
            check(answer == (is_wrong ? Answer::unknown : Answer::possible),
                  std::string(is_wrong ? "a wrong" : "a right") + " solution is " +
                      name_of(answer) + ": " + to_text(t, condition));
            check(!is_wrong || question.reason() == "the solution is wrong",
                  "nothing tells why there is no answer");
        }
    // Things with the same name are different ones.
    Question question(t);
    const Term one = t.number(8, 1);
    question.require(t.equal(t.input("x", 8), one));
    question.require(t.equal(t.named("x", 8, {}), t.number(8, 2)));
    question.require(t.equal(t.load(t.memory("x"), p, 8), t.number(8, 3)));
    question.require(t.equal(t.input("x", 16), t.number(16, 4)));
    question.require(t.equal(t.input("program", 64), t.number(64, 5)));
    question.require(t.equal(t.address(64, 0), t.number(64, 6)));
    check(question.ask() == Answer::possible, "things with the same name are the same");
}

// Only a program that stays where it is has the numbers of its addresses.
void test_addresses()
{
    for (const bool is_fixed : {false, true})
    {
        Terms t;
        t.fix_program(is_fixed);
        const auto ask = [&](uint64_t number)
        {
            Question question(t);
            question.require(t.equal(t.address(64, 0x401000), t.number(64, number)));
            const Answer answer = question.ask();
            check(answer != Answer::possible || question.solution().locate(0x401000) == number,
                  "the solution has another address");
            return answer;
        };
        check(ask(0x401000) == Answer::possible, "an address is its number");
        check(ask(0x501000) == (is_fixed ? Answer::impossible : Answer::possible),
              "a program moves only when it is not fixed");
    }
}
} // namespace

int main(int count, char **arguments)
{
    const auto has = [&](const char *option)
    {
        return std::any_of(arguments + 1, arguments + count, [&](const char *argument)
                           { return std::strcmp(argument, option) == 0; });
    };
    // Ten times as much, for changes of the rules.
    const bool is_long = has("--long");
    test_forms();
    test_ranges();
    test_conditions(is_long ? 30000 : 3000);
    test_same_ranges(is_long ? 30000 : 3000);
    test_limits();
    test_deadlines();
    test_other_questions();
    test_addresses();
    test_many_stores();
    test_unknown_values(is_long ? 200000 : 10000);
    test_changing_values(is_long ? 20000 : 1000);
    test_search(is_long ? 10000 : 500);
    test_wrong_solutions();
    test_programs(1, is_long ? 4000 : 400);
    test_rules(has("--verbose"), is_long ? 400 : 60, is_long ? 30 : 2);
    if (failures)
    {
        std::fprintf(stderr, "%d failures\n", failures.load());
        return 1;
    }
    std::puts("symbolic terms: all rules, programs and questions passed");
    return 0;
}
