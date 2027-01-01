// The code of functions without IDA: numbers of any size against a slow calculation bit by
// bit, the text of random code, wrong code, and execution with unknown values.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/machine.hpp"
#include "symbolic/code/text.hpp"

#include <cstdio>
#include <functional>
#include <map>
#include <stdexcept>

using namespace chernobog::symbolic;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
    // Often with long rows of equal bits, where mistakes with carries are.
    Number number(uint32_t bits)
    {
        Number result(bits);
        const uint64_t kind = below(4);
        for (size_t at = 0; at < Number::most_bits / 64; ++at)
            result.set_word(at, kind == 0   ? next()
                                : kind == 1 ? 0
                                : kind == 2 ? ~uint64_t(0)
                                            : ~uint64_t(0) << below(64));
        if (kind)
            result.set_bit(uint32_t(below(bits)), below(2));
        return result;
    }
};

bool throws(const std::function<void()> &work)
{
    try
    {
        work();
    }
    catch (const std::invalid_argument &)
    {
        return true;
    }
    return false;
}

// Numbers. The slow calculations use nothing but single bits.

using Bits = std::vector<bool>;

Bits to_bits(const Number &number)
{
    Bits bits;
    for (uint32_t at = 0; at < number.bits(); ++at)
        bits.push_back(number.bit(at));
    return bits;
}

Number from_bits(const Bits &bits)
{
    Number number(uint32_t(bits.size()));
    for (uint32_t at = 0; at < bits.size(); ++at)
        number.set_bit(at, bits[at]);
    return number;
}

Bits slow_add(const Bits &a, const Bits &b, bool carry)
{
    Bits sum;
    for (size_t at = 0; at < a.size(); ++at)
    {
        sum.push_back(bool(a[at] ^ b[at] ^ carry));
        carry = (a[at] && b[at]) || (carry && (a[at] || b[at]));
    }
    return sum;
}

Bits slow_multiply(const Bits &a, const Bits &b)
{
    Bits product(a.size());
    for (size_t at = 0; at < b.size(); ++at)
    {
        Bits moved(at);
        moved.insert(moved.end(), a.begin(), a.end() - std::ptrdiff_t(at));
        if (b[at])
            product = slow_add(product, moved, false);
    }
    return product;
}

bool slow_below(const Bits &a, const Bits &b)
{
    for (size_t at = a.size(); at-- > 0;)
        if (a[at] != b[at])
            return b[at];
    return false;
}

void test_numbers()
{
    Random random{1};
    for (uint32_t round = 0; round < 6000; ++round)
    {
        const uint32_t bits =
            round < 512 ? round + 1
                        : uint32_t(random.below(3) ? 8 << random.below(7) : 1 + random.below(512));
        const Number a = random.number(bits);
        const Number b = random.number(bits);
        const std::string about =
            std::to_string(bits) + " bits: " + a.to_text() + ", " + b.to_text();
        const Bits x = to_bits(a), y = to_bits(b);
        Bits inverted = y;
        inverted.flip();
        check(to_bits(add(a, b)) == slow_add(x, y, false), "a + b, " + about);
        check(to_bits(subtract(a, b)) == slow_add(x, inverted, true), "a - b, " + about);
        if (round % 8 == 0)
            check(to_bits(multiply(a, b)) == slow_multiply(x, y), "a * b, " + about);
        check(is_below(a, b) == slow_below(x, y), "a below b, " + about);
        Bits moved_x = x, moved_y = y;
        moved_x.back() = !moved_x.back();
        moved_y.back() = !moved_y.back();
        check(is_less(a, b) == slow_below(moved_x, moved_y), "a less than b, " + about);

        // A quotient and a rest are right when they give the number again.
        if (!b.is_zero())
        {
            const Number quotient = divide(a, b), rest = remainder(a, b);
            check(add(multiply(quotient, b), rest) == a && is_below(rest, b) &&
                      // Otherwise the product has wrapped around.
                      (quotient.is_zero() || !is_below(divide(a, quotient), b)),
                  "a / b, " + about);
            const Number signed_rest = remainder_signed(a, b);
            check(add(multiply(divide_signed(a, b), b), signed_rest) == a &&
                      (signed_rest.is_zero() || signed_rest.is_negative() == a.is_negative()),
                  "a / b with signs, " + about);
        }

        const uint32_t distance = uint32_t(random.below(bits + 3));
        const auto shifted = [&](const Number &found, int direction, bool fill)
        {
            for (uint32_t at = 0; at < bits; ++at)
            {
                const int64_t from = int64_t(at) + direction * int64_t(distance);
                const bool wanted = from < 0                ? false
                                    : from >= int64_t(bits) ? fill
                                                            : x[size_t(from)];
                if (found.bit(at) != wanted)
                    return false;
            }
            return true;
        };
        const std::string by = " by " + std::to_string(distance) + ", " + about;
        check(shifted(shift_left(a, distance), -1, false), "a << n" + by);
        check(shifted(shift_right(a, distance), 1, false), "a >> n" + by);
        check(shifted(shift_right_signed(a, distance), 1, a.is_negative()), "signed a >> n" + by);

        const uint32_t from = uint32_t(random.below(bits));
        const uint32_t size = 1 + uint32_t(random.below(bits - from));
        check(to_bits(extract(a, from, size)) == Bits(x.begin() + from, x.begin() + from + size),
              "a part of a, " + about);
        if (from)
            check(join(extract(a, from, bits - from), extract(a, 0, from)) == a,
                  "two parts of a, " + about);
        check(Number::from_text(bits, a.to_text()) == a, "the text of a, " + about);
        check(from_bits(x) == a && bit_not(bit_not(a)) == a && add(a, negate(a)).is_zero(),
              "a itself, " + about);
        uint32_t ones = 0, leading = 0, trailing = 0;
        for (uint32_t at = 0; at < bits; ++at)
        {
            ones += x[at];
            leading = x[at] ? 0 : leading + 1;
            trailing += trailing == at && !x[at];
        }
        check(a.count_ones() == ones && a.count_leading_zeros() == leading &&
                  a.count_trailing_zeros() == trailing,
              "counts of bits, " + about);
        if (bits % 8 == 0)
        {
            uint8_t bytes[Number::most_bits / 8];
            a.to_bytes(bytes);
            check(Number::from_bytes(bytes, bits / 8) == a, "the bytes of a, " + about);
        }
    }
    check(sign_extend(Number(4, 9), 100) == negate(Number(100, 7)), "a negative number grows");
    check(zero_extend(Number(4, 9), 100) == Number(100, 9), "a number grows");
    check(remainder_signed(Number(8, 0xf9), Number(8, 2)) == Number(8, 0xff), "-7 % 2 is -1");
    check(divide_signed(Number(8, 0xf9), Number(8, 2)) == Number(8, 0xfd), "-7 / 2 is -3");
    check(throws([] { Number(0); }) && throws([] { Number(513); }), "sizes that do not exist");
    check(throws([] { add(Number(8), Number(9)); }), "numbers of different size");
    check(throws([] { divide(Number(8, 1), Number(8)); }), "a division by zero");
    for (const char *text : {"", "g", "100", "-1", " 1"})
        check(throws([&] { Number::from_text(8, text); }), std::string("the number ") + text);
}

// Code

// All registers have 64 bytes: eight of 64 bits.
Code make_empty()
{
    Code code;
    code.name = "a name with % and spaces";
    code.architecture = "x86-64";
    code.start = 0x401000;
    code.stack_pointer = 32;
    code.register_bytes = 64;
    code.registers.push_back({{0, 8}, "rax", false});
    code.registers.push_back({{56, 8}, "", true});
    code.blocks.emplace_back();
    return code;
}

// A block with random steps of every kind.
Code make_random(Random &random)
{
    Code code = make_empty();
    code.is_fixed = random.below(2) == 0;
    code.blocks.resize(3);
    for (uint64_t address = 0x1000, count = random.below(3); count-- > 0; address += 0x1000)
    {
        Constant constant;
        constant.address = address + random.below(9);
        for (uint64_t size = 1 + random.below(90); size-- > 0;)
            constant.bytes.push_back(uint8_t(random.next()));
        for (uint32_t at = 0; at + 8 <= constant.bytes.size(); at += 8)
            if (random.below(3) == 0)
                constant.pointers[at] = random.next();
        code.constants.push_back(std::move(constant));
    }
    Block &block = code.blocks[0];
    Builder make(code, block);
    std::vector<uint32_t> values;
    const auto any = [&] { return values[size_t(random.below(values.size()))]; };
    const auto sized = [&](uint32_t bits) { return make.resize(any(), bits); };
    for (uint32_t place : {0u, 8u, 16u})
        values.push_back(make.read({place, 8}));
    values.push_back(make.number(random.number(200)));
    for (uint64_t count = 40; count-- > 0;)
    {
        if (random.below(4) == 0)
            block.marks.push_back(
                {random.next(), uint32_t(1 + random.below(15)), uint32_t(block.steps.size())});
        const uint32_t a = any();
        const uint32_t bits = make.bits_of(a);
        switch (random.below(12))
        {
        case 0:
            values.push_back(
                make.calculate(Op(uint64_t(Op::add) + random.below(10)), a, sized(bits)));
            break;
        case 1:
            values.push_back(make.calculate(Op(uint64_t(Op::bit_not) + random.below(2)), a));
            break;
        case 2:
            values.push_back(
                make.calculate(Op(uint64_t(Op::shift_left) + random.below(3)), a, any()));
            break;
        case 3:
            values.push_back(make.resize_signed(a, uint32_t(1 + random.below(300))));
            break;
        case 4:
            if (bits < 300)
                values.push_back(make.join(a, sized(uint32_t(1 + random.below(200)))));
            break;
        case 5:
            values.push_back(
                make.calculate(Op(uint64_t(Op::equal) + random.below(3)), a, sized(bits)));
            break;
        case 6:
            values.push_back(make.choose(sized(1), a, sized(bits)));
            break;
        case 7:
            values.push_back(make.calculate(Op(uint64_t(Op::leading_zeros) + random.below(3)), a));
            break;
        case 8:
            values.push_back(
                make.named(uint32_t(1 + random.below(512)), "a % name", {any(), any()}));
            values.push_back(make.outside(64, "clock", {}));
            break;
        case 9:
            values.push_back(make.load(sized(64), uint32_t(8 * (1 + random.below(64)))));
            values.push_back(make.address(random.next()));
            break;
        case 10:
            make.write(uint32_t(random.below(56)), sized(64));
            make.store(sized(64), sized(uint32_t(8 * (1 + random.below(64)))));
            break;
        default:
        {
            Call call;
            call.kind = Call::Kind(random.below(3));
            call.name = random.below(2) ? "call" : "";
            if (call.kind == Call::Kind::function)
                call.target = sized(64);
            call.arguments = {{any(), "an argument"}, {any(), ""}};
            if (random.below(2))
                call.more = {{24, 8}, {32, 4}};
            call.results = {{0, 8}};
            call.spoiled = {{8, 8}, {16, 4}};
            call.reads_memory = random.below(2);
            call.writes_memory = random.below(2);
            call.returns = random.below(2);
            make.call(call);
            values.push_back(make.undefined(uint32_t(1 + random.below(512))));
            break;
        }
        }
    }
    switch (random.below(5))
    {
    case 0:
        block.end = Block::End::go;
        block.targets = {{1, {}}};
        break;
    case 1:
        block.end = Block::End::branch;
        block.value = sized(1);
        block.targets = {{1, {}}, {2, {}}};
        break;
    case 2:
        block.end = Block::End::table;
        block.value = sized(uint32_t(1 + random.below(64)));
        block.targets = {{1, {0, 5, ~uint64_t(0)}}, {2, {7}}, {1, {}}};
        break;
    case 3:
        block.end = Block::End::computed;
        block.value = sized(64);
        block.targets = {{1, {}}};
        block.has_all_targets = random.below(2);
        break;
    default:
        break;
    }
    for (Block::Target &target : block.targets)
        target.is_impossible = random.below(4) == 0;
    return code;
}

void test_text()
{
    Random random{2};
    for (int round = 0; round < 500; ++round)
    {
        const Code code = make_random(random);
        const std::string text = to_text(code);
        try
        {
            check_code(code);
            const Code again = parse_code(text);
            check(to_text(again) == text, "the text of the parsed code is the same");
            check(again.name == code.name && again.is_fixed == code.is_fixed &&
                      again.numbers == code.numbers &&
                      std::equal(again.calls.begin(), again.calls.end(), code.calls.begin(),
                                 code.calls.end(),
                                 [](const Call &a, const Call &b)
                                 {
                                     return a.name == b.name && a.target == b.target &&
                                            a.arguments.size() == b.arguments.size() &&
                                            a.more == b.more && a.results == b.results &&
                                            a.spoiled == b.spoiled && a.returns == b.returns;
                                 }),
                  "nothing gets lost in the text");
            const Block &before = code.blocks[0], &after = again.blocks[0];
            check(before.has_all_targets == after.has_all_targets &&
                      std::equal(before.targets.begin(), before.targets.end(),
                                 after.targets.begin(), after.targets.end(),
                                 [](const Block::Target &a, const Block::Target &b)
                                 {
                                     return a.block == b.block && a.values == b.values &&
                                            a.is_impossible == b.is_impossible;
                                 }),
                  "the text has every target");
        }
        catch (const std::invalid_argument &error)
        {
            check(false, std::string("random code is refused: ") + error.what() + "\n" + text);
        }
        // Without any of its lines, the text is refused or is another code. It never crashes.
        std::string damaged = text;
        damaged.erase(size_t(random.below(text.size())), size_t(1 + random.below(30)));
        try
        {
            parse_code(damaged);
        }
        catch (const std::invalid_argument &)
        {
        }
    }
    check(throws([] { parse_code(""); }) && throws([] { parse_code("chernobog code 2\n"); }),
          "text of something else");
}

void test_wrong_code()
{
    const auto refuses = [](const std::string &what, const std::function<void(Code &)> &change)
    {
        Code code = make_empty();
        Builder make(code, code.blocks[0]);
        make.read({0, 8});
        make.number(32, 5);
        check_code(code);
        change(code);
        check(throws([&] { check_code(code); }), what);
    };
    const auto step = [](Op op, uint32_t bits, uint32_t a = Step::none, uint32_t b = Step::none,
                         uint64_t value = 0)
    {
        return [=](Code &code)
        {
            Step wrong;
            wrong.op = op;
            wrong.bits = uint16_t(bits);
            wrong.of = {a, b, Step::none};
            wrong.value = value;
            code.blocks[0].steps.push_back(wrong);
        };
    };
    refuses("operands of different size", step(Op::add, 64, 0, 1));
    refuses("a result of another size", step(Op::add, 32, 0, 0));
    refuses("a missing operand", step(Op::add, 64, 0));
    refuses("an operand too many", step(Op::negate, 64, 0, 0));
    refuses("a later operand", step(Op::negate, 64, 2));
    refuses("a comparison with 8 bits", step(Op::equal, 8, 0, 0));
    refuses("a number that does not fit", step(Op::number, 8, Step::none, Step::none, 256));
    refuses("a long number that is missing", step(Op::number, 65));
    refuses("a register that is not there", step(Op::read, 64, Step::none, Step::none, 57));
    refuses("a register of 7 bits", step(Op::read, 7));
    refuses("a write behind the registers", step(Op::write, 0, 0, Step::none, 60));
    refuses("a write with a result", step(Op::write, 64, 0));
    refuses("a short address", step(Op::load, 8, 1));
    refuses("a store to a short address", step(Op::store, 0, 1, 0));
    refuses("bits behind the last one", step(Op::extract, 8, 0, Step::none, 57));
    refuses("an extension that is none", step(Op::zero_extend, 64, 0));
    refuses("a name that is missing", step(Op::named, 8));
    refuses("a call that is missing", step(Op::call, 0));
    refuses("a missing block", [](Code &code) { code.blocks.clear(); });
    refuses("a missing target", [](Code &code) { code.blocks[0].end = Block::End::go; });
    refuses("a target that does not exist",
            [](Code &code)
            {
                code.blocks[0].end = Block::End::go;
                code.blocks[0].targets = {{1, {}}};
            });
    refuses("a way back to the first block",
            [](Code &code)
            {
                code.blocks[0].end = Block::End::go;
                code.blocks[0].targets = {{0, {}}};
            });
    refuses("a condition of 64 bits",
            [](Code &code)
            {
                code.blocks.resize(2);
                code.blocks[0].end = Block::End::branch;
                code.blocks[0].value = 0;
                code.blocks[0].targets = {{1, {}}, {1, {}}};
            });
    refuses("a table without a target for other values",
            [](Code &code)
            {
                code.blocks.resize(2);
                code.blocks[0].end = Block::End::table;
                code.blocks[0].value = 0;
                code.blocks[0].targets = {{1, {1}}};
            });
    refuses("a branch that has all targets",
            [](Code &code)
            {
                code.blocks.resize(2);
                code.blocks[0].end = Block::End::go;
                code.blocks[0].targets = {{1, {}}};
                code.blocks[0].has_all_targets = true;
            });
    refuses("marks in the wrong order",
            [](Code &code) { code.blocks[0].marks = {{1, 1, 2}, {2, 1, 1}}; });
    refuses("an argument in a register that is not there",
            [](Code &code)
            {
                Call call;
                call.kind = Call::Kind::system;
                call.more = {{60, 8}};
                Builder(code, code.blocks[0]).call(call);
            });
    refuses("a function without an address",
            [](Code &code) { Builder(code, code.blocks[0]).call(Call()); });
    refuses("constant memory without bytes",
            [](Code &code) { code.constants = {{0x1000, {}, {}}}; });
    refuses("constant memory in the wrong order",
            [](Code &code) { code.constants = {{0x2000, {1}, {}}, {0x1000, {1}, {}}}; });
    refuses("constant memory in two parts",
            [](Code &code) { code.constants = {{0x1000, {1}, {}}, {0x1001, {1}, {}}}; });
    refuses("an address behind constant memory",
            [](Code &code) { code.constants = {{0x1000, std::vector<uint8_t>(12), {{8, 1}}}}; });
    refuses("two addresses with a byte in common", [](Code &code)
            { code.constants = {{0x1000, std::vector<uint8_t>(16), {{0, 1}, {4, 1}}}}; });
}

void test_constants()
{
    Code code = make_empty();
    code.constants = {{0x1000, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18}, {}},
                      {0x2000, {0xff}, {}}};
    code.constants[0].pointers[8] = 0x401000;
    const auto is = [&](uint64_t address, uint32_t bits, uint64_t value, bool is_address)
    {
        const std::optional<ConstantValue> found = read_constant(code, address, bits);
        check(found && found->number == Number(bits, value) && found->is_address == is_address,
              "the constant at " + Number(64, address).to_text());
    };
    const auto is_unknown = [&](uint64_t address, uint32_t bits)
    {
        check(!read_constant(code, address, bits),
              "no constant at " + Number(64, address).to_text());
    };
    is(0x1000, 32, 0x04030201, false);
    is(0x1004, 32, 0x08070605, false);
    is(0x1000, 64, 0x0807060504030201, false);
    is(0x1008, 64, 0x401000, true);
    is(0x1010, 16, 0x1211, false);
    is(0x2000, 8, 0xff, false);
    // Outside, and with a part of an address.
    is_unknown(0xfff, 8);
    is_unknown(0xfff, 16);
    is_unknown(0x1012, 8);
    is_unknown(0x1010, 32);
    is_unknown(0x1011, 16);
    is_unknown(0x2000, 16);
    is_unknown(0x2001, 8);
    is_unknown(0x1008, 32);
    is_unknown(0x100c, 32);
    is_unknown(0x1007, 16);
    is_unknown(0x100f, 16);
    is_unknown(0x1004, 64);
}

// Execution

class FakeWorld : public World
{
  public:
    std::map<uint64_t, uint8_t> memory;
    std::vector<std::string> events;

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        if (!address)
            return std::nullopt;
        std::vector<uint8_t> bytes;
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const auto found = memory.find(address->low() + at);
            if (found == memory.end())
                return std::nullopt;
            bytes.push_back(found->second);
        }
        return Number::from_bytes(bytes.data(), bytes.size());
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        events.push_back("store " + std::to_string(bits) + (value ? "" : " unknown"));
        if (!address || !value)
            return;
        std::vector<uint8_t> bytes(bits / 8);
        value->to_bytes(bytes.data());
        for (uint32_t at = 0; at < bytes.size(); ++at)
            memory[address->low() + at] = bytes[at];
    }
    void call(const Call &call, const MaybeNumber &target,
              const std::vector<MaybeNumber> &arguments, RegisterFile &registers) override
    {
        check(target && target->low() == 0x12000, "the target of a call");
        events.push_back("call " + call.name + " " + std::to_string(arguments.size()));
        registers.write(0, Number(64, 77));
    }
    MaybeNumber name(const Step &step, const Named &named,
                     const std::vector<MaybeNumber> &operands) override
    {
        events.push_back(named.name + " " + std::to_string(operands.size()));
        return step.op == Op::named ? MaybeNumber(Number(step.bits, 5)) : std::nullopt;
    }
    uint64_t locate(uint64_t address) override { return address + 0x10000; }
};

void test_execution()
{
    // add [rcx], rax; then a loop inside of one instruction that counts rdx down.
    Code code = make_empty();
    code.blocks.resize(4);
    Block &first = code.blocks[0];
    {
        Builder make(code, first);
        first.marks.push_back({0x1000, 3, 0});
        const uint32_t address = make.read({8, 8});
        const uint32_t sum = make.calculate(Op::add, make.load(address, 64), make.read({0, 8}));
        make.store(address, sum);
        make.write(24, make.resize(make.is_zero(sum), 8));
        first.marks.push_back({0x1003, 2, uint32_t(first.steps.size())});
        first.end = Block::End::go;
        first.targets = {{1, {}}};
    }
    Block &loop = code.blocks[1];
    {
        Builder make(code, loop);
        loop.marks.push_back({0x1003, 2, 0});
        const uint32_t left = make.calculate(Op::subtract, make.read({16, 8}), make.number(64, 1));
        make.write(16, left);
        loop.end = Block::End::branch;
        loop.value = make.is_zero(left);
        loop.targets = {{2, {}}, {1, {}}};
    }
    Block &last = code.blocks[2];
    {
        Builder make(code, last);
        last.marks.push_back({0x1005, 5, 0});
        Call call;
        call.target = make.address(0x2000);
        call.name = "callee";
        call.arguments = {{call.target, ""}};
        call.results = {{0, 8}};
        call.spoiled = {{8, 8}};
        make.call(call);
        make.write(16, make.outside(64, "clock", {}));
        make.write(40, make.named(64, "sqrt", {call.target}));
        make.write(48, make.address(0x2000));
        last.end = Block::End::computed;
        last.value = make.read({48, 8});
    }
    check_code(code);

    FakeWorld world;
    RegisterFile registers(code.register_bytes);
    Machine machine(code, world, registers);
    registers.write(0, Number(64, 5));
    registers.write(8, Number(64, 0x5000));
    registers.write(16, Number(64, 9));
    world.store(Number(64, 0x5000), negate(Number(64, 5)), 64);

    Outcome outcome = machine.execute({0, 0});
    check(outcome.kind == Outcome::Kind::instruction && outcome.next == 0x1003,
          "the next instruction of the block follows");
    check(world.load(Number(64, 0x5000), 64) == Number(64), "memory gets the sum");
    check(registers.read({24, 1}) == Number(8, 1), "the flag is written");
    outcome = machine.execute({0, 1});
    check(outcome.kind == Outcome::Kind::instruction && outcome.next == 0x1005,
          "an instruction with a loop ends");
    check(registers.read({16, 8}) == Number(64), "the loop ran to its end");
    outcome = machine.execute({2, 0});
    check(outcome.kind == Outcome::Kind::computed && outcome.next == 0x12000,
          "a computed address is where the program is");
    check(registers.read({0, 8}) == Number(64, 77), "the call has its result");
    check(!registers.read({8, 8}) && !registers.read({16, 8}),
          "a register that the call spoiled and one from outside are unknown");
    check(registers.read({40, 8}) == Number(64, 5), "a named operation can have a result");
    check(world.events == std::vector<std::string>{"store 64", "store 64", "call callee 1",
                                                   "clock 0", "sqrt 1"},
          "effects come in their order");

    // Unknown values.
    RegisterFile unknown(code.register_bytes);
    Machine other(code, world, unknown);
    world.events.clear();
    other.execute({0, 0});
    check(world.events == std::vector<std::string>{"store 64 unknown"},
          "an unknown number is stored as such");
    check(!unknown.read({24, 1}), "the flag of an unknown number is unknown");
    check(other.execute({0, 1}).kind == Outcome::Kind::unknown,
          "nobody knows where an unknown condition goes");
    unknown.write(16, Number(64));
    check(other.execute({0, 1}).kind == Outcome::Kind::unknown,
          "an instruction that repeats itself too often ends");
    unknown.write(3, Number(8, 1));
    check(unknown.read({3, 1}) == Number(8, 1) && !unknown.read({2, 2}),
          "each byte of a register is known or not");

    // choose needs only the value that it takes.
    Code chosen = make_empty();
    Builder make(chosen, chosen.blocks[0]);
    chosen.blocks[0].marks.push_back({1, 1, 0});
    make.write(0, make.choose(make.number(1, 1), make.number(64, 3), make.undefined(64)));
    make.write(8, make.calculate(Op::divide, make.number(64, 3), make.number(64, 0)));
    RegisterFile result(chosen.register_bytes);
    result.write(8, Number(64, 1));
    const Outcome end = Machine(chosen, world, result).execute({0, 0});
    check(end.kind == Outcome::Kind::stop && result.read({0, 8}) == Number(64, 3),
          "the value that is not taken may be unknown");
    check(!result.read({8, 8}), "a division by zero has no known result");

    // Tables.
    Code table = make_empty();
    table.blocks.resize(3);
    Builder values(table, table.blocks[0]);
    table.blocks[0].marks.push_back({1, 1, 0});
    table.blocks[0].value = values.read({0, 8});
    table.blocks[0].end = Block::End::table;
    table.blocks[0].targets = {{1, {4, 6}}, {2, {}}};
    table.blocks[1].marks.push_back({0x111, 1, 0});
    table.blocks[2].marks.push_back({0x222, 1, 0});
    for (const auto &[value, wanted] :
         std::map<uint64_t, uint64_t>{{4, 0x111}, {5, 0x222}, {6, 0x111}})
    {
        RegisterFile input(table.register_bytes);
        input.write(0, Number(64, value));
        check(Machine(table, world, input).execute({0, 0}).next == wanted,
              "the table for " + std::to_string(value));
    }
}
} // namespace

int main()
{
    test_numbers();
    test_text();
    test_wrong_code();
    test_constants();
    test_execution();
    if (failures == 0)
        std::puts("symbolic code: all checks passed");
    return failures != 0;
}
