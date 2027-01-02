// Terms as text for solvers. Z3 reads random terms with every operation and every size, and has to
// get the same numbers for them as `Evaluation`.
#include "symbolic_solver.hpp"

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <stdexcept>

using namespace symbolic_tests;

namespace
{
constexpr uint32_t sizes[] = {1, 2, 3, 8, 13, 16, 31, 32, 64, 65, 80, 128, 256, 512};

// Keeps what it was asked for.
class Recorder : public RandomInputs
{
  public:
    explicit Recorder(uint64_t seed) : RandomInputs(seed) {}

    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        const uint8_t value = RandomInputs::byte(memory, address);
        bytes[memory][address] = value;
        return value;
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        const Number value = RandomInputs::named(name, bits, of);
        called.push_back({name, of, value});
        return value;
    }

    std::map<std::string, std::map<uint64_t, uint8_t>> bytes;
    std::vector<Called> called;
};

// Some terms, and their text.
class Texts
{
  public:
    Texts(uint64_t seed, std::map<std::pair<Op, uint32_t>, size_t> &counts)
        : random_{mix(seed)}, counts_(counts), address_bits_(random_.happens(3) ? 32 : 64)
    {
        terms_.is_plain = true;
    }

    // Returns how many values are right.
    size_t run()
    {
        for (const uint32_t bits : sizes)
            roots_.push_back(make(1 + random_.below(3), bits));
        roots_.push_back(make_memory(2));
        read();
        size_t count = 0;
        for (uint64_t seed = 0; seed < 4; ++seed)
            count += compare(random_.next());
        return count;
    }

  private:
    Term leaf(uint32_t bits)
    {
        if (random_.happens(4))
            return terms_.number(random_.number(bits));
        // Names of IDA can have characters that a symbol cannot have without quotes.
        static const char *const names[] = {"a", "b", "1c", "d e", "operator()", "?f@@YAXXZ"};
        return terms_.input(to_symbol(names[random_.below(std::size(names))] + std::string(".") +
                                      std::to_string(bits)),
                            bits);
    }
    uint32_t any_size() { return sizes[random_.below(uint32_t(std::size(sizes)))]; }
    uint32_t fewer(uint32_t bits) { return 1 + random_.below(bits - 1); }

    Term make_address(uint32_t depth)
    {
        // Near ones, so that loads find stores, and the end of memory.
        const Term start = random_.happens(2) ? terms_.input("place", address_bits_)
                                              : terms_.number(Number::ones(address_bits_));
        return random_.happens(8)
                   ? make(depth, address_bits_)
                   : terms_.add(start, terms_.number(address_bits_, random_.below(12)));
    }
    Term make_memory(uint32_t depth)
    {
        if (depth == 0)
            return terms_.memory(random_.happens(2) ? "m" : "n");
        if (random_.happens(5))
            return keep(Op::choose, 0,
                        {make(1, 1), make_memory(depth - 1), make_memory(depth - 1)});
        static const uint32_t stored[] = {8, 16, 32, 64, 80, 128, 512};
        const Term value = make(depth - 1, stored[random_.below(uint32_t(std::size(stored)))]);
        return keep(Op::store, 0, {make_memory(depth - 1), make_address(depth - 1), value});
    }
    Term keep(Op op, uint32_t bits, std::vector<Term> of, uint64_t value = 0)
    {
        ++counts_[{op, op == Op::store ? of[2]->bits : bits}];
        return terms_.keep(op, bits, std::move(of), value);
    }

    Term make(uint32_t depth, uint32_t bits)
    {
        if (depth == 0 || random_.happens(10))
            return leaf(bits);
        const auto again = [&](uint32_t wanted) { return make(depth - 1, wanted); };
        static const Op ops[] = {Op::add,
                                 Op::subtract,
                                 Op::multiply,
                                 Op::divide,
                                 Op::divide_signed,
                                 Op::remainder,
                                 Op::remainder_signed,
                                 Op::bit_and,
                                 Op::bit_or,
                                 Op::bit_xor,
                                 Op::bit_not,
                                 Op::negate,
                                 Op::shift_left,
                                 Op::shift_right,
                                 Op::shift_right_signed,
                                 Op::zero_extend,
                                 Op::sign_extend,
                                 Op::extract,
                                 Op::join,
                                 Op::choose,
                                 Op::leading_zeros,
                                 Op::trailing_zeros,
                                 Op::ones,
                                 Op::named,
                                 Op::load,
                                 Op::equal,
                                 Op::below,
                                 Op::less,
                                 Op::parity};
        const Op op = ops[random_.below(uint32_t(std::size(ops)))];
        switch (op)
        {
        case Op::bit_not:
        case Op::negate:
        case Op::leading_zeros:
        case Op::trailing_zeros:
        case Op::ones:
            return keep(op, bits, {again(bits)});
        case Op::shift_left:
        case Op::shift_right:
        case Op::shift_right_signed:
        {
            // Around the size, where the result changes.
            const uint32_t size = any_size();
            const Term distance = random_.happens(2)
                                      ? terms_.number(Number(size, bits + random_.below(3) - 1))
                                      : again(size);
            return keep(op, bits, {again(bits), distance});
        }
        case Op::zero_extend:
        case Op::sign_extend:
            return bits == 1 ? leaf(1) : keep(op, bits, {again(fewer(bits))});
        case Op::extract:
        {
            const uint32_t from = bits + random_.below(bits == 512 ? 1 : 513 - bits);
            return keep(op, bits, {again(from)}, random_.below(from - bits + 1));
        }
        case Op::join:
        {
            if (bits == 1)
                return leaf(1);
            const uint32_t high = fewer(bits);
            return keep(op, bits, {again(high), again(bits - high)});
        }
        case Op::choose:
            return keep(op, bits, {again(1), again(bits), again(bits)});
        case Op::named:
        {
            ++counts_[{op, bits}];
            std::vector<Term> of;
            for (uint32_t left = random_.below(4); left != 0; --left)
                of.push_back(again(any_size()));
            // The same name for different sizes.
            return terms_.named(random_.happens(2) ? "f" : "2 g", bits, std::move(of));
        }
        case Op::load:
            if (bits % 8 != 0)
                return leaf(bits);
            return keep(op, bits, {make_memory(depth - 1), make_address(depth - 1)});
        case Op::equal:
        case Op::below:
        case Op::less:
        {
            if (bits != 1)
                return leaf(bits);
            const uint32_t size = any_size();
            return keep(op, 1, {again(size), again(size)});
        }
        case Op::parity:
            return bits == 1 ? keep(op, 1, {again(8 + random_.below(64))}) : leaf(bits);
        case Op::add:
        case Op::multiply:
        case Op::bit_and:
        case Op::bit_or:
        case Op::bit_xor:
        {
            // These can have more operands.
            std::vector<Term> of{again(bits), again(bits)};
            while (random_.happens(4))
                of.push_back(again(bits));
            return keep(op, bits, std::move(of));
        }
        default:
            return keep(op, bits, {again(bits), again(bits)});
        }
    }

    void read()
    {
        SolverText writer(terms_, address_bits_);
        for (Term each : roots_)
            writer.count(each);
        // Each term is the operand of a function without a meaning, so that Z3 keeps it.
        std::string body;
        std::set<uint32_t> used;
        for (Term each : roots_)
        {
            const std::string text = writer.write(each, body);
            body += "(assert (probe@" + std::to_string(each->bits) + " " + text + "))\n";
            used.insert(each->bits);
        }
        std::string text = writer.functions();
        std::set<Term> seen;
        std::vector<Term> open = roots_;
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (!seen.insert(term).second)
                continue;
            open.insert(open.end(), term->of.begin(), term->of.end());
            if (term->op == Op::input || term->op == Op::memory)
            {
                const std::string &name = terms_.name_of(term);
                text += "(declare-const " + name + " " + writer.sort_of(term->bits) + ")\n";
                inputs_.emplace(plain(name), term);
            }
        }
        for (const uint32_t bits : used)
            text += "(declare-fun probe@" + std::to_string(bits) + " (" + writer.sort_of(bits) +
                    ") Bool)\n";
        text_ = text + body;
        for (const z3::expr &each : context_.parse_string(text_.c_str()))
            read_.push_back(each.arg(0));
        if (read_.size() != roots_.size())
            throw std::runtime_error("terms are missing");
        std::vector<z3::expr> exprs = read_;
        std::set<unsigned> known;
        while (!exprs.empty())
        {
            const z3::expr each = exprs.back();
            exprs.pop_back();
            if (!known.insert(each.id()).second)
                continue;
            for (const z3::expr &operand : each.args())
                exprs.push_back(operand);
            if (each.decl().decl_kind() == Z3_OP_UNINTERPRETED)
            {
                const std::string name = each.decl().name().str();
                (inputs_.count(name) != 0 ? declared_ : operations_).emplace(name, each.decl());
            }
        }
    }

    size_t compare(uint64_t seed)
    {
        Recorder inputs(seed);
        Evaluation evaluation(terms_, inputs);
        std::vector<MaybeNumber> expected;
        for (Term each : roots_)
            expected.push_back(each->bits == 0 ? MaybeNumber() : evaluation.value_of(each));
        // Bytes of the last root, which is a memory.
        const Term place = terms_.input("place", address_bits_);
        const Number start = inputs.input("place", address_bits_);
        std::vector<std::pair<uint64_t, uint64_t>> contents;
        for (uint32_t at = 0; at < 80; ++at)
        {
            const uint64_t address = add(start, Number(address_bits_, at)).low();
            const Term load =
                terms_.load(roots_.back(), terms_.add(place, terms_.number(address_bits_, at)), 8);
            contents.emplace_back(address, evaluation.value_of(load).low());
        }

        z3::model model(context_);
        for (auto &[name, function] : declared_)
        {
            const Term term = inputs_.at(name);
            z3::func_decl declared = function;
            if (term->bits != 0)
            {
                z3::expr value =
                    make_number(context_, inputs.input(terms_.name_of(term), term->bits));
                model.add_const_interp(declared, value);
                continue;
            }
            z3::expr value =
                z3::const_array(context_.bv_sort(address_bits_), context_.bv_val(0, 8));
            for (const auto &[address, byte] : inputs.bytes[name])
                value = z3::store(value, context_.bv_val(address, address_bits_),
                                  context_.bv_val(unsigned(byte), 8));
            model.add_const_interp(declared, value);
        }
        give_operations(model, operations_, inputs.called);

        size_t count = 0;
        const auto check_value = [&](const z3::expr &value, const z3::expr &wanted)
        {
            const z3::expr found = model.eval(value, true);
            // To write a description of it takes longer than everything else.
            if (z3::eq(found, wanted))
                ++count;
            else
                check(false, found.to_string() + " instead of " + wanted.to_string() + " in\n" +
                                 value.to_string() + "\n" + text_.substr(0, 4000));
        };
        for (size_t at = 0; at < roots_.size(); ++at)
            if (expected[at])
                check_value(read_[at], make_number(context_, *expected[at]));
        for (const auto &[address, byte] : contents)
            check_value(z3::select(read_.back(), context_.bv_val(address, address_bits_)),
                        context_.bv_val(unsigned(byte), 8));
        return count;
    }

    Random random_;
    std::map<std::pair<Op, uint32_t>, size_t> &counts_;
    const uint32_t address_bits_;
    Terms terms_;
    std::vector<Term> roots_;
    std::string text_;
    std::map<std::string, Term> inputs_;
    z3::context context_;
    std::vector<z3::expr> read_;
    std::map<std::string, z3::func_decl> declared_, operations_;
};

void test_names()
{
    const std::pair<const char *, const char *> all[] = {{"a1.0", "a1.0"},
                                                         {"memory@end", "memory@end"},
                                                         {"$x", "$x"},
                                                         {"a b", "|a b|"},
                                                         {"1a", "|1a|"},
                                                         {"", "||"},
                                                         {"@a", "|@a|"},
                                                         {".a", "|.a|"},
                                                         {"a|b\\c", "|a_b_c|"},
                                                         {"f(int)", "|f(int)|"},
                                                         {"\xc3\xa4", "|__|"},
                                                         {"a\nb", "|a_b|"},
                                                         {"std::x<1>", "|std::x<1>|"}};
    for (const auto &[name, symbol] : all)
    {
        check(to_symbol(name) == symbol, "the symbol " + to_symbol(name));
        z3::context context;
        const std::string text =
            "(declare-const " + to_symbol(name) + " Bool)(assert " + to_symbol(name) + ")";
        check(context.parse_string(text.c_str()).size() == 1, "Z3 reads " + to_symbol(name));
    }
}

// What is long, or occurs twice, has a definition, and everything else is where it is used.
void test_definitions()
{
    Terms terms;
    terms.is_plain = true;
    const Term a = terms.input("a", 32), b = terms.input("b", 32);
    const Term sum = terms.add(a, b), twice = terms.multiply(sum, sum);
    Term deep = a;
    for (uint32_t at = 0; at < 30; ++at)
        deep = terms.bit_xor(deep, terms.number(32, at));
    SolverText writer(terms, 64);
    for (Term each : {twice, deep, a})
        writer.count(each);
    std::string definitions;
    check(writer.write(twice, definitions) == "(bvmul t@1 t@1)" &&
              definitions == "(define-fun t@1 () (_ BitVec 32) (bvadd a b))\n",
          "a sum that is used twice: " + definitions);
    definitions.clear();
    writer.write(deep, definitions);
    check(std::count(definitions.begin(), definitions.end(), '\n') >= 2,
          "a term with 30 operations: " + definitions);
    definitions.clear();
    check(writer.write(a, definitions) == "a" && definitions.empty(), "an input");
    bool is_refused = false;
    try
    {
        const Term address = terms.address(64, 0x1000);
        writer.count(address);
        writer.write(address, definitions);
    }
    catch (const std::invalid_argument &)
    {
        is_refused = true;
    }
    check(is_refused, "an address of the database is no term for solvers");
}
} // namespace

int main()
{
    test_names();
    test_definitions();
    std::map<std::pair<Op, uint32_t>, size_t> counts;
    size_t values = 0;
    constexpr uint64_t texts = 500;
    for (uint64_t seed = 0; seed < texts && failures < 5; ++seed)
        try
        {
            values += Texts(seed, counts).run();
        }
        catch (const z3::exception &problem)
        {
            check(false, "text " + std::to_string(seed) + ", Z3: " + problem.msg());
        }
        catch (const std::exception &problem)
        {
            check(false, "text " + std::to_string(seed) + ": " + problem.what());
        }
    std::map<Op, size_t> operations;
    for (const auto &[what, count] : counts)
        ++operations[what.first];
    size_t fewest = operations.empty() ? 0 : std::size(sizes);
    for (const auto &[op, count] : operations)
        // These always have one bit, and only memory has others.
        if (op != Op::equal && op != Op::below && op != Op::less && op != Op::parity)
            fewest = std::min(fewest, count);
    std::printf("%zu texts, %zu values are right, %zu operations with at least %zu sizes\n",
                size_t(texts), values, operations.size(), fewest);
    check(operations.size() >= 29 && fewest >= 7, "too few operations or sizes");
    return failures == 0 ? 0 : 1;
}
