#include "question.hpp"
#include "symbolic/memory/resolve.hpp"
#include <z3++.h>
#include <set>
#include <stdexcept>
#include <tuple>

namespace chernobog::symbolic
{
namespace
{
// Writes terms for Z3. A term with one bit is a truth value there, and memory is an array of
// bytes.
class Writer
{
  public:
    Writer(z3::context &context, const Terms &terms) : context_(context), terms_(terms) {}

    z3::expr write(Term root)
    {
        // Operands come first, and what was written before is not looked at again.
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            const size_t count = open.size();
            if (written_.count(term) == 0)
                for (Term operand : term->of)
                    if (written_.count(operand) == 0)
                        open.push_back(operand);
            if (open.size() != count)
                continue;
            if (written_.count(term) == 0)
                written_.emplace(term, write_one(term));
            open.pop_back();
        }
        return written_.at(root);
    }

    // As a number, also when it has only one bit.
    z3::expr as_bits(const z3::expr &value) const
    {
        return value.is_bool() ? z3::ite(value, context_.bv_val(1, 1), context_.bv_val(0, 1))
                               : value;
    }

    z3::expr input(const std::string &name, uint32_t bits)
    {
        const std::string symbol = find_symbol("input", name, bits);
        return bits == 1 ? context_.bool_const(symbol.c_str())
                         : context_.bv_const(symbol.c_str(), bits);
    }
    z3::expr memory(const std::string &name, uint32_t address_bits)
    {
        return context_.constant(
            find_symbol("memory", name, address_bits).c_str(),
            context_.array_sort(context_.bv_sort(address_bits), context_.bv_sort(8)));
    }
    // How far the program has moved.
    z3::expr program(uint32_t bits)
    {
        return terms_.is_program_fixed()
                   ? context_.bv_val(0, bits)
                   : context_.bv_const(find_symbol("moved", "program", bits).c_str(), bits);
    }
    z3::expr call(const std::string &name, uint32_t bits, const std::vector<z3::expr> &of)
    {
        z3::sort_vector domain(context_);
        z3::expr_vector operands(context_);
        std::string kind = "named";
        for (const z3::expr &operand : of)
        {
            operands.push_back(as_bits(operand));
            domain.push_back(operands.back().get_sort());
            kind += " " + std::to_string(operands.back().get_sort().bv_size());
        }
        const std::string symbol = find_symbol(kind, name, bits);
        const z3::expr result = of.empty() ? context_.bv_const(symbol.c_str(), bits)
                                           : context_.function(symbol.c_str(), domain,
                                                               context_.bv_sort(bits))(operands);
        return bits == 1 ? result == context_.bv_val(1, 1) : result;
    }
    z3::expr number(const Number &value) const
    {
        if (value.bits() == 1)
            return context_.bool_val(!value.is_zero());
        z3::expr result = context_.bv_val(value.low(), std::min(value.bits(), 64u));
        for (uint32_t from = 64; from < value.bits(); from += 64)
            result = z3::concat(
                context_.bv_val(value.word(from / 64), std::min(value.bits() - from, 64u)), result);
        return result;
    }

  private:
    // The name itself for the first of all things that have it. Z3 takes two things with one
    // symbol for the same one.
    std::string find_symbol(const std::string &kind, const std::string &name, uint32_t bits)
    {
        std::string &symbol = symbols_[{kind, name, bits}];
        if (!symbol.empty())
            return symbol;
        symbol = name;
        for (uint32_t number = 2; !used_.insert(symbol).second; ++number)
            symbol = name + "/" + std::to_string(number);
        return symbol;
    }

    z3::expr zero(uint32_t bits) const { return context_.bv_val(0, bits); }
    z3::expr count(uint32_t bits, uint32_t value) const { return context_.bv_val(value, bits); }

    // All memory of a term has addresses of the same size.
    static uint32_t find_address_bits(Term memory, uint32_t usual)
    {
        while (memory->op == Op::choose)
            memory = memory->of[1];
        return memory->op == Op::store ? memory->of[1]->bits : usual;
    }

    // The memory itself does not tell how long its addresses are, so it is written with its
    // first use.
    z3::expr write_memory(Term term, uint32_t address_bits)
    {
        if (term->op != Op::memory)
            return written_.at(term);
        return memory(terms_.name_of(term), address_bits);
    }

    z3::expr distance_of(Term term, uint32_t bits)
    {
        const z3::expr distance = as_bits(written_.at(term));
        if (term->bits == bits)
            return distance;
        if (term->bits < bits)
            return z3::zext(distance, bits - term->bits);
        return z3::ite(z3::uge(distance, count(term->bits, bits)), count(bits, bits),
                       distance.extract(bits - 1, 0));
    }

    z3::expr write_one(Term term)
    {
        const uint32_t bits = term->bits;
        if (bits == 0)
            return write_state(term);
        const auto of = [&](size_t at) { return written_.at(term->of[at]); };
        const auto bits_of = [&](size_t at) { return as_bits(of(at)); };
        const auto finish = [&](const z3::expr &value)
        { return bits == 1 && value.is_bv() ? value == context_.bv_val(1, 1) : value; };
        const auto fold = [&](auto calculate)
        {
            z3::expr result = bits_of(0);
            for (size_t at = 1; at < term->of.size(); ++at)
                result = calculate(result, bits_of(at));
            return finish(result);
        };
        switch (term->op)
        {
        case Op::number:
            return number(terms_.number_of(term));
        case Op::input:
            return input(terms_.name_of(term), bits);
        case Op::address:
            return program(bits) + context_.bv_val(term->value, bits);
        case Op::named:
        {
            std::vector<z3::expr> operands;
            for (size_t at = 0; at < term->of.size(); ++at)
                operands.push_back(of(at));
            return call(terms_.name_of(term), bits, operands);
        }
        case Op::load:
        {
            const uint32_t address_bits = term->of[1]->bits;
            const z3::expr from = write_memory(term->of[0], address_bits), address = bits_of(1);
            z3::expr result = z3::select(from, address);
            for (uint32_t at = 1; at < bits / 8; ++at)
                result = z3::concat(z3::select(from, address + count(address_bits, at)), result);
            return result;
        }
        case Op::add:
            return fold([](const z3::expr &a, const z3::expr &b) { return a + b; });
        case Op::subtract:
            return finish(bits_of(0) - bits_of(1));
        case Op::multiply:
            return fold([](const z3::expr &a, const z3::expr &b) { return a * b; });
        case Op::divide:
            return finish(
                z3::ite(bits_of(1) == zero(bits), zero(bits), z3::udiv(bits_of(0), bits_of(1))));
        case Op::divide_signed:
            return finish(z3::ite(bits_of(1) == zero(bits), zero(bits), bits_of(0) / bits_of(1)));
        case Op::remainder:
            return finish(z3::urem(bits_of(0), bits_of(1)));
        case Op::remainder_signed:
            return finish(z3::srem(bits_of(0), bits_of(1)));
        case Op::bit_and:
        case Op::bit_or:
        case Op::bit_xor:
            return write_bitwise(term);
        case Op::bit_not:
            return bits == 1 ? !of(0) : ~of(0);
        case Op::negate:
            return finish(-bits_of(0));
        case Op::shift_left:
            return finish(z3::shl(bits_of(0), distance_of(term->of[1], bits)));
        case Op::shift_right:
            return finish(z3::lshr(bits_of(0), distance_of(term->of[1], bits)));
        case Op::shift_right_signed:
            return finish(z3::ashr(bits_of(0), distance_of(term->of[1], bits)));
        case Op::zero_extend:
            return z3::zext(bits_of(0), bits - term->of[0]->bits);
        case Op::sign_extend:
            return z3::sext(bits_of(0), bits - term->of[0]->bits);
        case Op::extract:
            return finish(
                bits_of(0).extract(uint32_t(term->value) + bits - 1, uint32_t(term->value)));
        case Op::join:
            return fold([](const z3::expr &a, const z3::expr &b) { return z3::concat(a, b); });
        case Op::equal:
            return of(0) == of(1);
        case Op::below:
            return z3::ult(bits_of(0), bits_of(1));
        case Op::less:
            return z3::slt(bits_of(0), bits_of(1));
        case Op::choose:
            return z3::ite(of(0), of(1), of(2));
        case Op::parity:
        {
            z3::expr result = bit(of(0), 0);
            for (uint32_t at = 1; at < 8; ++at)
                result = result ^ bit(of(0), at);
            return result == context_.bv_val(0, 1);
        }
        case Op::leading_zeros:
        case Op::trailing_zeros:
        {
            z3::expr result = count(bits, bits);
            for (uint32_t step = 0; step < bits; ++step)
            {
                const uint32_t at = term->op == Op::leading_zeros ? step : bits - 1 - step;
                const uint32_t value = bits - 1 - step;
                result = z3::ite(bit(bits_of(0), at) == context_.bv_val(1, 1), count(bits, value),
                                 result);
            }
            return finish(result);
        }
        case Op::ones:
        {
            z3::expr result = zero(bits);
            for (uint32_t at = 0; at < bits; ++at)
            {
                const z3::expr one = bit(bits_of(0), at);
                result = result + (bits == 1 ? one : z3::zext(one, bits - 1));
            }
            return finish(result);
        }
        default:
            throw std::invalid_argument(std::string("a term cannot be ") + name_of(term->op));
        }
    }

    static z3::expr bit(const z3::expr &value, uint32_t at) { return value.extract(at, at); }

    z3::expr write_bitwise(Term term)
    {
        z3::expr result = written_.at(term->of[0]);
        for (size_t at = 1; at < term->of.size(); ++at)
        {
            const z3::expr &other = written_.at(term->of[at]);
            const bool is_truth = result.is_bool();
            if (term->op == Op::bit_and)
                result = is_truth ? result && other : result & other;
            else if (term->op == Op::bit_or)
                result = is_truth ? result || other : result | other;
            else
                result = is_truth ? result != other : result ^ other;
        }
        return result;
    }

    z3::expr write_state(Term term)
    {
        if (term->op == Op::memory)
            // Only a load or a store knows the right one.
            return memory(terms_.name_of(term), 64);
        if (term->op == Op::choose)
        {
            const uint32_t bits =
                std::max(find_address_bits(term->of[1], 0), find_address_bits(term->of[2], 0));
            const uint32_t used = bits ? bits : 64;
            return z3::ite(written_.at(term->of[0]), write_memory(term->of[1], used),
                           write_memory(term->of[2], used));
        }
        const uint32_t address_bits = term->of[1]->bits;
        z3::expr result = write_memory(term->of[0], address_bits);
        const z3::expr address = written_.at(term->of[1]), value = written_.at(term->of[2]);
        // The first byte is written last, so that it is the one that stays when more bytes are
        // written than there are addresses.
        for (uint32_t at = term->of[2]->bits / 8u; at-- != 0;)
            result = z3::store(result, address + count(address_bits, at),
                               value.extract(at * 8 + 7, at * 8));
        return result;
    }

    z3::context &context_;
    const Terms &terms_;
    std::unordered_map<Term, z3::expr> written_;
    // The kind of a thing, its name and its bits.
    std::map<std::tuple<std::string, std::string, uint32_t>, std::string> symbols_;
    std::set<std::string> used_;
};

// The inputs that Z3 has found.
class Solution : public Environment
{
  public:
    Solution(Writer &writer, const z3::model &model, uint32_t address_bits,
             std::function<Number(const Number &)> distort)
        : writer_(writer), model_(model), address_bits_(address_bits), distort_(std::move(distort))
    {
    }

    Number input(const std::string &name, uint32_t bits) override
    {
        return read(writer_.input(name, bits), bits);
    }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        const Number place(address_bits_, address);
        return uint8_t(
            read(z3::select(writer_.memory(memory, address_bits_), writer_.number(place)), 8)
                .low());
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        std::vector<z3::expr> operands;
        for (const Number &operand : of)
            operands.push_back(writer_.number(operand));
        return read(writer_.call(name, bits, operands), bits);
    }
    uint64_t locate(uint64_t address) override
    {
        const Number moved = read(writer_.program(address_bits_), address_bits_);
        return add(moved, Number(address_bits_, address)).low();
    }

  private:
    Number read(const z3::expr &expression, uint32_t bits)
    {
        const z3::expr value = writer_.as_bits(model_.eval(expression, true));
        Number result(bits);
        for (uint32_t from = 0; from < bits; from += 64)
        {
            const uint32_t last = std::min(from + 64, bits) - 1;
            result.set_word(from / 64,
                            model_.eval(value.extract(last, from), true).get_numeral_uint64());
        }
        return distort_ ? distort_(result) : result;
    }

    Writer &writer_;
    z3::model model_;
    uint32_t address_bits_;
    std::function<Number(const Number &)> distort_;
};
} // namespace

const char *name_of(Answer answer)
{
    switch (answer)
    {
    case Answer::impossible:
        return "impossible";
    case Answer::possible:
        return "possible";
    default:
        return "unknown";
    }
}

struct Question::Data
{
    Data(Terms &known, const Limits &wanted, bool plain)
        : terms(known), limits(wanted), is_plain(plain), solver(make_solver(context)),
          writer(context, known)
    {
    }

    Answer ask(const std::function<Number(const Number &)> &change)
    {
        const z3::check_result result = check();
        // After an interrupt, the context gives no solution.
        if (terms.deadline.is_cancelled())
        {
            reason = "the work was cancelled";
            return Answer::unknown;
        }
        if (result == z3::unsat)
            return Answer::impossible;
        if (result == z3::unknown)
        {
            if (reason.empty())
                reason = solver.reason_unknown();
            return Answer::unknown;
        }
        uint32_t address_bits = 64;
        for (Term term : list_terms(conditions))
            if (term->op == Op::load || term->op == Op::store)
                address_bits = term->of[1]->bits;
            else if (term->op == Op::address)
                address_bits = term->bits;
        solution = std::make_unique<Solution>(writer, solver.get_model(), address_bits, change);
        // Z3 can report a solution that is none, for example when its memory is used up.
        Evaluation evaluation(terms, *solution);
        for (Term condition : conditions)
            if (evaluation.value_of(condition).is_zero())
            {
                solution = nullptr;
                reason = "the solution is wrong";
                return Answer::unknown;
            }
        return Answer::possible;
    }

    z3::check_result check()
    {
        // First of all, so that it cannot miss when somebody cancels the work.
        const Deadline::Interrupt interrupt(terms.deadline, [this] { context.interrupt(); });
        const auto time = terms.deadline.limit(std::chrono::milliseconds(limits.milliseconds));
        // Z3 would take it for no limit.
        if (time.count() == 0)
        {
            reason = "no time is left";
            return z3::unknown;
        }
        z3::params parameters(context);
        parameters.set("rlimit", limits.steps);
        parameters.set("timeout", unsigned(time.count()));
        // Z3 counts the memory of all threads together.
        const uint64_t used = Z3_get_estimated_alloc_size() >> 20;
        parameters.set("max_memory", unsigned(used) + limits.megabytes);
        solver.set(parameters);
        return solver.check();
    }

    // Equations and simple facts first. It is faster for memory, and seldom slower.
    static z3::solver make_solver(z3::context &context)
    {
        z3::params parameters(context);
        parameters.set("elim_and", true);
        return (z3::with(z3::tactic(context, "simplify"), parameters) &
                z3::tactic(context, "solve-eqs") & z3::tactic(context, "smt"))
            .mk_solver();
    }

    // Nobody else tells Z3 which bits of an input are always the same.
    void require_known_bits(Term term)
    {
        if (term->op != Op::input || term->bits == 1 || (term->zeros | term->ones) == 0 ||
            !inputs.insert(term).second)
            return;
        const auto number = [&](uint64_t value) { return context.bv_val(value, term->bits); };
        solver.add((writer.write(term) & number(term->zeros | term->ones)) == number(term->ones));
    }

    Terms &terms;
    Limits limits;
    bool is_plain;
    std::unordered_set<Term> inputs, stores, places;
    z3::context context;
    z3::solver solver;
    Writer writer;
    std::vector<Term> conditions;
    std::unique_ptr<Solution> solution;
    std::string reason;
    // A condition could not be written for Z3.
    bool is_incomplete = false;
};

Question::Question(Terms &terms, const Limits &limits, bool is_plain)
    : data_(std::make_unique<Data>(terms, limits, is_plain))
{
}

Question::~Question() = default;

void Question::require(const std::vector<Term> &conditions)
{
    for (Term condition : conditions)
        if (condition->bits != 1)
            throw std::invalid_argument("a condition has one bit");
    data_->conditions.insert(data_->conditions.end(), conditions.begin(), conditions.end());
    try
    {
        const std::vector<Term> plain =
            data_->is_plain ? conditions : resolve_loads(data_->terms, conditions);
        for (Term each : plain)
            data_->solver.add(data_->writer.write(each));
        for (Term term : list_terms(plain))
        {
            data_->require_known_bits(term);
            if (term->op == Op::store)
                data_->stores.insert(term);
            if (term->op == Op::store || term->op == Op::load)
                data_->places.insert(term->of[1]);
        }
    }
    catch (const z3::exception &error)
    {
        data_->reason = error.msg();
        data_->is_incomplete = true;
    }
}

Answer Question::ask()
{
    data_->solution = nullptr;
    if (data_->is_incomplete)
        return Answer::unknown;
    data_->reason.clear();
    if (data_->stores.size() * data_->places.size() > data_->limits.pairs)
    {
        data_->reason = "too many stores";
        return Answer::unknown;
    }
    try
    {
        return data_->ask(distort);
    }
    catch (const z3::exception &error)
    {
        data_->reason = error.msg();
        data_->solution = nullptr;
        return Answer::unknown;
    }
}

Environment &Question::solution()
{
    if (!data_->solution)
        throw std::logic_error("there is no solution");
    return *data_->solution;
}

const std::string &Question::reason() const { return data_->reason; }

std::string Question::to_text() { return data_->solver.to_smt2(); }

Answer ask_different(Terms &terms, Term a, Term b, const Limits &limits, bool is_plain)
{
    if (a == b)
        return Answer::impossible;
    Question question(terms, limits, is_plain);
    question.require(terms.keep(Op::bit_not, 1, {terms.keep(Op::equal, 1, {a, b})}));
    return question.ask();
}
} // namespace chernobog::symbolic
