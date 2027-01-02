#include "solver_text.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <stdexcept>

namespace chernobog::symbolic
{
std::string write_number(const Number &value)
{
    const uint32_t bits = value.bits(), step = bits % 4 == 0 ? 4 : 1;
    std::string text = step == 4 ? "#x" : "#b";
    for (uint32_t from = bits; from != 0;)
    {
        from -= step;
        text += "0123456789abcdef"[extract(value, from, step).low()];
    }
    return text;
}

namespace
{
std::string write_number(uint32_t bits, uint64_t value)
{
    return write_number(Number(bits, value));
}

std::string extract_bits(const std::string &value, uint32_t from, uint32_t bits)
{
    return "((_ extract " + std::to_string(from + bits - 1) + " " + std::to_string(from) + ") " +
           value + ")";
}
std::string call(const std::string &function, const std::string &a, const std::string &b)
{
    return "(" + function + " " + a + " " + b + ")";
}
std::string choose(const std::string &condition, const std::string &yes, const std::string &no)
{
    return "(ite " + condition + " " + yes + " " + no + ")";
}
std::string vector_of(uint32_t bits) { return "(_ BitVec " + std::to_string(bits) + ")"; }
// `x + value` with an address.
std::string move(const std::string &address, uint32_t bits, uint32_t value)
{
    return value == 0 ? address : call("bvadd", address, write_number(bits, value));
}
} // namespace

std::string to_symbol(const std::string &name)
{
    const auto is_simple = [](char one)
    {
        return std::isalnum(static_cast<unsigned char>(one)) ||
               (one != 0 && std::strchr("~!@$%^&*_-+=<>.?/", one));
    };
    if (!name.empty() && !std::isdigit(static_cast<unsigned char>(name[0])) && name[0] != '@' &&
        name[0] != '.' && std::all_of(name.begin(), name.end(), is_simple))
        return name;
    std::string result = "|";
    for (char one : name)
        result +=
            one == '|' || one == '\\' || !std::isprint(static_cast<unsigned char>(one)) ? '_' : one;
    return result + "|";
}

void SolverText::count(Term root)
{
    std::vector<Term> open{root};
    while (!open.empty())
    {
        const Term term = open.back();
        open.pop_back();
        if (++uses_[term] == 1)
            open.insert(open.end(), term->of.begin(), term->of.end());
    }
}

std::string SolverText::write(Term root, std::string &definitions)
{
    std::vector<Term> open{root};
    while (!open.empty())
    {
        const Term term = open.back();
        const size_t count = open.size();
        if (written_.count(term) == 0)
            for (Term each : term->of)
                if (written_.count(each) == 0)
                    open.push_back(each);
        if (open.size() != count)
            continue;
        open.pop_back();
        if (written_.count(term) != 0)
            continue;
        Written written{write_one(term), 0};
        for (Term each : term->of)
            written.depth = std::max(written.depth, written_.at(each).depth + 1);
        if (!term->of.empty() && (uses_.at(term) > 1 || written.depth > most_depth ||
                                  written.text.size() > most_letters))
        {
            const std::string name = "t@" + std::to_string(++named_);
            definitions +=
                "(define-fun " + name + " () " + sort_of(term->bits) + " " + written.text + ")\n";
            written = {name, 0};
        }
        written_.emplace(term, std::move(written));
    }
    return written_.at(root).text;
}

std::string SolverText::sort_of(uint32_t bits) const
{
    return bits == 0 ? "Memory" : bits == 1 ? "Bool" : vector_of(bits);
}

std::string SolverText::functions() const
{
    std::string text =
        "(define-sort Memory () (Array " + vector_of(address_bits_) + " " + vector_of(8) + "))\n";
    for (const auto &[name, definition] : functions_)
        text += definition;
    return text;
}

std::string SolverText::use(const std::string &name, const std::string &parameters,
                            const std::string &sort, const std::string &body)
{
    functions_.emplace(name, "(define-fun " + name + " (" + parameters + ") " + sort + " " + body +
                                 ")\n");
    return name;
}

std::string SolverText::bits_of(Term term) const
{
    const std::string &text = written_.at(term).text;
    return term->bits == 1 ? choose(text, "#b1", "#b0") : text;
}

std::string SolverText::fold(const char *operation, Term term) const
{
    std::string text = bits_of(term->of[0]);
    for (size_t at = 1; at < term->of.size(); ++at)
        text = call(operation, text, bits_of(term->of[at]));
    return text;
}

std::string SolverText::write_one(Term term)
{
    const uint32_t bits = term->bits;
    const auto of = [&](size_t at) -> const std::string &
    { return written_.at(term->of[at]).text; };
    const auto finish = [&](std::string value)
    { return bits == 1 ? call("=", value, "#b1") : value; };
    const auto both = [&](const std::string &function)
    { return call(function, bits_of(term->of[0]), bits_of(term->of[1])); };
    const auto shift = [&](const char *operation)
    { return finish(call(operation, bits_of(term->of[0]), distance_of(term->of[1], bits))); };
    const auto one = [&](const std::string &function)
    { return "(" + function + " " + bits_of(term->of[0]) + ")"; };
    switch (term->op)
    {
    case Op::number:
        if (bits == 1)
            return terms_.number_of(term).is_zero() ? "false" : "true";
        return write_number(terms_.number_of(term));
    case Op::input:
    case Op::memory:
        return terms_.name_of(term);
    case Op::named:
        return write_named(term);
    case Op::load:
        return finish(call(load(bits), of(0), of(1)));
    case Op::store:
        return "(" + store(term->of[2]->bits) + " " + of(0) + " " + of(1) + " " + of(2) + ")";
    case Op::add:
        return finish(fold("bvadd", term));
    case Op::subtract:
        return finish(both("bvsub"));
    case Op::multiply:
        return finish(fold("bvmul", term));
    case Op::divide:
        return finish(both(divide("divide", "bvudiv", bits)));
    case Op::divide_signed:
        return finish(both(divide("divide_signed", "bvsdiv", bits)));
    case Op::remainder:
        return finish(both("bvurem"));
    case Op::remainder_signed:
        return finish(both("bvsrem"));
    case Op::bit_and:
    case Op::bit_or:
    case Op::bit_xor:
        return write_bitwise(term);
    case Op::bit_not:
        return (bits == 1 ? "(not " : "(bvnot ") + of(0) + ")";
    case Op::negate:
        return finish(one("bvneg"));
    case Op::shift_left:
        return shift("bvshl");
    case Op::shift_right:
        return shift("bvlshr");
    case Op::shift_right_signed:
        return shift("bvashr");
    case Op::zero_extend:
        return one("(_ zero_extend " + std::to_string(bits - term->of[0]->bits) + ")");
    case Op::sign_extend:
        return one("(_ sign_extend " + std::to_string(bits - term->of[0]->bits) + ")");
    case Op::extract:
        return finish(extract_bits(bits_of(term->of[0]), uint32_t(term->value), bits));
    case Op::join:
        return fold("concat", term);
    case Op::equal:
        return call("=", of(0), of(1));
    case Op::below:
        return both("bvult");
    case Op::less:
        return both("bvslt");
    case Op::choose:
        return choose(of(0), of(1), of(2));
    case Op::parity:
        return one(parity(term->of[0]->bits));
    case Op::leading_zeros:
    case Op::trailing_zeros:
        return finish(one(count_zeros(term->op == Op::leading_zeros, bits)));
    case Op::ones:
        return finish(one(count_ones(bits)));
    default:
        throw std::invalid_argument(std::string("a term cannot be ") + name_of(term->op));
    }
}

std::string SolverText::write_bitwise(Term term) const
{
    const bool is_truth = term->bits == 1;
    const char *const operation = term->op == Op::bit_and  ? is_truth ? "and" : "bvand"
                                  : term->op == Op::bit_or ? is_truth ? "or" : "bvor"
                                  : is_truth               ? "xor"
                                                           : "bvxor";
    std::string text = written_.at(term->of[0]).text;
    if (!is_truth)
    {
        for (size_t at = 1; at < term->of.size(); ++at)
            text = call(operation, text, written_.at(term->of[at]).text);
        return text;
    }
    // Those of truth values can have any number of operands.
    for (size_t at = 1; at < term->of.size(); ++at)
        text += " " + written_.at(term->of[at]).text;
    return "(" + std::string(operation) + " " + text + ")";
}

std::string SolverText::write_named(Term term)
{
    std::vector<uint32_t> sizes;
    std::string text, sorts;
    for (Term each : term->of)
    {
        sizes.push_back(each->bits);
        text += " " + written_.at(each).text;
        sorts += (sorts.empty() ? "" : " ") + sort_of(each->bits);
    }
    const std::string &name = terms_.name_of(term);
    std::string &symbol = operations_[{name, sizes, term->bits}];
    if (symbol.empty())
    {
        symbol = to_symbol(name + "@" + std::to_string(operations_.size()));
        functions_.emplace(symbol, "(declare-fun " + symbol + " (" + sorts + ") " +
                                       sort_of(term->bits) + ")\n");
    }
    return term->of.empty() ? symbol : "(" + symbol + text + ")";
}

std::string SolverText::distance_of(Term term, uint32_t bits)
{
    const std::string distance = bits_of(term);
    if (term->bits == bits)
        return distance;
    if (term->bits < bits)
        return "((_ zero_extend " + std::to_string(bits - term->bits) + ") " + distance + ")";
    const uint32_t size = term->bits;
    return "(" +
           use("distance@" + std::to_string(size) + "." + std::to_string(bits),
               "(n " + vector_of(size) + ")", vector_of(bits),
               choose(call("bvuge", "n", write_number(size, bits)), write_number(bits, bits),
                      extract_bits("n", 0, bits))) +
           " " + distance + ")";
}

// Functions that standard SMT-LIB does not have, or that are long.

std::string SolverText::load(uint32_t bits)
{
    std::string body = call("select", "m", "a");
    for (uint32_t at = 1; at < bits / 8; ++at)
        body = call("concat", call("select", "m", move("a", address_bits_, at)), body);
    return use("load@" + std::to_string(bits), "(m Memory) (a " + vector_of(address_bits_) + ")",
               vector_of(bits), body);
}

// The first byte is written last, so that it is the one that stays when more bytes are written than
// there are addresses.
std::string SolverText::store(uint32_t bits)
{
    std::string body = "m";
    for (uint32_t at = bits / 8; at-- != 0;)
        body = "(store " + body + " " + move("a", address_bits_, at) + " " +
               (bits == 8 ? "v" : extract_bits("v", at * 8, 8)) + ")";
    return use("store@" + std::to_string(bits),
               "(m Memory) (a " + vector_of(address_bits_) + ") (v " + vector_of(bits) + ")",
               "Memory", body);
}

std::string SolverText::divide(const char *name, const char *operation, uint32_t bits)
{
    const std::string zero = write_number(bits, 0), size = vector_of(bits);
    return use(std::string(name) + "@" + std::to_string(bits), "(a " + size + ") (b " + size + ")",
               size, choose(call("=", "b", zero), zero, call(operation, "a", "b")));
}

std::string SolverText::count_zeros(bool is_leading, uint32_t bits)
{
    std::string body = write_number(bits, bits);
    for (uint32_t step = 0; step < bits; ++step)
    {
        const uint32_t value = bits - 1 - step;
        body = choose(call("=", extract_bits("n", is_leading ? step : value, 1), "#b1"),
                      write_number(bits, value), body);
    }
    return use((is_leading ? "leading_zeros@" : "trailing_zeros@") + std::to_string(bits),
               "(n " + vector_of(bits) + ")", vector_of(bits), body);
}

std::string SolverText::count_ones(uint32_t bits)
{
    std::string body = write_number(bits, 0);
    for (uint32_t at = 0; at < bits; ++at)
        body = call("bvadd", body,
                    "((_ zero_extend " + std::to_string(bits - 1) + ") " +
                        extract_bits("n", at, 1) + ")");
    return use("ones@" + std::to_string(bits), "(n " + vector_of(bits) + ")", vector_of(bits),
               body);
}

// Of the lowest 8 bits. It holds when an even number of them is 1.
std::string SolverText::parity(uint32_t bits)
{
    std::string body = extract_bits("n", 0, 1);
    for (uint32_t at = 1; at < 8; ++at)
        body = call("bvxor", body, extract_bits("n", at, 1));
    return use("parity@" + std::to_string(bits), "(n " + vector_of(bits) + ")", "Bool",
               call("=", body, "#b0"));
}
} // namespace chernobog::symbolic
