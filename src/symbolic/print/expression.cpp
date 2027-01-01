#include "expression.hpp"
#include <algorithm>
#include <cstdio>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
std::string to_hexadecimal(uint64_t value)
{
    char text[24];
    std::snprintf(text, sizeof text, "%llx", static_cast<unsigned long long>(value));
    return text;
}

Token plain(std::string text) { return {Token::Kind::plain, std::move(text)}; }

void append(std::vector<Token> &to, std::vector<Token> more)
{
    to.insert(to.end(), std::make_move_iterator(more.begin()), std::make_move_iterator(more.end()));
}

// Whether it has no size of its own in the text: a number, or a choice between some.
bool is_free(Term term)
{
    return term->op == Op::number ||
           (term->op == Op::choose && is_free(term->of[1]) && is_free(term->of[2]));
}
// Whether the text has the size of the term without a word about it.
bool is_full(Term term) { return !is_free(term) && term->op != Op::zero_extend; }
} // namespace

std::string ExpressionWriter::type_of(uint32_t bits)
{
    return bits == 0 ? "memory" : bits == 1 ? "bool" : "u" + std::to_string(bits);
}

Token ExpressionWriter::number(const Number &value)
{
    return {Token::Kind::number, value.is_short() && value.low() < 1000
                                     ? std::to_string(value.low())
                                     : "0x" + value.to_text()};
}

ExpressionWriter::Piece ExpressionWriter::enclose(Piece piece, Level level, bool is_right)
{
    const auto is_one_of = [](Level one, std::initializer_list<Level> all)
    { return std::find(all.begin(), all.end(), one) != all.end(); };
    // Where C has an order that few people know, brackets help.
    const bool is_truth = is_one_of(piece.level, {Level::equality, Level::comparison});
    const bool is_unclear = piece.level < Level::prefix && (piece.level != level || is_truth) &&
                            is_one_of(level, {Level::bit_or, Level::bit_xor, Level::bit_and,
                                              Level::shift, Level::logical_or, Level::equality}) &&
                            !(piece.level == Level::shift && level == Level::bit_or) &&
                            !(level == Level::logical_or && is_truth) &&
                            !(level == Level::equality && !is_truth);
    if (!is_unclear && (piece.level > level || (piece.level == level && !is_right)))
        return piece;
    piece.tokens.insert(piece.tokens.begin(), plain("("));
    piece.tokens.push_back(plain(")"));
    piece.level = Level::single;
    return piece;
}

ExpressionWriter::Piece ExpressionWriter::join(Piece a, const std::string &operation, Piece b,
                                               Level level, uint32_t bits) const
{
    Piece result = enclose(std::move(a), level);
    result.tokens.push_back(plain(" " + operation + " "));
    append(result.tokens, enclose(std::move(b), level, true).tokens);
    result.level = level;
    result.bits = bits;
    return result;
}

ExpressionWriter::Piece ExpressionWriter::cast(Piece piece, uint32_t bits, char kind) const
{
    Piece result;
    result.tokens.push_back({Token::Kind::type, kind + std::to_string(bits)});
    result.tokens.push_back(plain("("));
    append(result.tokens, std::move(piece.tokens));
    result.tokens.push_back(plain(")"));
    result.bits = bits;
    return result;
}

std::vector<Token> ExpressionWriter::write(Term term) const
{
    // What is missing above it is zero anyway.
    while (term->op == Op::zero_extend)
        term = term->of[0];
    return write(term, false).tokens;
}

std::vector<Token> ExpressionWriter::write_condition(Term term, bool is_inverted) const
{
    return write_truth(term, is_inverted).tokens;
}

ExpressionWriter::Piece ExpressionWriter::write(Term term, bool is_exact) const
{
    Piece piece = write_plain(term);
    return is_exact && piece.bits == 0 ? cast(std::move(piece), term->bits) : piece;
}

ExpressionWriter::Piece ExpressionWriter::write_plain(Term term) const
{
    const uint32_t bits = term->bits;
    if (bits == 1)
        return write_truth(term, false);
    const auto binary = [&](const char *operation, Level level, bool is_signed = false)
    {
        // At least one operand has to show the size.
        const bool can_be_short = !is_signed && (is_full(term->of[0]) || is_full(term->of[1]));
        const auto part = [&](Term operand)
        {
            return can_be_short && operand->op == Op::zero_extend
                       ? write(operand->of[0], false)
                       : write(operand, !can_be_short && operand->op != Op::number);
        };
        return join(part(term->of[0]), operation, part(term->of[1]), level, bits);
    };
    switch (term->op)
    {
    case Op::number:
        return {{number(t_.number_of(term))}, Level::single, 0};
    case Op::address:
        return write_address(term->value, bits);
    case Op::input:
        if (term == stack_)
            return write_slot(0);
        return {{{Token::Kind::variable, name_variable_(term)}}, Level::single, bits};
    case Op::load:
        return write_load(term);
    case Op::add:
        return write_sum(term);
    case Op::multiply:
    {
        std::vector<Term> of = term->of;
        const std::optional<Number> factor = t_.find_number(of.back());
        if (factor && factor->is_ones() && of.size() > 1)
        {
            of.pop_back();
            Piece rest =
                of.size() == 1 ? write(of[0], true) : write_chain(of, "*", Level::product, bits);
            rest = enclose(std::move(rest), Level::prefix);
            rest.tokens.insert(rest.tokens.begin(), plain("-"));
            rest.level = Level::prefix;
            return rest;
        }
        return write_chain(of, "*", Level::product, bits);
    }
    case Op::bit_and:
        return write_chain(term->of, "&", Level::bit_and, bits);
    case Op::bit_or:
        return write_chain(term->of, "|", Level::bit_or, bits);
    case Op::bit_xor:
        return write_chain(term->of, "^", Level::bit_xor, bits);
    case Op::bit_not:
    {
        Piece piece = enclose(write(term->of[0], true), Level::prefix);
        piece.tokens.insert(piece.tokens.begin(), plain("~"));
        piece.level = Level::prefix;
        return piece;
    }
    case Op::divide:
        return binary("/", Level::product);
    case Op::remainder:
        return binary("%", Level::product);
    case Op::divide_signed:
        return binary("/s", Level::product, true);
    case Op::remainder_signed:
        return binary("%s", Level::product, true);
    case Op::shift_left:
    case Op::shift_right:
    case Op::shift_right_signed:
    {
        Term distance = term->of[1];
        while (distance->op == Op::zero_extend)
            distance = distance->of[0];
        return join(write(term->of[0], true),
                    term->op == Op::shift_left    ? "<<"
                    : term->op == Op::shift_right ? ">>"
                                                  : ">>s",
                    write(distance, distance->op != Op::number), Level::shift, bits);
    }
    case Op::zero_extend:
        return cast(write(term->of[0], false), bits);
    case Op::sign_extend:
        return cast(write(term->of[0], true), bits, 's');
    case Op::extract:
    {
        Piece whole = write(term->of[0], true);
        if (term->value != 0)
            whole =
                join(std::move(whole), ">>", {{number(Number(64, term->value))}, Level::single, 0},
                     Level::shift, term->of[0]->bits);
        return cast(std::move(whole), bits);
    }
    case Op::join:
        return write_call("join", term->of, bits);
    case Op::choose:
    {
        const Term yes = term->of[1], no = term->of[2];
        const bool has_size = is_full(yes) || is_full(no);
        const auto part = [&](Term operand, bool is_first)
        {
            return has_size && operand->op == Op::zero_extend
                       ? write(operand->of[0], false)
                       : write(operand, !has_size && is_first && !is_free(term));
        };
        Piece result = enclose(write_truth(term->of[0], false), Level::logical_or);
        result.tokens.push_back(plain(" ? "));
        append(result.tokens, enclose(part(yes, true), Level::choice, true).tokens);
        result.tokens.push_back(plain(" : "));
        append(result.tokens, part(no, false).tokens);
        result.level = Level::choice;
        result.bits = is_free(term) ? 0 : bits;
        return result;
    }
    case Op::leading_zeros:
        return write_call("clz", term->of, bits);
    case Op::trailing_zeros:
        return write_call("ctz", term->of, bits);
    case Op::ones:
        return write_call("popcount", term->of, bits);
    case Op::named:
        return write_named(term);
    default:
        return write_call(name_of(term->op), term->of, bits);
    }
}

// A sum with a minus for what is negative. What shows the size comes first.
ExpressionWriter::Piece ExpressionWriter::write_sum(Term term) const
{
    const uint32_t bits = term->bits;
    struct Part
    {
        Term term = nullptr;
        bool is_negative = false;
    };
    std::vector<Part> parts;
    Number constant(bits);
    std::optional<uint64_t> address;
    bool has_stack = false;
    for (Term operand : term->of)
    {
        const std::optional<Number> factor = operand->op == Op::multiply && operand->of.size() == 2
                                                 ? t_.find_number(operand->of.back())
                                                 : std::nullopt;
        if (const std::optional<Number> value = t_.find_number(operand))
            constant = *value;
        else if (operand->op == Op::address && !address && !has_stack)
            address = operand->value;
        else if (operand == stack_ && !address && !has_stack)
            has_stack = true;
        else if (factor && factor->is_ones())
            parts.push_back({operand->of[0], true});
        else
            parts.push_back({operand, false});
    }
    std::optional<Piece> result;
    if (address || has_stack)
    {
        result = address ? write_address(*address + constant.low(), bits)
                         : write_slot(int64_t(constant.low()));
        constant = Number(bits);
    }
    // `a + 4 * i + 8`.
    const auto rank = [](const Part &part)
    {
        return part.is_negative                ? 3
               : !is_full(part.term)           ? 2
               : part.term->op == Op::multiply ? 1
                                               : 0;
    };
    std::stable_sort(parts.begin(), parts.end(),
                     [&](const Part &a, const Part &b) { return rank(a) < rank(b); });
    if (!result && !parts.empty() && parts[0].is_negative && !constant.is_zero())
    {
        result = Piece{{number(constant)}, Level::single, 0};
        constant = Number(bits);
    }
    for (const Part &part : parts)
    {
        const bool has_size = result && result->bits == bits;
        Piece piece = has_size && part.term->op == Op::zero_extend ? write(part.term->of[0], false)
                                                                   : write(part.term, !has_size);
        if (result)
            result = join(std::move(*result), part.is_negative ? "-" : "+", std::move(piece),
                          Level::sum, bits);
        else if (part.is_negative)
        {
            result = enclose(std::move(piece), Level::prefix);
            result->tokens.insert(result->tokens.begin(), plain("-"));
            result->level = Level::prefix;
            result->bits = bits;
        }
        else
            result = std::move(piece);
    }
    if (!constant.is_zero())
    {
        const bool is_negative = constant.is_negative();
        result = join(std::move(*result), is_negative ? "-" : "+",
                      {{number(is_negative ? negate(constant) : constant)}, Level::single, 0},
                      Level::sum, bits);
    }
    return *result;
}

ExpressionWriter::Piece ExpressionWriter::write_chain(const std::vector<Term> &of,
                                                      const char *operation, Level level,
                                                      uint32_t bits) const
{
    std::vector<Term> sorted = of;
    std::stable_sort(sorted.begin(), sorted.end(),
                     [](Term a, Term b) { return is_full(a) && !is_full(b); });
    // `4 * x` and `x & 4`.
    const bool is_product = level == Level::product;
    if (is_product && t_.find_number(sorted.back()))
        std::rotate(sorted.begin(), sorted.end() - 1, sorted.end());
    std::optional<Piece> result;
    for (Term operand : sorted)
    {
        const bool has_size = result && result->bits == bits;
        Piece piece = has_size && operand->op == Op::zero_extend ? write(operand->of[0], false)
                                                                 : write(operand, false);
        if (!has_size && piece.bits != bits && operand->op != Op::number)
            piece = write(operand, true);
        const uint32_t size = has_size || piece.bits == bits ? bits : 0;
        result = result ? join(std::move(*result), operation, std::move(piece), level, size)
                        : std::move(piece);
    }
    return *result;
}

ExpressionWriter::Piece ExpressionWriter::write_call(const std::string &name,
                                                     const std::vector<Term> &of,
                                                     uint32_t bits) const
{
    Piece result;
    result.tokens.push_back({Token::Kind::name, name});
    result.tokens.push_back(plain("("));
    for (size_t at = 0; at < of.size(); ++at)
    {
        if (at != 0)
            result.tokens.push_back(plain(", "));
        append(result.tokens, write(of[at], true).tokens);
    }
    result.tokens.push_back(plain(")"));
    result.bits = bits;
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_named(Term term) const
{
    Piece result = write_call(t_.name_of(term), term->of, term->bits);
    result.tokens.insert(result.tokens.begin() + 1, plain("<" + std::to_string(term->bits) + ">"));
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_truth(Term term, bool is_inverted) const
{
    const auto invert = [&](Piece piece)
    {
        if (!is_inverted)
            return piece;
        piece = enclose(std::move(piece), Level::prefix);
        piece.tokens.insert(piece.tokens.begin(), plain("!"));
        piece.level = Level::prefix;
        return piece;
    };
    switch (term->op)
    {
    case Op::number:
        return {{{Token::Kind::keyword, (term->value != 0) != is_inverted ? "true" : "false"}},
                Level::single,
                1};
    case Op::bit_not:
        return write_truth(term->of[0], !is_inverted);
    case Op::equal:
    case Op::below:
    case Op::less:
        return write_comparison(term, is_inverted);
    case Op::bit_and:
    case Op::bit_or:
    {
        const bool is_and = (term->op == Op::bit_and) != is_inverted;
        std::optional<Piece> result;
        for (Term operand : term->of)
        {
            Piece piece = write_truth(operand, is_inverted);
            result = result ? join(std::move(*result), is_and ? "&&" : "||", std::move(piece),
                                   is_and ? Level::logical_and : Level::logical_or, 1)
                            : std::move(piece);
        }
        return *result;
    }
    case Op::bit_xor:
    {
        // Each one after the first turns the meaning around.
        std::optional<Piece> result;
        for (size_t at = 0; at < term->of.size(); ++at)
        {
            Piece piece = write_truth(term->of[at], false);
            const bool is_last = at + 1 == term->of.size();
            result = result ? join(std::move(*result),
                                   is_last && is_inverted ? "==" : "!=", std::move(piece),
                                   Level::equality, 1)
                            : std::move(piece);
        }
        return *result;
    }
    case Op::choose:
    {
        Piece result = enclose(write_truth(term->of[0], false), Level::logical_or);
        result.tokens.push_back(plain(" ? "));
        append(result.tokens,
               enclose(write_truth(term->of[1], is_inverted), Level::choice, true).tokens);
        result.tokens.push_back(plain(" : "));
        append(result.tokens, write_truth(term->of[2], is_inverted).tokens);
        result.level = Level::choice;
        result.bits = 1;
        return result;
    }
    case Op::extract:
    {
        // One bit of something.
        Piece whole = write(term->of[0], true);
        Number mask(term->of[0]->bits);
        mask.set_bit(uint32_t(term->value), true);
        Piece bit = join(std::move(whole), "&", {{number(mask)}, Level::single, 0}, Level::bit_and,
                         term->of[0]->bits);
        return join(std::move(bit),
                    is_inverted ? "==" : "!=", {{number(Number(1))}, Level::single, 0},
                    Level::equality, 1);
    }
    case Op::input:
        return invert({{{Token::Kind::variable, name_variable_(term)}}, Level::single, 1});
    case Op::load:
        return invert(write_load(term));
    case Op::parity:
        return invert(write_call("parity", term->of, 1));
    case Op::named:
        return invert(write_named(term));
    default:
        return invert(write_call(name_of(term->op), term->of, 1));
    }
}

ExpressionWriter::Piece ExpressionWriter::write_comparison(Term term, bool is_inverted) const
{
    Term left = term->of[0], right = term->of[1];
    const bool is_signed = term->op == Op::less;
    std::string operation;
    if (term->op == Op::equal)
        operation = is_inverted ? "!=" : "==";
    else
    {
        // Numbers are on the right side.
        const bool is_turned = is_free(left) && !is_free(right);
        if (is_turned)
            std::swap(left, right);
        operation = is_turned ? (is_inverted ? "<=" : ">") : (is_inverted ? ">=" : "<");
        if (is_signed)
            operation += 's';
    }
    const Level level = term->op == Op::equal ? Level::equality : Level::comparison;
    const bool can_be_short = !is_signed && (is_full(left) || is_full(right));
    const auto part = [&](Term operand) -> Piece
    {
        if (const std::optional<Number> value = t_.find_number(operand))
        {
            if (!is_signed || !value->is_negative())
                return {{number(*value)}, Level::single, 0};
            Piece piece{{number(negate(*value))}, Level::prefix, 0};
            piece.tokens.insert(piece.tokens.begin(), plain("-"));
            return piece;
        }
        return can_be_short && operand->op == Op::zero_extend ? write(operand->of[0], false)
                                                              : write(operand, !can_be_short);
    };
    Piece a = part(left), b = part(right);
    return join(std::move(a), operation, std::move(b), level, 1);
}

ExpressionWriter::Piece ExpressionWriter::write_address(uint64_t address, uint32_t bits) const
{
    const std::optional<Names::Item> item = names_.find(address);
    Piece result;
    result.tokens.push_back(plain("&"));
    result.tokens.push_back(
        {Token::Kind::name, item ? item->name : "m_" + to_hexadecimal(address)});
    result.level = Level::prefix;
    result.bits = bits;
    if (item && item->distance != 0)
        result = join(std::move(result), "+",
                      {{number(Number(64, item->distance))}, Level::single, 0}, Level::sum, bits);
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_slot(int64_t distance) const
{
    const std::optional<Names::Item> item = names_.find_slot(distance);
    Piece result;
    result.tokens.push_back(plain("&"));
    result.tokens.push_back(
        {Token::Kind::variable, item            ? item->name
                                : distance == 0 ? "return_address"
                                : distance < 0
                                    ? "local_" + to_hexadecimal(uint64_t(0) - uint64_t(distance))
                                    : "stack_" + to_hexadecimal(uint64_t(distance))});
    result.level = Level::prefix;
    result.bits = stack_->bits;
    if (item && item->distance != 0)
        result =
            join(std::move(result), "+", {{number(Number(64, item->distance))}, Level::single, 0},
                 Level::sum, stack_->bits);
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_load(Term term) const
{
    Piece result{write_place(term->of[1], term->bits), Level::single, term->bits};
    if (term->of[0] != memory_)
    {
        result.tokens.insert(result.tokens.begin(), plain("."));
        result.tokens.insert(result.tokens.begin(),
                             {Token::Kind::variable, name_variable_(term->of[0])});
    }
    return result;
}

std::vector<Token> ExpressionWriter::write_place(Term address, uint32_t bits) const
{
    std::optional<Names::Item> item;
    if (const std::optional<uint64_t> found = find_address(address))
        item = names_.find(*found);
    else if (const std::optional<int64_t> distance = find_distance(address))
        item = names_.find_slot(*distance);
    if (item && item->distance == 0 && item->size * 8 == bits)
        return {{Token::Kind::variable, item->name}};
    std::vector<Token> tokens{{Token::Kind::type, type_of(bits)}, plain("[")};
    append(tokens, write(address, false).tokens);
    tokens.push_back(plain("]"));
    return tokens;
}

std::vector<Token> ExpressionWriter::write_target(Term target) const
{
    if (const std::optional<uint64_t> address = find_address(target))
    {
        const std::optional<Names::Item> item = names_.find(*address);
        if (item && item->distance == 0)
            return {{Token::Kind::name, item->name}};
        return {{Token::Kind::name, "f_" + to_hexadecimal(*address)}};
    }
    std::vector<Token> tokens{plain("(*")};
    append(tokens, enclose(write(target, false), Level::prefix).tokens);
    tokens.push_back(plain(")"));
    return tokens;
}

std::optional<uint64_t> ExpressionWriter::find_address(Term term) const
{
    if (term->op == Op::address)
        return term->value;
    if (term->op == Op::add && term->of.size() == 2 && term->of[0]->op == Op::address)
        if (const std::optional<Number> distance = t_.find_number(term->of[1]))
            return (term->of[0]->value + distance->low()) & mask_of(term->bits);
    return std::nullopt;
}

std::optional<int64_t> ExpressionWriter::find_distance(Term term) const
{
    if (term == stack_)
        return 0;
    if (term->op == Op::add && term->of.size() == 2 && term->of[0] == stack_)
        if (const std::optional<Number> distance = t_.find_number(term->of[1]))
            return term->bits == 32 ? int64_t(int32_t(uint32_t(distance->low())))
                                    : int64_t(distance->low());
    return std::nullopt;
}
} // namespace chernobog::symbolic
