#include "expression.hpp"
#include <algorithm>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
Token plain(std::string text) { return {Token::Kind::plain, std::move(text)}; }

// A distance in the frame.
int64_t signed_of(const Number &value)
{
    return value.bits() == 32 ? int64_t(int32_t(uint32_t(value.low()))) : int64_t(value.low());
}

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

// Whether a number is easier to read with an operator in front of another one: `-8`, `~7`.
bool is_easier(const Number &other, const Number &value)
{
    return 2 * other.to_text().size() <= value.to_text().size();
}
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
        return write_address(term->value, bits, true);
    case Op::input:
        if (term == stack_)
            return write_slot(0, true);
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
        // Of a product with a negative number, the same without the sign.
        std::optional<Number> factor;
        // Another way to write it.
        std::optional<Piece> piece;
    };
    std::vector<Part> parts;
    Number constant(bits);
    std::optional<uint64_t> address;
    bool has_stack = false;
    for (Term operand : term->of)
    {
        const std::optional<Number> factor =
            operand->op == Op::multiply ? t_.find_number(operand->of.back()) : std::nullopt;
        if (const std::optional<Number> value = t_.find_number(operand))
            constant = *value;
        else if (operand->op == Op::address && !address && !has_stack)
            address = operand->value;
        else if (operand == stack_ && !address && !has_stack)
            has_stack = true;
        else if (factor && factor->is_ones() && operand->of.size() == 2)
            parts.push_back({operand->of[0], true, {}, {}});
        else if (factor && is_easier(negate(*factor), *factor))
            parts.push_back({operand, true, negate(*factor), {}});
        else if (const auto bit = find_value_of_bit(operand))
            parts.push_back({operand, bit->second, {}, write_bit(operand->of[0], bit->first)});
        else
            parts.push_back({operand, false, {}, {}});
    }
    if (const std::optional<Path> path = paths_.find(term, 0))
        return write_address_of(*path, bits);
    std::optional<Piece> result;
    if (address || has_stack)
    {
        result = address ? write_address(*address + constant.low(), bits, parts.empty())
                         : write_slot(signed_of(constant), parts.empty());
        constant = Number(bits);
    }
    // `a + 4 * i + 8`.
    const auto rank = [](const Part &part)
    {
        return part.is_negative                              ? 3
               : !part.piece && !is_full(part.term)          ? 2
               : part.piece || part.term->op == Op::multiply ? 1
                                                             : 0;
    };
    std::stable_sort(parts.begin(), parts.end(),
                     [&](const Part &a, const Part &b) { return rank(a) < rank(b); });
    if (!result && !parts.empty() && parts[0].is_negative && !constant.is_zero())
    {
        result = is_easier(negate(constant), constant)
                     ? Piece{{plain("-"), number(negate(constant))}, Level::prefix, 0}
                     : Piece{{number(constant)}, Level::single, 0};
        constant = Number(bits);
    }
    for (const Part &part : parts)
    {
        const bool has_size = result && result->bits == bits;
        const bool is_shorter = has_size && part.term->op == Op::zero_extend;
        const Term shown = is_shorter ? part.term->of[0] : part.term;
        Piece piece = part.piece    ? *part.piece
                      : part.factor ? write_chain(shown->of, "*", Level::product, bits, part.factor)
                                    : write(shown, !has_size);
        // C would count elements here, and not bytes.
        if (const Type *const target = names_.find_type(paths_.find_target(shown));
            target && target->size != 1)
            piece = cast(std::move(piece), shown->bits);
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

std::optional<std::pair<Number, bool>> ExpressionWriter::find_value_of_bit(Term term) const
{
    if (term->op != Op::choose || term->of[0]->op != Op::extract)
        return std::nullopt;
    const std::optional<Number> yes = t_.find_number(term->of[1]), no = t_.find_number(term->of[2]);
    const uint64_t place = term->of[0]->value;
    if (!yes || !no || !no->is_zero() || place >= term->bits)
        return std::nullopt;
    // `x & 8`, or `5 * (x & 1)`.
    Number same(term->bits);
    same.set_bit(uint32_t(place), true);
    const Number negative = negate(*yes);
    if (*yes == same || (place == 0 && !is_easier(negative, *yes)))
        return std::pair(*yes, false);
    if (negative == same || place == 0)
        return std::pair(negative, true);
    return std::nullopt;
}

ExpressionWriter::Piece ExpressionWriter::write_bit(Term bit, const Number &value) const
{
    const Term whole = bit->of[0];
    Number same(value.bits());
    same.set_bit(uint32_t(bit->value), true);
    Piece piece = write(whole, true);
    if (whole->bits != value.bits())
        piece = cast(std::move(piece), value.bits());
    piece = join(std::move(piece), "&", {{number(same)}, Level::single, 0}, Level::bit_and,
                 value.bits());
    return value == same ? piece
                         : join({{number(value)}, Level::single, 0}, "*", std::move(piece),
                                Level::product, value.bits());
}

ExpressionWriter::Piece ExpressionWriter::write_chain(const std::vector<Term> &of,
                                                      const char *operation, Level level,
                                                      uint32_t bits,
                                                      const std::optional<Number> &instead) const
{
    const auto write_number = [&](const Number &value) -> Piece
    {
        const bool is_bits = level == Level::bit_and;
        const Number other = is_bits ? bit_not(value) : negate(value);
        if ((is_bits || level == Level::product) && is_easier(other, value))
            return {{plain(is_bits ? "~" : "-"), number(other)}, Level::prefix, 0};
        return {{number(value)}, Level::single, 0};
    };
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
        const std::optional<Number> value = t_.find_number(operand);
        Piece piece = value && bits > 1 ? write_number(instead ? *instead : *value)
                      : has_size && operand->op == Op::zero_extend ? write(operand->of[0], false)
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

ExpressionWriter::Piece ExpressionWriter::write_item(const Names::Found &found, uint32_t bits,
                                                     bool is_free,
                                                     std::optional<uint64_t> address) const
{
    Piece result{{plain("&"),
                  {address ? Token::Kind::name : Token::Kind::variable, found.item->name, address}},
                 Level::prefix,
                 bits};
    const Type *const type = names_.find_type(found.item->type);
    // As for other pointers.
    if (type && type->size != 1 && (!is_free || found.distance != 0))
        result = cast(std::move(result), bits);
    if (found.distance != 0)
        result = join(std::move(result), "+",
                      {{number(Number(64, found.distance))}, Level::single, 0}, Level::sum, bits);
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_address(uint64_t address, uint32_t bits,
                                                        bool is_free) const
{
    if (const std::optional<Names::Found> found = names_.find(address))
        return write_item(*found, bits, is_free, address);
    return {{plain("&"), {Token::Kind::name, "m_" + to_hexadecimal(address), address}},
            Level::prefix,
            bits};
}

ExpressionWriter::Piece ExpressionWriter::write_slot(int64_t distance, bool is_free) const
{
    if (const std::optional<Names::Found> found = names_.find_slot(distance))
        return write_item(*found, stack_->bits, is_free, std::nullopt);
    return {{plain("&"),
             {Token::Kind::variable,
              distance == 0  ? "return_address"
              : distance < 0 ? "local_" + to_hexadecimal(uint64_t(0) - uint64_t(distance))
                             : "stack_" + to_hexadecimal(uint64_t(distance))}},
            Level::prefix,
            stack_->bits};
}

ExpressionWriter::Piece ExpressionWriter::write_path(const Path &path, uint32_t bits) const
{
    Piece result;
    size_t next = 0;
    if (path.item)
        result.tokens.push_back({path.address ? Token::Kind::name : Token::Kind::variable,
                                 path.item->name, path.address});
    else
    {
        result = write(path.base, true);
        const std::optional<Number> number = t_.find_number(path.steps.at(0).index);
        const bool is_first = number && number->is_zero();
        if (is_first && path.steps.size() == 1)
        {
            result = enclose(std::move(result), Level::prefix);
            result.tokens.insert(result.tokens.begin(), plain("*"));
            result.level = Level::prefix;
            result.bits = bits;
            return result;
        }
        result = enclose(std::move(result), Level::single);
        if (is_first)
        {
            result.tokens.push_back(plain("->"));
            result.tokens.push_back({Token::Kind::field, path.steps[1].field->name});
            next = 2;
        }
    }
    for (; next < path.steps.size(); ++next)
        if (const Path::Step &step = path.steps[next]; step.field)
        {
            result.tokens.push_back(plain("."));
            result.tokens.push_back({Token::Kind::field, step.field->name});
        }
        else
        {
            result.tokens.push_back(plain("["));
            append(result.tokens, write(step.index));
            result.tokens.push_back(plain("]"));
        }
    result.level = Level::single;
    result.bits = bits;
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_address_of(const Path &path, uint32_t bits) const
{
    Piece result = enclose(write_path(path, bits), Level::prefix);
    result.tokens.insert(result.tokens.begin(), plain("&"));
    result.level = Level::prefix;
    return result;
}

std::string ExpressionWriter::type_of(Term variable) const
{
    const uint32_t target = paths_.find_target(variable);
    return target == Type::none ? type_of(variable->bits) + " " : names_.to_text(target) + "*";
}

ExpressionWriter::Piece ExpressionWriter::write_load(Term term) const
{
    const Term address = term->of[1];
    const uint32_t bits = term->bits;
    if (term->of[0] == memory_)
        return write_place(address, bits);
    Piece result = write_numbers(address, bits);
    result.tokens.insert(result.tokens.begin(), plain("."));
    result.tokens.insert(result.tokens.begin(),
                         {Token::Kind::variable, name_variable_(term->of[0])});
    return result;
}

ExpressionWriter::Piece ExpressionWriter::write_place(Term address, uint32_t bits) const
{
    if (bits % 8 == 0)
        if (const std::optional<Path> path = paths_.find(address, bits / 8))
            return write_path(*path, bits);
    return write_numbers(address, bits);
}

ExpressionWriter::Piece ExpressionWriter::write_numbers(Term address, uint32_t bits) const
{
    Piece result{{{Token::Kind::type, type_of(bits)}, plain("[")}, Level::single, bits};
    // Several fields can begin there. The one with this size is meant.
    std::optional<Path> path;
    if (bits % 8 == 0 && paths_.find(address, 0))
        path = paths_.find(address, bits / 8);
    append(result.tokens,
           (path ? write_address_of(*path, address->bits) : write(address, false)).tokens);
    result.tokens.push_back(plain("]"));
    return result;
}

std::vector<Token> ExpressionWriter::write_target(Term target) const
{
    if (const std::optional<uint64_t> address = find_address(target))
    {
        const std::optional<Names::Found> found = names_.find(*address);
        if (found && found->distance == 0)
            return {{Token::Kind::name, found->item->name, address}};
        return {{Token::Kind::name, "f_" + to_hexadecimal(*address), address}};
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
            return signed_of(*distance);
    return std::nullopt;
}
} // namespace chernobog::symbolic
