#include "writer.hpp"
#include "expression.hpp"
#include "structure.hpp"
#include <algorithm>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
Token plain(std::string text) { return {Token::Kind::plain, std::move(text)}; }
Token keyword(std::string text) { return {Token::Kind::keyword, std::move(text)}; }

class TextWriter
{
  public:
    TextWriter(const Code &code, Outline &outline, const Signature &signature, const Names &names)
        : code_(code), outline_(outline), signature_(signature), names_(names), t_(*outline.terms),
          expressions_(outline, names, [this](Term term) { return name_of(term); })
    {
        for (const Outline::Variable &variable : outline.variables)
            variables_.emplace(variable.term, &variable);
        for (const Signature::Parameter &parameter : signature.parameters)
            used_names_.insert(parameter.name);
    }

    Text run()
    {
        std::vector<std::vector<NodeWay>> ways(outline_.nodes.size());
        for (size_t node = 0; node < ways.size(); ++node)
            for (uint32_t at = 0; at < outline_.nodes[node].ways.size(); ++at)
                ways[node].push_back({at, outline_.nodes[node].ways[at].target});
        structure_ = make_structure(ways);
        find_counters(structure_.shapes);
        write_list(structure_.shapes, 0, 1);
        std::vector<Line> body = std::move(lines_);
        lines_.clear();
        write_header();
        lines_.insert(lines_.end(), std::make_move_iterator(body.begin()),
                      std::make_move_iterator(body.end()));
        add(0, {plain("}")});
        result_.lines = std::move(lines_);
        result_.jumps = structure_.named.size();
        for (const auto &[term, name] : given_names_)
            result_.variables.emplace(name, term);
        return std::move(result_);
    }

  private:
    Line &add(uint32_t indent, std::vector<Token> tokens,
              std::optional<uint64_t> address = std::nullopt)
    {
        Line &line = lines_.emplace_back();
        line.indent = indent;
        line.tokens = std::move(tokens);
        line.address = address;
        return line;
    }
    static void append(std::vector<Token> &to, std::vector<Token> more)
    {
        to.insert(to.end(), std::make_move_iterator(more.begin()),
                  std::make_move_iterator(more.end()));
    }

    // Names.

    std::string name_of(Term term)
    {
        if (const auto found = given_names_.find(term); found != given_names_.end())
            return found->second;
        const auto found = variables_.find(term);
        const Outline::Variable *const variable =
            found == variables_.end() ? nullptr : found->second;
        std::string name = variable ? choose_name(*variable) : t_.name_of(term);
        if (!variable || variable->kind != Outline::Variable::Kind::parameter)
        {
            const std::string first = name;
            for (uint32_t count = 2; !used_names_.insert(name).second; ++count)
                name = first + "_" + std::to_string(count);
            declared_.push_back(term);
        }
        else
            parameters_.push_back(term);
        given_names_[term] = name;
        return name;
    }

    std::string choose_name(const Outline::Variable &variable)
    {
        if (variable.kind == Outline::Variable::Kind::parameter)
        {
            for (const Signature::Parameter &each : signature_.parameters)
                if (is_same(each, variable))
                    return each.name;
            return variable.name;
        }
        if (variable.term->bits == 0)
            return "older";
        if (variable.kind == Outline::Variable::Kind::rounds)
            for (const char *each : {"i", "j", "k", "l", "m", "n"})
                if (used_names_.count(each) == 0)
                    return each;
        if (variable.slot)
            if (const std::optional<Names::Item> found = names_.find_slot(*variable.slot);
                found && found->distance == 0)
                return found->name;
        return "v" + std::to_string(++count_);
    }
    static bool is_same(const Signature::Parameter &parameter, const Outline::Variable &variable)
    {
        return parameter.place ? variable.place && parameter.place->contains(*variable.place)
                               : variable.slot && uint64_t(*variable.slot) == parameter.distance;
    }

    void write_header()
    {
        std::vector<Token> tokens;
        const auto add_type = [&](uint32_t bits)
        { tokens.push_back({Token::Kind::type, ExpressionWriter::type_of(bits)}); };
        if (signature_.results.empty())
            tokens.push_back({Token::Kind::type, "void"});
        for (size_t at = 0; at < signature_.results.size(); ++at)
        {
            if (at != 0)
                tokens.push_back(plain(", "));
            add_type(signature_.results[at].size * 8);
        }
        tokens.push_back(plain(" "));
        tokens.push_back({Token::Kind::name, code_.name.empty() ? "function" : code_.name});
        tokens.push_back(plain("("));
        bool is_first = true;
        const auto add_parameter = [&](const std::string &name, uint32_t bits)
        {
            if (!is_first)
                tokens.push_back(plain(", "));
            is_first = false;
            add_type(bits);
            tokens.push_back(plain(" "));
            tokens.push_back({Token::Kind::variable, name});
        };
        std::vector<Term> others = parameters_;
        for (const Signature::Parameter &each : signature_.parameters)
        {
            uint32_t bits = each.bits;
            for (auto at = others.begin(); at != others.end(); ++at)
                if (is_same(each, *variables_.at(*at)))
                {
                    bits = (*at)->bits;
                    others.erase(at);
                    break;
                }
            add_parameter(each.name, bits);
        }
        for (Term term : others)
            add_parameter(given_names_.at(term), term->bits);
        tokens.push_back(plain(")"));
        add(0, std::move(tokens), code_.start);
        add(0, {plain("{")});
        std::map<uint32_t, std::vector<Term>> by_size;
        for (Term term : declared_)
            by_size[term->bits].push_back(term);
        for (auto each = by_size.rbegin(); each != by_size.rend(); ++each)
        {
            tokens = {{Token::Kind::type, ExpressionWriter::type_of(each->first)}, plain(" ")};
            for (size_t at = 0; at < each->second.size(); ++at)
            {
                if (at != 0)
                    tokens.push_back(plain(", "));
                tokens.push_back({Token::Kind::variable, given_names_.at(each->second[at])});
            }
            tokens.push_back(plain(";"));
            add(1, std::move(tokens));
        }
    }

    // Statements.

    std::optional<uint64_t> address_of(uint32_t block, uint32_t step) const
    {
        std::optional<uint64_t> found;
        for (const Mark &mark : code_.blocks[block].marks)
            if (mark.first <= step || !found)
                found = mark.address;
        return found;
    }

    void write_statement(const Outline::Statement &statement, uint32_t indent)
    {
        std::vector<Token> tokens;
        for (size_t at = 0; at < statement.to.size(); ++at)
        {
            if (at != 0)
                tokens.push_back(plain(", "));
            tokens.push_back({Token::Kind::variable, name_of(statement.to[at])});
        }
        switch (statement.kind)
        {
        case Outline::Statement::Kind::store:
            tokens = expressions_.write_place(statement.address, statement.value->bits);
            [[fallthrough]];
        case Outline::Statement::Kind::assign:
            tokens.push_back(plain(" = "));
            if (statement.value->bits == 0)
                tokens.push_back(keyword("memory"));
            else
                append(tokens, expressions_.write(statement.value));
            break;
        case Outline::Statement::Kind::call:
        case Outline::Statement::Kind::obtain:
            if (!tokens.empty())
                tokens.push_back(plain(" = "));
            if (statement.target)
                append(tokens, write_target(statement.target, statement.name));
            else
                tokens.push_back({Token::Kind::name, statement.name});
            write_arguments(statement.arguments, tokens);
            for (const auto &[place, value] : statement.others)
            {
                tokens.pop_back();
                if (tokens.back().text != "(")
                    tokens.push_back(plain(", "));
                append(tokens, {{Token::Kind::variable, code_.name_of(place)}, plain(": ")});
                append(tokens, expressions_.write(value));
                tokens.push_back(plain(")"));
            }
            break;
        }
        tokens.push_back(plain(";"));
        add(indent, std::move(tokens), address_of(statement.block, statement.step));
    }

    std::vector<Token> write_target(Term target, const std::string &name) const
    {
        const std::optional<uint64_t> address = expressions_.find_address(target);
        if (address && !names_.find(*address) && !name.empty() && name != "function")
            return {{Token::Kind::name, name}};
        return expressions_.write_target(target);
    }

    void write_arguments(const std::vector<Term> &arguments, std::vector<Token> &tokens) const
    {
        tokens.push_back(plain("("));
        for (size_t at = 0; at < arguments.size(); ++at)
        {
            if (at != 0)
                tokens.push_back(plain(", "));
            append(tokens, expressions_.write(arguments[at]));
        }
        tokens.push_back(plain(")"));
    }

    // All variables of the target get their values at once. Here, each one is written before
    // those that it reads are changed.
    void write_values(std::vector<std::pair<Term, Term>> values, uint32_t indent,
                      std::optional<uint64_t> address)
    {
        values.erase(std::remove_if(values.begin(), values.end(), [&](const auto &each)
                                    { return each.first == each.second || in_header(each.first); }),
                     values.end());
        std::vector<std::set<Term, IsOlder>> reads;
        for (const auto &[to, value] : values)
        {
            std::set<Term, IsOlder> &found = reads.emplace_back();
            for (Term term : list_terms({value}))
                if (term->op == Op::input)
                    found.insert(term);
        }
        while (!values.empty())
        {
            size_t next = 0;
            for (; next < values.size(); ++next)
            {
                bool is_read = false;
                for (size_t other = 0; other < values.size(); ++other)
                    is_read |= other != next && reads[other].count(values[next].first) != 0;
                if (!is_read)
                    break;
            }
            std::vector<Token> left, right;
            const auto take = [&](const std::pair<Term, Term> &each)
            {
                if (!left.empty())
                {
                    left.push_back(plain(", "));
                    right.push_back(plain(", "));
                }
                left.push_back({Token::Kind::variable, name_of(each.first)});
                append(right, expressions_.write(each.second));
            };
            if (next < values.size())
            {
                take(values[next]);
                values.erase(values.begin() + ptrdiff_t(next));
                reads.erase(reads.begin() + ptrdiff_t(next));
            }
            else
            {
                // They need each other.
                for (const auto &each : values)
                    take(each);
                values.clear();
            }
            left.push_back(plain(" = "));
            append(left, std::move(right));
            left.push_back(plain(";"));
            add(indent, std::move(left), address);
        }
    }
    bool in_header(Term variable) const
    {
        return std::find(counters_.begin(), counters_.end(), variable) != counters_.end();
    }

    // Shapes.

    const Outline::Way &way_at(uint32_t node, uint32_t way) const
    {
        return outline_.nodes[node].ways[way];
    }
    std::optional<uint64_t> address_of_end(uint32_t node) const
    {
        return address_of(outline_.nodes[node].block, Step::none);
    }

    // That one of these ways is taken.
    Term condition_of(uint32_t node, const std::vector<uint32_t> &ways)
    {
        Term result = nullptr;
        for (uint32_t way : ways)
        {
            const Term condition = way_at(node, way).condition;
            if (!condition)
                return t_.truth(true);
            result = result ? t_.bit_or(result, condition) : condition;
        }
        return result;
    }

    // Ways to the same target can bring different values.
    std::vector<std::pair<Term, Term>> values_of(uint32_t node, const std::vector<uint32_t> &ways)
    {
        // A way leaves out what stays as it is.
        const auto value_of = [&](const Outline::Way &way, Term name)
        {
            for (const auto &[to, value] : way.values)
                if (to == name)
                    return value;
            return name;
        };
        std::vector<std::pair<Term, Term>> values;
        for (size_t at = ways.size(); at-- > 0;)
        {
            const Outline::Way &way = way_at(node, ways[at]);
            for (const auto &[to, value] : way.values)
                if (std::none_of(values.begin(), values.end(),
                                 [name = to](const auto &each) { return each.first == name; }))
                    values.emplace_back(to, value_of(way_at(node, ways.back()), to));
        }
        for (size_t at = ways.size() - 1; at-- > 0;)
        {
            const Outline::Way &way = way_at(node, ways[at]);
            for (auto &[to, value] : values)
                value = t_.choose(way.condition, value_of(way, to), value);
        }
        return values;
    }

    std::vector<Ways::Way> list_model_ways(uint32_t node, const std::vector<uint32_t> &ways) const
    {
        std::vector<Ways::Way> all;
        for (uint32_t way : ways)
            all.insert(all.end(), way_at(node, way).of.begin(), way_at(node, way).of.end());
        return all;
    }

    void write_list(const std::vector<Shape> &shapes, size_t from, uint32_t indent,
                    size_t to = ~size_t(0))
    {
        for (size_t at = from; at < std::min(to, shapes.size()); ++at)
            write_shape(shapes[at], indent);
    }

    void write_shape(const Shape &shape, uint32_t indent)
    {
        switch (shape.kind)
        {
        case Shape::Kind::node:
            if (structure_.named.count(shape.node) != 0)
                add(0, {{Token::Kind::label, "L" + std::to_string(shape.node)}, plain(":")});
            for (uint32_t at = 0; at < outline_.nodes[shape.node].statements.size(); ++at)
            {
                write_statement(outline_.nodes[shape.node].statements[at], indent);
                lines_.back().statement = {shape.node, at};
            }
            break;
        case Shape::Kind::choice:
            write_choice(shape, indent, shape.parts.size());
            break;
        case Shape::Kind::way:
            write_values(values_of(shape.node, shape.ways[0]), indent, address_of_end(shape.node));
            break;
        case Shape::Kind::loop:
            write_loop(shape, indent);
            break;
        case Shape::Kind::again:
            add(indent, {keyword("continue"), plain(";")});
            break;
        case Shape::Kind::leave_loop:
            add(indent, {keyword("break"), plain(";")});
            break;
        case Shape::Kind::go:
            add(indent, {keyword("goto"),
                         plain(" "),
                         {Token::Kind::label, "L" + std::to_string(shape.node)},
                         plain(";")});
            break;
        case Shape::Kind::leave:
            write_leave(shape, indent);
            break;
        case Shape::Kind::stop:
            add(indent, {keyword("stop"), plain(";")});
            break;
        }
    }

    // Parts without text need no condition. One part can be written elsewhere.
    void write_choice(const Shape &shape, uint32_t indent, size_t left_out)
    {
        struct Part
        {
            size_t number = 0;
            std::vector<Line> lines;
        };
        std::vector<Part> parts;
        bool has_empty = left_out != shape.parts.size();
        std::vector<Line> before = std::move(lines_);
        // The conditions are written first, so that variables have their names in order.
        for (size_t at = 0; at < shape.parts.size(); ++at)
        {
            if (at == left_out)
                continue;
            lines_.clear();
            write_list(shape.parts[at], 0, indent + 1);
            if (lines_.empty())
                has_empty = true;
            else
                parts.push_back({at, std::move(lines_)});
        }
        lines_ = std::move(before);
        for (size_t at = 0; at < parts.size(); ++at)
        {
            Part &part = parts[at];
            const std::vector<uint32_t> &ways = shape.ways[part.number];
            const bool is_last = !has_empty && at + 1 == parts.size();
            std::vector<Token> tokens;
            if (at != 0)
            {
                add(indent, {plain("}")});
                tokens.push_back(keyword("else"));
            }
            if (!is_last || at == 0)
            {
                if (at != 0)
                    tokens.push_back(plain(" "));
                tokens.push_back(keyword("if"));
                tokens.push_back(plain(" ("));
                append(tokens, expressions_.write_condition(condition_of(shape.node, ways)));
                tokens.push_back(plain(")"));
            }
            tokens.push_back(plain(" {"));
            add(indent, std::move(tokens), address_of_end(shape.node)).ways =
                list_model_ways(shape.node, ways);
            lines_.insert(lines_.end(), std::make_move_iterator(part.lines.begin()),
                          std::make_move_iterator(part.lines.end()));
        }
        if (!parts.empty())
            add(indent, {plain("}")});
    }

    // The first line of a loop sets its counter, and no other line does. Nothing else can lead
    // to a loop without a name.
    void find_counters(const std::vector<Shape> &shapes)
    {
        std::vector<const std::vector<Shape> *> open{&shapes};
        while (!open.empty())
        {
            const std::vector<Shape> &list = *open.back();
            open.pop_back();
            for (const Shape &shape : list)
            {
                if (shape.kind == Shape::Kind::loop && structure_.named.count(shape.node) == 0)
                    if (const Term counter = find_counter(shape.node))
                        counters_.push_back(counter);
                for (const std::vector<Shape> &part : shape.parts)
                    open.push_back(&part);
            }
        }
    }
    // The variable with the number of rounds of a loop, when the ways back to it count.
    Term find_counter(uint32_t node) const
    {
        for (const Outline::Node &from : outline_.nodes)
            for (const Outline::Way &way : from.ways)
                if (way.target == node)
                    for (const auto &[to, value] : way.values)
                        if (const auto found = variables_.find(to);
                            value->op != Op::number && found != variables_.end() &&
                            found->second->kind == Outline::Variable::Kind::rounds)
                            return to;
        return nullptr;
    }

    // Whether the last thing in a loop is the only condition after which it begins again.
    bool is_left_at_end(const Shape &loop)
    {
        const std::vector<Shape> &body = loop.parts[0];
        if (body.size() < 3 || body.back().kind != Shape::Kind::way)
            return false;
        const Shape &choice = body[body.size() - 2], &way = body.back();
        if (choice.kind != Shape::Kind::choice || choice.parts.size() != 2 ||
            choice.parts[0].empty() == choice.parts[1].empty() ||
            !values_of(way.node, way.ways[0]).empty())
            return false;
        const std::vector<Shape> &part = choice.parts[choice.parts[0].empty() ? 1 : 0];
        if (part.size() != 2 || part[0].kind != Shape::Kind::way ||
            part[1].kind != Shape::Kind::leave_loop ||
            !values_of(part[0].node, part[0].ways[0]).empty())
            return false;
        std::vector<const std::vector<Shape> *> open{&body};
        while (!open.empty())
        {
            const std::vector<Shape> &list = *open.back();
            open.pop_back();
            for (const Shape &shape : list)
            {
                if (shape.kind == Shape::Kind::again && shape.node == loop.node)
                    return false;
                for (const std::vector<Shape> &each : shape.parts)
                    open.push_back(&each);
            }
        }
        return true;
    }

    void write_loop(const Shape &loop, uint32_t indent)
    {
        const std::vector<Shape> &body = loop.parts[0];
        const uint32_t node = loop.node;
        const bool is_named = structure_.named.count(node) != 0;
        // A condition at the start that leaves the loop.
        size_t leaving = ~size_t(0);
        if (!is_named && outline_.nodes[node].statements.empty() && body.size() >= 2 &&
            body[1].kind == Shape::Kind::choice)
            for (size_t at = 0; at < body[1].parts.size(); ++at)
            {
                const std::vector<Shape> &part = body[1].parts[at];
                if (part.size() == 2 && part[0].kind == Shape::Kind::way &&
                    part[1].kind == Shape::Kind::leave_loop &&
                    values_of(node, part[0].ways[0]).empty())
                    leaving = at;
            }
        const Term counter = is_named ? nullptr : find_counter(node);
        if (leaving == ~size_t(0) && !counter && is_left_at_end(loop))
        {
            add(indent, {keyword("do"), plain(" {")}, address_of_end(node));
            write_list(body, 0, indent + 1, body.size() - 2);
            const Shape &choice = body[body.size() - 2];
            const size_t stays = choice.parts[0].empty() ? 0 : 1;
            std::vector<Token> tokens{plain("} "), keyword("while"), plain(" (")};
            append(tokens,
                   expressions_.write_condition(condition_of(choice.node, choice.ways[stays])));
            tokens.push_back(plain(");"));
            add(indent, std::move(tokens), address_of_end(choice.node)).ways =
                list_model_ways(choice.node, choice.ways[stays]);
            return;
        }
        std::vector<Token> condition;
        if (leaving != ~size_t(0))
            condition =
                expressions_.write_condition(condition_of(node, body[1].ways[leaving]), true);
        std::vector<Token> tokens;
        if (counter)
        {
            const std::string name = name_of(counter);
            tokens = {keyword("for"),
                      plain(" ("),
                      {Token::Kind::variable, name},
                      plain(" = "),
                      {Token::Kind::number, "0"},
                      plain(";")};
            if (!condition.empty())
                tokens.push_back(plain(" "));
            append(tokens, std::move(condition));
            append(tokens, {plain("; "),
                            {Token::Kind::variable, name},
                            plain(" = "),
                            {Token::Kind::variable, name},
                            plain(" + "),
                            {Token::Kind::number, "1"},
                            plain(") {")});
        }
        else
        {
            tokens = {keyword("while"), plain(" (")};
            append(tokens,
                   condition.empty() ? std::vector<Token>{keyword("true")} : std::move(condition));
            tokens.push_back(plain(") {"));
        }
        Line &line = add(indent, std::move(tokens), address_of_end(node));
        if (leaving != ~size_t(0))
        {
            for (size_t at = 0; at < body[1].ways.size(); ++at)
                if (at != leaving)
                    for (const Ways::Way &way : list_model_ways(node, body[1].ways[at]))
                        line.ways.push_back(way);
            if (body[1].parts.size() == 2)
                write_list(body[1].parts[1 - leaving], 0, indent + 1);
            else
                write_choice(body[1], indent + 1, leaving);
            write_list(body, 2, indent + 1);
        }
        else
            write_list(body, 0, indent + 1);
        add(indent, {plain("}")});
    }

    void write_leave(const Shape &shape, uint32_t indent)
    {
        const std::vector<uint32_t> &ways = shape.ways[0];
        const Outline::Way &way = way_at(shape.node, ways.at(0));
        const std::optional<uint64_t> address = address_of_end(shape.node);
        std::vector<Token> tokens{keyword("return")};
        size_t count = 0;
        if (way.jump)
        {
            tokens.push_back(plain(" "));
            append(tokens, expressions_.write_target(way.jump));
            std::vector<Term> values;
            for (const auto &[place, value] : way.results)
                values.push_back(value);
            write_arguments(values, tokens);
        }
        else
            for (const auto &[place, value] : way.results)
            {
                if (count < signature_.results.size())
                {
                    tokens.push_back(plain(count == 0 ? " " : ", "));
                    append(tokens, expressions_.write(value));
                }
                else
                {
                    std::vector<Token> other{keyword("out"),
                                             plain(" "),
                                             {Token::Kind::variable, code_.name_of(place)},
                                             plain(" = ")};
                    append(other, expressions_.write(value));
                    other.push_back(plain(";"));
                    add(indent, std::move(other), address);
                }
                ++count;
            }
        tokens.push_back(plain(";"));
        add(indent, std::move(tokens), address).ways = list_model_ways(shape.node, ways);
    }

    const Code &code_;
    Outline &outline_;
    const Signature &signature_;
    const Names &names_;
    Terms &t_;
    ExpressionWriter expressions_;
    Structure structure_;
    std::vector<Line> lines_;
    Text result_;
    std::unordered_map<Term, const Outline::Variable *> variables_;
    std::map<Term, std::string, IsOlder> given_names_;
    std::set<std::string> used_names_;
    // In the order in which they occur.
    std::vector<Term> declared_, parameters_;
    // Variables that count rounds in the first line of their loop.
    std::vector<Term> counters_;
    uint32_t count_ = 0;
};
} // namespace

Text write_text(const Code &code, Outline &outline, const Signature &signature, const Names &names)
{
    return TextWriter(code, outline, signature, names).run();
}

std::string to_text(const Text &text)
{
    std::string result;
    for (const Line &line : text.lines)
    {
        result.append(line.indent * 4, ' ');
        for (const Token &token : line.tokens)
            result += token.text;
        result += '\n';
    }
    return result;
}
} // namespace chernobog::symbolic
