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
          slots_(names.slots),
          expressions_(outline, signature_, names_, [this](Term term) { return name_of(term); })
    {
        for (const Outline::Variable &variable : outline.variables)
            variables_.emplace(variable.term, &variable);
        // Names that come from the code alone. Nothing else can have them.
        for (const Outline::Node &node : outline.nodes)
            for (const Outline::Statement &statement : node.statements)
            {
                const auto address =
                    statement.target ? expressions_.find_address(statement.target) : std::nullopt;
                if (!address || !names_.find(*address))
                    used_names_.insert(statement.name);
            }
        for (size_t at = 0; at < signature_.parameters.size(); ++at)
        {
            std::string &name = signature_.parameters[at].name;
            std::replace(name.begin(), name.end(), '.', '_');
            name = symbolic::choose_name(name.empty() ? "a" + std::to_string(at + 1) : name,
                                         std::to_string(at + 1), used_names_);
            // All that is known of it.
            const Fixed *const fixed = find_fixed(code, signature_.parameters[at]);
            if (fixed && fixed->size() * 8 != signature_.parameters[at].bits)
            {
                signature_.parameters[at].bits = fixed->size() * 8;
                signature_.parameters[at].type = Type::none;
            }
        }
        const std::set<int64_t> own = add_parameter_slots();
        leave_out_slots();
        std::map<int64_t, Names::Item> parameters;
        for (const int64_t distance : own)
            if (auto slot = names_.slots.extract(distance))
                parameters.insert(std::move(slot));
        names_.make_unique(used_names_);
        names_.slots.merge(parameters);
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
        for (const auto &[term, name] : given_names_)
            result_.variables.emplace(name, term);
        write_fixed("at the start", false);
        write_fixed("all the time", true);
        result_.names = std::move(names_);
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

    // A parameter on the stack is its place in the frame, with one name for both. Returns these
    // places.
    std::set<int64_t> add_parameter_slots()
    {
        std::set<int64_t> added;
        for (const Signature::Parameter &each : signature_.parameters)
        {
            if (each.place)
                continue;
            Names::Item &item = names_.slots[int64_t(each.distance)];
            item = {each.name, each.bits / 8, each.type};
            if (item.type == Type::none)
            {
                item.type = uint32_t(names_.types.size());
                names_.types.push_back({Type::Kind::value, "", item.size, Type::none, {}});
            }
            added.insert(int64_t(each.distance));
        }
        return added;
    }

    // A place in the frame that nothing has to find in memory gives its name to a variable.
    void leave_out_slots()
    {
        if (names_.slots.empty())
            return;
        std::set<const Names::Item *> used;
        for (Term term : list_terms(outline_))
        {
            if (term != outline_.stack &&
                (term->op != Op::add ||
                 std::find(term->of.begin(), term->of.end(), outline_.stack) == term->of.end()))
                continue;
            // With an index, the address can also be that of the next one or the one before.
            if (term->of.size() > 2)
                return;
            if (const auto distance = expressions_.find_distance(term))
            {
                if (const auto found = names_.find_slot(*distance))
                    used.insert(found->item);
            }
            else
                return;
        }
        for (auto at = names_.slots.begin(); at != names_.slots.end();)
            at = used.count(&at->second) == 0 ? names_.slots.erase(at) : std::next(at);
    }

    std::string name_of(Term term)
    {
        if (const auto found = given_names_.find(term); found != given_names_.end())
            return found->second;
        const auto found = variables_.find(term);
        const Outline::Variable *const variable =
            found == variables_.end() ? nullptr : found->second;
        std::string name = variable ? choose_name(*variable) : t_.name_of(term);
        const bool is_parameter = variable && variable->kind == Outline::Variable::Kind::parameter;
        (is_parameter ? parameters_ : declared_).push_back(term);
        if (!is_parameter || !is_in_signature(*variable))
        {
            // `a.b` would be a field of `a`.
            std::replace(name.begin(), name.end(), '.', '_');
            name = add_number(name, used_names_);
        }
        given_names_[term] = name;
        return name;
    }

    bool is_in_signature(const Outline::Variable &variable) const
    {
        return std::any_of(signature_.parameters.begin(), signature_.parameters.end(),
                           [&](const Signature::Parameter &each)
                           { return is_same(each, variable); });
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
            if (const auto found = slots_.find(*variable.slot);
                found != slots_.end() && !found->second.name.empty())
                return make_plain(found->second.name);
        // The others keep their numbers when somebody gives this one a name.
        const uint32_t number = ++count_;
        if (const std::string *const found = find_given_name(variable))
            return make_plain(*found);
        return "v" + std::to_string(number);
    }
    // Somebody gave it to the variable of Hex-Rays that is in the same register, and gets its
    // value from the same instruction.
    const std::string *find_given_name(const Outline::Variable &variable) const
    {
        for (const Names::Variable &each : names_.variables)
            if (!each.name.empty() && std::any_of(variable.sources.begin(), variable.sources.end(),
                                                  [&](const Outline::Source &source)
                                                  {
                                                      return source.address == each.address &&
                                                             source.place &&
                                                             source.place->overlaps(each.place);
                                                  }))
                return &each.name;
        return nullptr;
    }

    // What somebody has said about inputs: `// Fixed at the start: a2 = 5, limit = 10.`
    void write_fixed(const char *when, bool is_constant)
    {
        std::string text;
        for (const Fixed &each : code_.fixed)
        {
            if ((each.kind == Fixed::Kind::constant) != is_constant)
                continue;
            const uint32_t bits = code_.address_bits;
            std::vector<Token> tokens;
            if (const std::string *const name = find_parameter(each))
                tokens.push_back(plain(*name));
            else if (each.kind == Fixed::Kind::place)
                tokens.push_back(plain(name_part(*code_.find_register(each.place), each.place)));
            else
                tokens = expressions_.write_store(each.kind == Fixed::Kind::slot
                                                      ? t_.add(outline_.stack, each.address)
                                                      : t_.address(bits, each.address),
                                                  each.size() * 8);
            tokens.push_back(plain(" = "));
            append(tokens, expressions_.write(each.value.is_address
                                                  ? t_.address(bits, each.value.number.low())
                                                  : t_.number(each.value.number)));
            text += text.empty() ? "" : ", ";
            for (const Token &token : tokens)
                text += token.text;
        }
        if (!text.empty())
            result_.fixed.emplace_back().tokens.push_back(
                {Token::Kind::comment, std::string("// Fixed ") + when + ": " + text + "."});
    }
    // The name of the parameter that has this value, or null. Another part of it can still be in the
    // text, and has the name then.
    const std::string *find_parameter(const Fixed &fixed) const
    {
        for (const Signature::Parameter &each : signature_.parameters)
            if (find_fixed(code_, each) == &fixed &&
                std::none_of(parameters_.begin(), parameters_.end(),
                             [&](Term term) { return is_same(each, *variables_.at(term)); }))
                return &each.name;
        return nullptr;
    }

    void write_header()
    {
        std::vector<Token> tokens;
        // A pointer to something known, or a number.
        const auto type_of = [&](uint32_t type, uint32_t bits)
        {
            return names_.target_of(type) != Type::none ? names_.to_text(type)
                                                        : ExpressionWriter::type_of(bits) + " ";
        };
        if (signature_.results.empty())
            tokens.push_back({Token::Kind::type, "void "});
        for (size_t at = 0; at < signature_.results.size(); ++at)
        {
            const uint32_t bits = signature_.results[at].size * 8;
            // A prototype has one result.
            const bool is_alone = signature_.results.size() == 1;
            tokens.push_back(
                {Token::Kind::type, type_of(is_alone ? signature_.result_type : Type::none, bits)});
            if (at + 1 < signature_.results.size())
            {
                tokens.back().text.pop_back();
                tokens.push_back(plain(", "));
            }
        }
        tokens.push_back(
            {Token::Kind::name, code_.name.empty() ? "function" : code_.name, code_.start});
        tokens.push_back(plain("("));
        bool is_first = true;
        const auto add_parameter = [&](std::string type, const std::string &name)
        {
            if (!is_first)
                tokens.push_back(plain(", "));
            is_first = false;
            tokens.push_back({Token::Kind::type, std::move(type)});
            tokens.push_back({Token::Kind::variable, name});
        };
        std::vector<Term> others = parameters_;
        // Those that are only possible end with the last one that something uses.
        std::vector<size_t> unused;
        result_.parameters.resize(signature_.parameters.size());
        for (size_t number = 0; number < signature_.parameters.size(); ++number)
        {
            const Signature::Parameter &each = signature_.parameters[number];
            const auto at = std::find_if(others.begin(), others.end(), [&](Term term)
                                         { return is_same(each, *variables_.at(term)); });
            unused.push_back(number);
            const bool is_on_stack = !each.place && names_.slots.count(int64_t(each.distance)) != 0;
            if (at == others.end() && each.is_guess && !is_on_stack && !find_fixed(code_, each))
                continue;
            for (size_t one : unused)
            {
                const Signature::Parameter &added = signature_.parameters[one];
                const bool is_used = one == number && at != others.end();
                add_parameter(is_used ? expressions_.type_of(*at) : type_of(added.type, added.bits),
                              added.name);
                result_.parameters[one] = added.name;
            }
            unused.clear();
            if (at != others.end())
                others.erase(at);
        }
        for (Term term : others)
            add_parameter(expressions_.type_of(term), given_names_.at(term));
        tokens.push_back(plain(")"));
        add(0, std::move(tokens), code_.start).is_start = true;
        add(0, {plain("{")});
        // Large ones first.
        std::map<std::pair<uint32_t, std::string>, std::vector<Term>> by_type;
        for (Term term : declared_)
            by_type[{~term->bits, expressions_.type_of(term)}].push_back(term);
        for (const auto &[type, terms] : by_type)
        {
            tokens = {{Token::Kind::type, type.second}};
            for (size_t at = 0; at < terms.size(); ++at)
            {
                if (at != 0)
                    tokens.push_back(plain(type.second.back() == '*' ? ", *" : ", "));
                tokens.push_back({Token::Kind::variable, given_names_.at(terms[at])});
            }
            tokens.push_back(plain(";"));
            add(1, std::move(tokens));
        }
    }

    // Statements.

    std::optional<uint64_t> address_of(uint32_t block, uint32_t step) const
    {
        return find_instruction(code_.blocks[block], step);
    }

    static bool is_result(const Outline::Statement &call, const Outline::Statement &next)
    {
        return call.kind == Outline::Statement::Kind::call && call.to.empty() && !call.target &&
               next.kind == Outline::Statement::Kind::obtain && next.arguments.empty() &&
               next.name == call.name + ".result";
    }

    // The variables of `receiver` get the results.
    void write_statement(const Outline::Statement &statement, const Outline::Statement &receiver,
                         uint32_t indent)
    {
        const std::vector<Term> &to = receiver.to;
        std::vector<Token> tokens;
        for (size_t at = 0; at < to.size(); ++at)
        {
            if (at != 0)
                tokens.push_back(plain(", "));
            tokens.push_back({Token::Kind::variable, name_of(to[at])});
        }
        switch (statement.kind)
        {
        case Outline::Statement::Kind::store:
            tokens = expressions_.write_store(statement.address, statement.value->bits);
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
            write_arguments(statement.arguments,
                            statement.call ? statement.call->arguments.size()
                                           : statement.arguments.size(),
                            statement.has_more, tokens);
            for (const auto &[place, value] : statement.others)
            {
                tokens.pop_back();
                if (tokens.back().text != "(")
                    tokens.push_back(plain(", "));
                append(tokens, {{Token::Kind::name, code_.name_of(place)}, plain(": ")});
                append(tokens, expressions_.write(value));
                tokens.push_back(plain(")"));
            }
            break;
        }
        tokens.push_back(plain(";"));
        Line &line = add(indent, std::move(tokens), address_of(statement.block, statement.step));
        for (size_t at = 0; at < to.size(); ++at)
            line.given.push_back({to[at], statement.value, receiver.sources[at]});
        give_block(line, statement.block);
    }
    // The line is executed as often as the outline comes to the block.
    void give_block(Line &line, uint32_t block) const
    {
        const auto loop = outline_.idle_loops.find(block);
        if (loop == outline_.idle_loops.end())
            line.node = block;
        else
            line.ways = {loop->second};
    }

    std::vector<Token> write_target(Term target, const std::string &name) const
    {
        const std::optional<uint64_t> address = expressions_.find_address(target);
        if (address && !names_.find(*address) && !name.empty() && name != "function" &&
            !has_meaning(name))
            return {{Token::Kind::name, name, address}};
        return expressions_.write_target(target);
    }

    // Nobody knows the type of those behind the first `known` ones.
    void write_arguments(const std::vector<Term> &arguments, size_t known, bool has_more,
                         std::vector<Token> &tokens) const
    {
        tokens.push_back(plain("("));
        for (size_t at = 0; at < arguments.size(); ++at)
        {
            if (at != 0)
                tokens.push_back(plain(", "));
            const Term each = arguments[at];
            // The whole register has a name of its own when something else uses all of it.
            const bool is_part =
                at >= known && each->bits < code_.address_bits && each->op == Op::extract;
            append(tokens, expressions_.write(is_part ? each->of[0] : each));
        }
        if (has_more)
            tokens.push_back(plain(arguments.empty() ? "..." : ", ..."));
        tokens.push_back(plain(")"));
    }

    // All variables of the target get their values at once. Here, each one is written before
    // those that it reads are changed.
    void write_values(const Shape &shape, uint32_t indent)
    {
        std::vector<Outline::Given> values = values_of(shape.node, shape.ways[0]);
        values.erase(std::remove_if(values.begin(), values.end(), [&](const Outline::Given &each)
                                    { return each.to == each.value || in_header(each.to); }),
                     values.end());
        std::vector<std::set<Term, IsOlder>> reads;
        for (const Outline::Given &each : values)
        {
            std::set<Term, IsOlder> &found = reads.emplace_back();
            for (Term term : list_terms({each.value}))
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
                    is_read |= other != next && reads[other].count(values[next].to) != 0;
                if (!is_read)
                    break;
            }
            std::vector<Outline::Given> given;
            if (next < values.size())
            {
                given.push_back(std::move(values[next]));
                values.erase(values.begin() + ptrdiff_t(next));
                reads.erase(reads.begin() + ptrdiff_t(next));
            }
            else
                // They need each other.
                given.swap(values);
            std::vector<Token> left, right;
            for (const Outline::Given &each : given)
            {
                if (!left.empty())
                {
                    left.push_back(plain(", "));
                    right.push_back(plain(", "));
                }
                left.push_back({Token::Kind::variable, name_of(each.to)});
                append(right, expressions_.write(each.value));
            }
            left.push_back(plain(" = "));
            append(left, std::move(right));
            left.push_back(plain(";"));
            Line &line = add(indent, std::move(left), address_of_end(shape.node));
            line.ways = list_model_ways(shape.node, shape.ways[0]);
            line.given = std::move(given);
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
    std::vector<Outline::Given> values_of(uint32_t node, const std::vector<uint32_t> &ways)
    {
        // A way leaves out what stays as it is.
        const auto value_of = [&](const Outline::Way &way, Term name)
        {
            for (const Outline::Given &each : way.values)
                if (each.to == name)
                    return each.value;
            return name;
        };
        std::vector<Outline::Given> values;
        for (size_t at = ways.size(); at-- > 0;)
        {
            const Outline::Way &way = way_at(node, ways[at]);
            for (const Outline::Given &given : way.values)
            {
                const auto found =
                    std::find_if(values.begin(), values.end(),
                                 [&](const Outline::Given &each) { return each.to == given.to; });
                if (found == values.end())
                    values.push_back(
                        {given.to, value_of(way_at(node, ways.back()), given.to), given.sources});
                else
                    found->add_sources(given);
            }
        }
        for (size_t at = ways.size() - 1; at-- > 0;)
        {
            const Outline::Way &way = way_at(node, ways[at]);
            for (Outline::Given &each : values)
                each.value = t_.choose(way.condition, value_of(way, each.to), each.value);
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
            write_shape(shapes[at], at == 0 ? nullptr : &shapes[at - 1], indent);
    }

    // `before` is the one before it in its list.
    void write_shape(const Shape &shape, const Shape *before, uint32_t indent)
    {
        const auto add_jump = [&](std::vector<Token> tokens)
        {
            Line &line = add(indent, std::move(tokens));
            if (before && before->kind == Shape::Kind::way)
                line.ways = list_model_ways(before->node, before->ways[0]);
        };
        t_.deadline.check();
        switch (shape.kind)
        {
        case Shape::Kind::node:
            if (structure_.named.count(shape.node) != 0)
                add(0, {{Token::Kind::label, "L" + std::to_string(shape.node)}, plain(":")});
            for (uint32_t at = 0; at < outline_.nodes[shape.node].statements.size(); ++at)
            {
                const std::vector<Outline::Statement> &all = outline_.nodes[shape.node].statements;
                // The result of the system comes in a step of its own.
                const bool has_result = at + 1 < all.size() && is_result(all[at], all[at + 1]);
                write_statement(all[at], has_result ? all[at + 1] : all[at], indent);
                lines_.back().statement = {shape.node, at};
                at += has_result;
            }
            break;
        case Shape::Kind::choice:
            write_choice(shape, indent, shape.parts.size());
            break;
        case Shape::Kind::way:
            write_values(shape, indent);
            break;
        case Shape::Kind::loop:
            write_loop(shape, indent);
            break;
        case Shape::Kind::again:
            add_jump({keyword("continue"), plain(";")});
            break;
        case Shape::Kind::leave_loop:
            add_jump({keyword("break"), plain(";")});
            break;
        case Shape::Kind::go:
            add_jump({keyword("goto"),
                      plain(" "),
                      {Token::Kind::label, "L" + std::to_string(shape.node)},
                      plain(";")});
            ++result_.jumps;
            break;
        case Shape::Kind::leave:
            write_leave(shape, indent);
            break;
        case Shape::Kind::stop:
            add(indent, {keyword("stop"), plain(";")}).node = outline_.nodes[shape.node].block;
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
                    for (const Outline::Given &each : way.values)
                        if (const auto found = variables_.find(each.to);
                            each.value->op != Op::number && found != variables_.end() &&
                            found->second->kind == Outline::Variable::Kind::rounds)
                            return each.to;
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
            give_block(add(indent, {keyword("do"), plain(" {")}, address_of_end(node)),
                       outline_.nodes[node].block);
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
        {
            give_block(line, outline_.nodes[node].block);
            write_list(body, 0, indent + 1);
        }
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
            for (size_t at = 0; at < way.result_count; ++at)
                values.push_back(way.results[at].second);
            write_arguments(values, 0, way.has_more, tokens);
        }
        for (const auto &[place, value] : way.results)
        {
            if (count >= way.result_count)
            {
                // It can be the same on this way only.
                const auto found = variables_.find(value);
                if (found != variables_.end() && found->second->place == place &&
                    found->second->kind == Outline::Variable::Kind::parameter)
                    continue;
                std::vector<Token> other{keyword("out"),
                                         plain(" "),
                                         {Token::Kind::name, code_.name_of(place)},
                                         plain(" = ")};
                append(other, expressions_.write(value));
                other.push_back(plain(";"));
                add(indent, std::move(other), address).ways = list_model_ways(shape.node, ways);
            }
            else if (!way.jump)
            {
                tokens.push_back(plain(count == 0 ? " " : ", "));
                append(tokens, expressions_.write(value));
            }
            ++count;
        }
        tokens.push_back(plain(";"));
        add(indent, std::move(tokens), address).ways = list_model_ways(shape.node, ways);
    }

    const Code &code_;
    Outline &outline_;
    // With a name for each thing that nothing else has.
    Signature signature_;
    Names names_;
    Terms &t_;
    // As the database has them.
    const std::map<int64_t, Names::Item> &slots_;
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

std::vector<uint64_t> list_addresses(const Code &code, const Outline &outline)
{
    std::set<uint64_t> addresses;
    for (const Fixed &each : code.fixed)
    {
        if (is_in_program(each))
            addresses.insert(each.address);
        if (each.value.is_address)
            addresses.insert(each.value.number.low());
    }
    for (Term term : list_terms(outline))
        if (term->op == Op::address)
            addresses.insert(term->value);
        else if (term->op == Op::add && term->of[0]->op == Op::address)
        {
            const Term last = term->of.back();
            if (last->op == Op::number)
                addresses.insert((term->of[0]->value + last->value) & mask_of(term->bits));
        }
    return {addresses.begin(), addresses.end()};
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
