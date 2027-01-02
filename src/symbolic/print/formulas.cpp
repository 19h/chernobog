#include "formulas.hpp"
#include "solver_text.hpp"
#include "symbolic/explore/graph.hpp"
#include <algorithm>
#include <set>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t none = Graph::none;

// The first node stands in front of the one where the function begins, because a loop can begin
// there, too. All others have one more than their number.
Graph make_graph_of(const Outline &outline)
{
    std::vector<std::vector<uint32_t>> next(outline.nodes.size() + 1);
    next[0].push_back(1);
    for (size_t node = 0; node < outline.nodes.size(); ++node)
        for (const Outline::Way &way : outline.nodes[node].ways)
            if (std::vector<uint32_t> &all = next[node + 1];
                way.target != Outline::Way::outside &&
                std::find(all.begin(), all.end(), way.target + 1) == all.end())
                all.push_back(way.target + 1);
    return Graph(std::move(next));
}

std::string to_text(const Line &line)
{
    std::string text;
    for (const Token &token : line.tokens)
        text += token.text;
    return text;
}

// A variable of the text changes. Here, each of its values has a name, and belongs to the last
// time that execution was there.
class FormulaWriter
{
  public:
    FormulaWriter(const Code &code, const Outline &outline, const Signature &signature,
                  const Text &text)
        : code_(code), outline_(outline), signature_(signature), text_(text),
          graph_(make_graph_of(outline)), incoming_(graph_.size()), edge_values_(graph_.size()),
          reached_(graph_.size()), phis_(graph_.size()), entered_(graph_.size()),
          ways_to_(graph_.size(), 0)
    {
        t_.deadline = outline.terms->deadline;
        // The terms of the outline are as simple as they can be.
        t_.is_plain = true;
        std::map<Term, std::string, IsOlder> names;
        for (const auto &[name, term] : text.variables)
            names.emplace(term, name);
        const auto find_free = [&](std::string name)
        {
            while (text.variables.count(name) != 0)
                name += "_";
            return name;
        };
        add_variable(outline.memory, find_free("memory"));
        stack_name_ = find_free("stack");
        program_name_ = find_free("program");
        for (const Outline::Variable &each : outline.variables)
        {
            // The text does not need all of them.
            const auto found = names.find(each.term);
            add_variable(each.term, found == names.end()
                                        ? "unused@" + std::to_string(variables_.size())
                                        : found->second);
        }
        for (size_t at = 0; at < text.lines.size(); ++at)
        {
            const Line &line = text.lines[at];
            if (line.statement)
                statement_lines_.emplace(*line.statement, at);
            for (const Ways::Way &way : line.ways)
                way_lines_.emplace(way, at);
        }
        find_merged();
        find_constants();
    }

    Formulas run()
    {
        begin();
        std::vector<std::vector<uint32_t>> inside(graph_.size());
        for (const uint32_t node : graph_.order())
            if (graph_.dominator(node) != none)
                inside[graph_.dominator(node)].push_back(node);
        struct Open
        {
            uint32_t node = 0;
            size_t next = 0, changes = 0;
        };
        std::vector<Open> open{{0, 0, 0}};
        while (!open.empty())
        {
            const uint32_t node = open.back().node;
            if (open.back().next < inside[node].size())
            {
                const uint32_t next = inside[node][open.back().next++];
                open.push_back({next, 0, changes_.size()});
                enter(next);
                continue;
            }
            for (; changes_.size() > open.back().changes; changes_.pop_back())
                current_[changes_.back().first] = changes_.back().second;
            old_.clear();
            open.pop_back();
        }
        end();
        Formulas result = finish();
        result.conditions = list_conditions();
        return result;
    }

  private:
    using Symbol = Formulas::Symbol;
    static constexpr size_t most_constant_bytes = 16384;

    struct Command
    {
        enum class Kind : uint8_t
        {
            comment,
            declare,
            define,
            // The symbol has this value, unless `guard` holds.
            first,
            require,
            // The symbol is a memory with the constants of the program.
            constants
        };
        Kind kind = Kind::comment;
        std::string text;
        Term symbol = nullptr, value = nullptr, guard = nullptr;
        // Nobody needs it without the symbol.
        bool is_optional = false;
        // Instead of a value: a place, and one of its variables in `phis_`.
        std::optional<std::pair<uint32_t, size_t>> merged;
        // The same for a variable that gets the value when execution goes back to the place. Then
        // somebody needs it with the symbol that the variable has there.
        std::optional<std::pair<uint32_t, size_t>> next;
        Symbol declared;
    };
    // By a way that does not go back.
    struct Incoming
    {
        Term way = nullptr;
        // Of the variables in `phis_`.
        std::vector<Term> values;
    };
    struct End
    {
        Term way = nullptr, memory = nullptr;
        std::vector<Term> results;
    };

    void add_variable(Term term, const std::string &name)
    {
        numbers_.emplace(term, variables_.size());
        variables_.push_back({term, name, 0});
    }

    // Places where a variable gets another name, because ways with different values of it meet.
    void find_merged()
    {
        std::vector<std::vector<uint32_t>> given(variables_.size());
        const auto give = [&](Term term, uint32_t node)
        {
            std::vector<uint32_t> &all = given[numbers_.at(term)];
            if (all.empty() || all.back() != node)
                all.push_back(node);
        };
        for (const uint32_t node : graph_.order())
            if (node == 0)
                ++ways_to_[1];
            else
                for (const Outline::Way &way : outline_.nodes[node - 1].ways)
                    if (way.target != Outline::Way::outside)
                        ++ways_to_[way.target + 1];
        std::vector<std::set<size_t>> merged(graph_.size());
        for (const uint32_t node : graph_.order())
        {
            if (node == 0)
                continue;
            const Outline::Node &own = outline_.nodes[node - 1];
            for (const Outline::Statement &each : own.statements)
            {
                for (Term term : each.to)
                    give(term, node);
                if (changes_memory(each))
                    give(outline_.memory, node);
            }
            for (const Outline::Way &way : own.ways)
                for (const Outline::Given &each : way.values)
                    if (each.to != each.value)
                    {
                        give(each.to, way.target + 1);
                        if (ways_to_[way.target + 1] > 1)
                            merged[way.target + 1].insert(numbers_.at(each.to));
                    }
        }
        const std::vector<std::vector<uint32_t>> meetings = graph_.find_meetings(given);
        for (size_t variable = 0; variable < meetings.size(); ++variable)
            for (const uint32_t node : meetings[variable])
                merged[node].insert(variable);
        for (size_t node = 0; node < merged.size(); ++node)
            phis_[node].assign(merged[node].begin(), merged[node].end());
    }
    // The constants whose addresses occur in the text. What is only given to other functions does
    // not count.
    void find_constants()
    {
        std::vector<Term> open;
        const auto add = [&](Term term)
        {
            if (term)
                open.push_back(term);
        };
        for (const uint32_t node : graph_.order())
        {
            if (node == 0)
                continue;
            for (const Outline::Statement &each : outline_.nodes[node - 1].statements)
            {
                add(each.address);
                add(each.value);
            }
            for (const Outline::Way &way : outline_.nodes[node - 1].ways)
            {
                add(way.condition);
                for (const Outline::Given &each : way.values)
                    add(each.value);
                for (const auto &[place, value] : way.results)
                    if (!way.jump)
                        add(value);
            }
        }
        std::unordered_set<Term> seen;
        std::map<uint64_t, const Constant *> found;
        while (!open.empty())
        {
            const Term term = open.back();
            open.pop_back();
            if (!seen.insert(term).second)
                continue;
            open.insert(open.end(), term->of.begin(), term->of.end());
            // An address is often a sum with a number.
            bool is_address = code_.is_fixed && term->bits == code_.address_bits;
            uint64_t address = 0;
            const auto add_part = [&](Term part)
            {
                if (part->op == Op::number && part->bits == code_.address_bits)
                    address += outline_.terms->number_of(part).low();
                else if (part->op == Op::address)
                {
                    address += part->value;
                    is_address = true;
                }
            };
            add_part(term);
            if (term->op == Op::add)
                std::for_each(term->of.begin(), term->of.end(), add_part);
            address &= mask_of(code_.address_bits);
            if (const Constant *constant = is_address ? code_.find_constant(address, 1) : nullptr)
                found.emplace(constant->address, constant);
        }
        size_t count = 0;
        for (const auto &[address, constant] : found)
        {
            const size_t size = constant->bytes.size();
            const bool is_here = size <= most_constant_bytes - count;
            count += is_here ? size : 0;
            (is_here ? constants_ : missing_constants_).push_back(constant);
        }
    }

    static bool changes_memory(const Outline::Statement &statement)
    {
        return statement.kind == Outline::Statement::Kind::store ||
               (statement.kind == Outline::Statement::Kind::call && statement.call &&
                statement.call->writes_memory);
    }

    // Commands.

    void comment(std::string text)
    {
        Command &command = commands_.emplace_back();
        command.text = std::move(text);
    }
    Term declare(Term symbol, Symbol::Kind kind, Term variable = nullptr, uint32_t node = 0,
                 uint32_t statement = 0)
    {
        Command &command = commands_.emplace_back();
        command.kind = Command::Kind::declare;
        command.symbol = symbol;
        command.is_optional = true;
        command.declared = {kind,
                            t_.name_of(symbol),
                            variable == outline_.memory ? nullptr : variable,
                            symbol->bits == 0,
                            node,
                            statement};
        if (symbol->bits == 0 && !constants_.empty())
        {
            Command &constant = commands_.emplace_back();
            constant.kind = Command::Kind::constants;
            constant.symbol = symbol;
            constant.is_optional = true;
        }
        // What the rules know about all values of a variable.
        if (!variable || variable->bits == 0 || variable->bits > 64 ||
            (variable->zeros | variable->ones) == 0)
            return symbol;
        Command &known = commands_.emplace_back();
        known.kind = Command::Kind::require;
        known.symbol = symbol;
        known.is_optional = true;
        const uint32_t bits = variable->bits;
        known.value =
            t_.equal(t_.bit_and(symbol, t_.number(Number(bits, variable->zeros | variable->ones))),
                     t_.number(Number(bits, variable->ones)));
        return symbol;
    }
    Term define(Term symbol, Term value)
    {
        Command &command = commands_.emplace_back();
        command.kind = Command::Kind::define;
        command.symbol = symbol;
        command.value = value;
        return symbol;
    }
    Term define(const std::string &name, Term value)
    {
        return define(name_state(name, value->bits), value);
    }
    Term name_state(const std::string &name, uint32_t bits)
    {
        return bits == 0 ? t_.memory(to_symbol(name)) : t_.input(to_symbol(name), bits);
    }

    // All at once, or any of them.
    Term join(Op op, std::vector<Term> conditions)
    {
        return conditions.empty()       ? t_.truth(op == Op::bit_and)
               : conditions.size() == 1 ? conditions[0]
                                        : t_.keep(op, 1, std::move(conditions));
    }
    Term choose(Term condition, Term yes, Term no)
    {
        return yes == no ? yes : t_.choose(condition, yes, no);
    }

    // Variables.

    Term new_version(size_t variable)
    {
        Variable &own = variables_[variable];
        return name_state(own.name + "." + std::to_string(own.count++), own.term->bits);
    }
    void change(size_t variable, Term now)
    {
        changes_.emplace_back(variable, current_[variable]);
        current_[variable] = now;
        old_.clear();
    }
    void give(size_t variable, Term value)
    {
        change(variable, define(new_version(variable), value));
    }

    // An expression of the text, with the values that its variables have now.
    Term rename(Term root)
    {
        std::vector<Term> open{root};
        while (!open.empty())
        {
            const Term term = open.back();
            const size_t count = open.size();
            if (old_.count(term) == 0)
                for (Term each : term->of)
                    if (old_.count(each) == 0)
                        open.push_back(each);
            if (open.size() != count)
                continue;
            open.pop_back();
            if (old_.count(term) == 0)
                old_.emplace(term, rename_one(term));
        }
        return old_.at(root);
    }
    Term rename_one(Term term)
    {
        const Terms &from = *outline_.terms;
        if (const auto found = numbers_.find(term); found != numbers_.end())
            return current_[found->second];
        if (term == outline_.stack)
            return stack_;
        std::vector<Term> of;
        for (Term each : term->of)
            of.push_back(old_.at(each));
        switch (term->op)
        {
        case Op::number:
            return t_.number(from.number_of(term));
        case Op::address:
            return make_address(Number(term->bits, term->value));
        case Op::add:
        {
            // The start of a program is 0 when it is always at the same place.
            const auto end =
                std::remove_if(of.begin(), of.end(), [&](Term each)
                               { return each->op == Op::number && t_.number_of(each).is_zero(); });
            of.erase(end, of.end());
            return of.empty()       ? t_.number(Number(term->bits))
                   : of.size() == 1 ? of[0]
                                    : t_.keep(Op::add, term->bits, std::move(of));
        }
        case Op::named:
            return t_.named(from.name_of(term), term->bits, std::move(of));
        case Op::input:
        case Op::memory:
            throw std::logic_error("nobody knows the variable " + from.name_of(term));
        default:
            return t_.keep(term->op, term->bits, std::move(of), term->value);
        }
    }

    // The function.

    void begin()
    {
        if (!code_.is_fixed)
            program_ =
                declare(name_state(program_name_ + ".0", code_.address_bits), Symbol::Kind::moved);
        stack_ = declare(name_state(stack_name_ + ".0", outline_.stack->bits), Symbol::Kind::input,
                         outline_.stack);
        for (size_t variable = 0; variable < variables_.size(); ++variable)
            current_.push_back(
                declare(new_version(variable), Symbol::Kind::input, variables_[variable].term));
        for (const Fixed &each : code_.fixed)
            fix(each);
        reached_[0] = t_.truth(true);
        Incoming first;
        first.way = reached_[0];
        for (const size_t variable : phis_[1])
            first.values.push_back(current_[variable]);
        incoming_[1].push_back(std::move(first));
    }
    // Memory has a value that somebody has given to it. The text has those of registers.
    void fix(const Fixed &fixed)
    {
        if (fixed.kind == Fixed::Kind::place || fixed.kind == Fixed::Kind::constant)
            return;
        const Term address = fixed.kind == Fixed::Kind::slot
                                 ? t_.add(stack_, t_.number(stack_->bits, fixed.address))
                                 : make_address(Number(code_.address_bits, fixed.address));
        const ConstantValue &value = fixed.value;
        Command &command = commands_.emplace_back();
        command.kind = Command::Kind::require;
        command.symbol = current_[0];
        command.is_optional = true;
        command.value =
            t_.equal(t_.keep(Op::load, value.number.bits(), {current_[0], address}),
                     value.is_address ? make_address(value.number) : t_.number(value.number));
    }
    Term make_address(const Number &address)
    {
        // A sum has the number as an operand of its own, and the start of the program as another
        // one.
        return !program_           ? t_.number(address)
               : address.is_zero() ? program_
                                   : t_.add(program_, t_.number(address));
    }

    void enter(uint32_t place)
    {
        const uint32_t node = place - 1;
        const Outline::Node &own = outline_.nodes[node];
        const std::string number = std::to_string(node);
        comment("");
        comment("; Place " + number + ", at 0x" + to_hexadecimal(address_of(own.block)));
        enter_by_ways(place, number);
        for (uint32_t at = 0; at < own.statements.size(); ++at)
            write_statement(own.statements[at], node, at);
        for (uint32_t at = 0; at < own.ways.size(); ++at)
            write_way(own.ways[at], place, number + "." + std::to_string(at));
        if (own.ways.empty())
            comment("; Execution stops here.");
    }
    uint64_t address_of(uint32_t block) const
    {
        const std::vector<Mark> &marks = code_.blocks[block].marks;
        return marks.empty() ? code_.start : marks[0].address;
    }

    void enter_by_ways(uint32_t place, const std::string &number)
    {
        const std::vector<Incoming> &ways = incoming_[place];
        const bool is_ambiguous = graph_.is_ambiguous(place);
        Term again = nullptr;
        if (graph_.is_head(place) || is_ambiguous)
            again =
                declare(name_state("again@" + number, 1), Symbol::Kind::again, nullptr, place - 1);
        std::vector<Term> conditions;
        for (const Incoming &each : ways)
            conditions.push_back(each.way);
        // It can come from a node that is behind this one here.
        if (is_ambiguous)
            conditions.push_back(t_.bit_and(again, reached_[graph_.dominator(place)]));
        reached_[place] = define("reached@" + number, join(Op::bit_or, std::move(conditions)));
        for (size_t at = 0; at < phis_[place].size(); ++at)
        {
            const size_t variable = phis_[place][at];
            const Term symbol = new_version(variable);
            if (again)
                declare(symbol, Symbol::Kind::merged, variables_[variable].term, place - 1);
            Command &command = commands_.emplace_back();
            command.kind = again ? Command::Kind::first : Command::Kind::define;
            command.symbol = symbol;
            command.guard = again;
            command.is_optional = true;
            command.merged.emplace(place, at);
            entered_[place].push_back(symbol);
            change(variable, symbol);
        }
        for (const auto &[variable, value] : edge_values_[place])
            give(variable, value);
    }

    void write_statement(const Outline::Statement &statement, uint32_t node, uint32_t at)
    {
        if (const auto line = statement_lines_.find({node, at}); line != statement_lines_.end())
            comment("; " + to_text(text_.lines[line->second]));
        using Kind = Outline::Statement::Kind;
        if (statement.kind == Kind::assign)
        {
            give(numbers_.at(statement.to.at(0)), rename(statement.value));
            return;
        }
        if (statement.kind == Kind::store)
        {
            const Term address = rename(statement.address), value = rename(statement.value);
            give(0, t_.keep(Op::store, 0, {current_[0], address, value}));
            return;
        }
        if (statement.kind == Kind::call)
        {
            const std::string number = std::to_string(node) + "." + std::to_string(at);
            if (statement.target)
                define("target@" + number, rename(statement.target));
            for (size_t each = 0; each < statement.arguments.size(); ++each)
                define("argument@" + number + "." + std::to_string(each + 1),
                       rename(statement.arguments[each]));
            for (const auto &[place, value] : statement.others)
                define("argument@" + number + "." + code_.name_of(place), rename(value));
        }
        for (Term each : statement.to)
        {
            const size_t variable = numbers_.at(each);
            change(variable, declare(new_version(variable), Symbol::Kind::result, each, node, at));
        }
        if (changes_memory(statement))
            change(0, declare(new_version(0), Symbol::Kind::result, outline_.memory, node, at));
    }

    void write_way(const Outline::Way &way, uint32_t place, const std::string &number)
    {
        const bool is_outside = way.target == Outline::Way::outside;
        std::string text = "; ";
        for (const Ways::Way &each : way.of)
            if (const auto line = way_lines_.find(each); line != way_lines_.end())
            {
                text += to_text(text_.lines[line->second]) + "  ";
                break;
            }
        comment(text + (!is_outside ? "To place " + std::to_string(way.target) + "."
                        : way.jump  ? "To another function."
                                    : "Returns."));
        Term condition = reached_[place];
        if (way.condition)
            condition = t_.bit_and(condition, rename(way.condition));
        const Term symbol = define("way@" + number, condition);
        if (is_outside)
        {
            leave(way, symbol, number);
            return;
        }
        const uint32_t target = way.target + 1;
        std::map<size_t, Term> values;
        for (const Outline::Given &each : way.values)
            if (each.to != each.value)
                values[numbers_.at(each.to)] = rename(each.value);
        const auto find_value = [&](size_t variable)
        {
            const auto found = values.find(variable);
            return found == values.end() ? current_[variable] : found->second;
        };
        if (graph_.goes_back(place, target))
        {
            for (size_t at = 0; at < phis_[target].size(); ++at)
            {
                const Variable &variable = variables_[phis_[target][at]];
                define("next@" + number + "." + variable.name, find_value(phis_[target][at]));
                commands_.back().is_optional = true;
                commands_.back().next.emplace(target, at);
            }
            return;
        }
        Incoming &incoming = incoming_[target].emplace_back();
        incoming.way = symbol;
        for (const size_t variable : phis_[target])
            incoming.values.push_back(find_value(variable));
        if (ways_to_[target] == 1)
            edge_values_[target].assign(values.begin(), values.end());
    }

    void leave(const Outline::Way &way, Term symbol, const std::string &number)
    {
        End end{symbol, current_[0], {}};
        for (size_t at = 0; at < way.results.size(); ++at)
        {
            const auto &[place, value] = way.results[at];
            if (at >= way.result_count)
                define("out@" + number + "." + code_.name_of(place), rename(value));
            else if (way.jump)
                define("passed@" + number + "." + std::to_string(at + 1), rename(value));
            else
                end.results.push_back(rename(value));
        }
        if (way.jump)
            define("jump@" + number, rename(way.jump));
        else
            ends_.push_back(std::move(end));
    }

    // What the caller sees.
    void end()
    {
        comment("");
        comment("; When the function returns:");
        std::vector<Term> conditions;
        for (const End &each : ends_)
            conditions.push_back(each.way);
        define("returned@end", join(Op::bit_or, std::move(conditions)));
        if (ends_.empty())
            return;
        const auto merge = [&](const auto &value_of)
        {
            Term value = value_of(ends_.back());
            for (size_t at = ends_.size() - 1; at-- != 0;)
                value = choose(ends_[at].way, value_of(ends_[at]), value);
            return value;
        };
        size_t count = signature_.results.size();
        for (const End &each : ends_)
            count = std::min(count, each.results.size());
        for (size_t at = 0; at < count; ++at)
            define(count == 1 ? "result@end" : "result@end." + std::to_string(at + 1),
                   merge([&](const End &each) { return each.results[at]; }));
        define("memory@end", merge([](const End &each) { return each.memory; }));
    }

    // For each line: whether execution comes to it.
    std::vector<std::string> list_conditions() const
    {
        // Each place has a block of its own.
        std::map<uint32_t, std::string> by_block;
        std::map<Ways::Way, std::vector<std::string>> by_way;
        for (const uint32_t place : graph_.order())
        {
            if (place == 0)
                continue;
            const Outline::Node &node = outline_.nodes[place - 1];
            by_block.emplace(node.block, t_.name_of(reached_[place]));
            for (size_t at = 0; at < node.ways.size(); ++at)
                for (const Ways::Way &each : node.ways[at].of)
                    by_way[each].push_back("way@" + std::to_string(place - 1) + "." +
                                           std::to_string(at));
        }
        std::vector<std::string> all;
        for (const Line &line : text_.lines)
        {
            std::vector<std::string> names;
            if (line.is_start)
                names.push_back("true");
            else if (line.statement)
                names.push_back(t_.name_of(reached_.at(line.statement->first + 1)));
            else if (!line.ways.empty())
            {
                for (const Ways::Way &each : line.ways)
                    if (const auto found = by_way.find(each); found != by_way.end())
                        for (const std::string &name : found->second)
                            if (std::find(names.begin(), names.end(), name) == names.end())
                                names.push_back(name);
            }
            else if (const auto found = by_block.find(line.node.value_or(none));
                     found != by_block.end())
                names.push_back(found->second);
            std::string &text = all.emplace_back();
            for (const std::string &each : names)
                text += (text.empty() ? "" : " ") + each;
            if (names.size() > 1)
                text = "(or " + text + ")";
        }
        return all;
    }

    // Everything.

    Term merge(const std::vector<Incoming> &ways, size_t at)
    {
        Term value = ways.back().values[at];
        for (size_t way = ways.size() - 1; way-- != 0;)
            value = choose(ways[way].way, ways[way].values[at], value);
        return value;
    }

    // Every command that is not optional, and those that tell something about its symbols. `writer`
    // counts what they have.
    std::vector<bool> find_needed(SolverText &writer)
    {
        std::vector<bool> is_needed(commands_.size(), false);
        std::vector<size_t> open;
        const auto need = [&](size_t at)
        {
            if (!is_needed[at])
                open.push_back(at);
            is_needed[at] = true;
        };
        std::unordered_map<Term, std::vector<size_t>> optional;
        for (size_t at = 0; at < commands_.size(); ++at)
        {
            const Command &each = commands_[at];
            if (each.is_optional)
                optional[each.next ? entered_[each.next->first].at(each.next->second) : each.symbol]
                    .push_back(at);
            else
                need(at);
        }
        std::unordered_set<Term> used;
        while (!open.empty())
        {
            Command &each = commands_[open.back()];
            open.pop_back();
            if (each.merged)
                each.value = merge(incoming_[each.merged->first], each.merged->second);
            std::vector<Term> terms;
            if (each.kind == Command::Kind::constants && program_)
                terms.push_back(program_);
            for (Term term : {each.value, each.guard})
                if (term)
                {
                    writer.count(term);
                    terms.push_back(term);
                }
            while (!terms.empty())
            {
                const Term term = terms.back();
                terms.pop_back();
                if (!used.insert(term).second)
                    continue;
                terms.insert(terms.end(), term->of.begin(), term->of.end());
                if (const auto found = optional.find(term); found != optional.end())
                    std::for_each(found->second.begin(), found->second.end(), need);
            }
        }
        return is_needed;
    }

    Formulas finish()
    {
        SolverText writer(t_, code_.address_bits);
        const std::vector<bool> is_needed = find_needed(writer);
        Formulas result;
        std::string body;
        bool has_constants = false;
        for (size_t at = 0; at < commands_.size(); ++at)
        {
            const Command &each = commands_[at];
            if (!is_needed[at])
                continue;
            if (each.kind == Command::Kind::declare)
                result.symbols.push_back(each.declared);
            if (each.kind == Command::Kind::constants)
            {
                if (!std::exchange(has_constants, true))
                    body += define_constants(writer);
                body += "(assert (has_constants " + t_.name_of(each.symbol) + "))\n";
                continue;
            }
            body += write(each, writer);
        }
        result.text = write_head() + writer.functions() + "\n" + body;
        return result;
    }
    // What a memory has at the addresses of `constants_`, in words where it can be.
    std::string define_constants(SolverText &writer) const
    {
        const uint32_t pointer_size = code_.address_bits / 8;
        const auto at_address = [&](uint64_t address)
        {
            const std::string number = write_number(Number(code_.address_bits, address));
            return program_ ? "(bvadd " + t_.name_of(program_) + " " + number + ")" : number;
        };
        std::string all;
        size_t count = 0;
        for (const Constant *each : constants_)
            for (uint32_t at = 0; at < each->bytes.size();)
            {
                const auto pointer = each->pointers.lower_bound(at);
                const bool is_pointer = pointer != each->pointers.end() && pointer->first == at;
                const uint32_t end = pointer == each->pointers.end() || is_pointer
                                         ? uint32_t(each->bytes.size())
                                         : pointer->first;
                const uint32_t size = is_pointer ? pointer_size : end - at < 8 ? 1 : 8;
                all +=
                    "\n    (= (" + writer.load(size * 8) + " m " + at_address(each->address + at) +
                    ") " +
                    (is_pointer ? at_address(pointer->second)
                                : write_number(Number::from_bytes(each->bytes.data() + at, size))) +
                    ")";
                at += size;
                ++count;
            }
        return "; Nothing changes this data of the program.\n"
               "(define-fun has_constants ((m Memory)) Bool " +
               (count == 1 ? all : "(and" + all + ")") + ")\n";
    }

    std::string write(const Command &command, SolverText &writer) const
    {
        using Kind = Command::Kind;
        if (command.kind == Kind::comment)
            return command.text + "\n";
        if (command.kind == Kind::declare)
            return "(declare-const " + command.declared.name + " " +
                   writer.sort_of(command.symbol->bits) + ")\n";
        std::string text;
        const std::string value = writer.write(command.value, text);
        if (command.kind == Kind::require)
            return text + "(assert " + value + ")\n";
        const std::string &name = t_.name_of(command.symbol);
        if (command.kind == Kind::define)
            return text + "(define-fun " + name + " () " + writer.sort_of(command.symbol->bits) +
                   " " + value + ")\n";
        const std::string guard = writer.write(command.guard, text);
        return text + "(assert (or " + guard + " (= " + name + " " + value + ")))\n";
    }
    std::string write_head() const
    {
        std::string text = "; " + code_.name + " at 0x" + to_hexadecimal(code_.start) + "\n";
        // Those of the text are comments, too.
        const auto add = [&](const Line &line)
        {
            const std::string all = to_text(line);
            text += "; " + all.substr(all.compare(0, 3, "// ") == 0 ? 3 : 0) + "\n";
        };
        std::for_each(text_.fixed.begin(), text_.fixed.end(), add);
        std::for_each(text_.lines.begin(),
                      std::find_if(text_.lines.begin(), text_.lines.end(),
                                   [](const Line &line) { return line.is_start; }),
                      add);
        for (const Constant *each : missing_constants_)
            text += "; The text below does not tell what the program has at 0x" +
                    to_hexadecimal(each->address) + ", because these are " +
                    std::to_string(each->bytes.size()) + " bytes.\n";
        return text +
               ";\n"
               "; What has to hold when execution comes to a place of this function. v1.2 is one of\n"
               "; the values of v1, and a1.0 is what the caller gives for a1. Execution comes to\n"
               "; place 3 when reached@3 is true, and takes the second way from there when way@3.1\n"
               "; is. In a loop, everything belongs to the last round. When this way leads to another\n"
               "; round, next@3.1.v1 is the value of v1 at its start.\n"
               "(set-option :produce-models true)\n"
               "(set-logic QF_AUFBV)\n";
    }

    struct Variable
    {
        Term term = nullptr;
        std::string name;
        // How many of its values have a name.
        uint32_t count = 0;
    };

    const Code &code_;
    const Outline &outline_;
    const Signature &signature_;
    const Text &text_;
    const Graph graph_;
    Terms t_;
    // The first one is memory.
    std::vector<Variable> variables_;
    std::unordered_map<Term, size_t> numbers_;
    std::map<std::pair<uint32_t, uint32_t>, size_t> statement_lines_;
    std::map<Ways::Way, size_t> way_lines_;

    // By their addresses. The others are too large.
    std::vector<const Constant *> constants_, missing_constants_;

    std::vector<Command> commands_;
    std::string stack_name_, program_name_;
    Term stack_ = nullptr, program_ = nullptr;
    // What each variable has now, and what those that were changed had before.
    std::vector<Term> current_;
    std::vector<std::pair<size_t, Term>> changes_;
    // What `rename` has done since the last change.
    std::unordered_map<Term, Term> old_;
    // By the place.
    std::vector<std::vector<Incoming>> incoming_;
    std::vector<std::vector<std::pair<size_t, Term>>> edge_values_;
    std::vector<Term> reached_;
    std::vector<std::vector<size_t>> phis_;
    // The symbols of the variables in `phis_`.
    std::vector<std::vector<Term>> entered_;
    std::vector<uint32_t> ways_to_;
    std::vector<End> ends_;
};
} // namespace

Formulas write_formulas(const Code &code, const Outline &outline, const Signature &signature,
                        const Text &text)
{
    return FormulaWriter(code, outline, signature, text).run();
}

std::string write_question(const Formulas &formulas, const Text &text, size_t line)
{
    if (line >= text.lines.size() || formulas.conditions.at(line).empty())
        throw std::invalid_argument("execution does not come to this line");
    std::string inputs;
    for (const Formulas::Symbol &each : formulas.symbols)
        if (each.kind == Formulas::Symbol::Kind::input && !each.is_memory)
            inputs += (inputs.empty() ? "" : " ") + each.name;
    return "\n; Is there an input with which execution comes to this line?\n; " +
           to_text(text.lines[line]) + "\n(assert " + formulas.conditions[line] +
           ")\n(check-sat)\n" +
           (inputs.empty() ? "" : "; Only after \"sat\".\n(get-value (" + inputs + "))\n");
}
} // namespace chernobog::symbolic
