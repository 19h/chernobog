#pragma once
#include "symbolic/print/formulas.hpp"
#include "symbolic_solver.hpp"
#include "symbolic_text.hpp"

#include <cstring>
#include <memory>
#include <numeric>

// Compares the formulas of a view with what the function does. An execution can be stopped at any
// place. Then every symbol gets the number that it stands for, Z3 calculates the rest, and all of
// that has to be as in the execution.
namespace symbolic_tests
{
// Executes an outline, and keeps the last visit of each node.
class OutlineRun : private Environment
{
  public:
    struct Visit
    {
        // When execution was there, from 1.
        std::vector<size_t> times;
        // Whether it came by a way that goes back, the first time after its dominator.
        bool was_back = false;
        // At the start of the node.
        std::map<std::string, Number> values;
        std::map<std::string, Snapshot::Pointer> memories;
        Snapshot::Pointer memory;
        // Behind each statement.
        std::vector<Snapshot::Pointer> behind;
        std::vector<std::vector<Number>> results;
        // What has a name in the formulas.
        std::map<std::string, Number> defined;
        size_t way = 0;
        // After a way that goes back.
        std::map<std::string, Number> next_values;
        std::map<std::string, Snapshot::Pointer> next_memories;
        Snapshot::Pointer next_memory;

        size_t last() const { return times.empty() ? 0 : times.back(); }
    };

    OutlineRun(const TextSubject &text, const Graph &graph, const Trace &trace, Inputs &inputs)
        : text_(text), outline_(text.outline), code_(text.subject.code), graph_(graph),
          trace_(trace), inputs_(inputs),
          memory_(std::make_shared<Snapshot>(std::make_shared<FirstMemory>(inputs))),
          visits(outline_.nodes.size())
    {
        for (const Outline::Variable &each : outline_.variables)
            if (each.term->bits == 0)
                memories_[name_of(each.term)] = memory_;
            else
                values_.emplace(name_of(each.term), find_start(each));
        values_.emplace(name_of(outline_.stack), Number(outline_.stack->bits, inputs.stack));
        first_values = values_;
        first_memory = memory_;
        distance = shorten(inputs.locate(0));
        // The formulas can tell what is there.
        for (const Constant &each : code_.constants)
            for (size_t at = 0; at < each.bytes.size(); ++at)
                addresses.insert(shorten(inputs.locate(each.address + at)));
        for (const Fixed &each : code_.fixed)
            for (uint32_t at = 0; at < each.size() && each.kind != Fixed::Kind::place; ++at)
                addresses.insert(
                    shorten(each.address + at + (is_in_program(each) ? distance : inputs.stack)));
    }

    // Until so many nodes were executed, or to the end. Nothing else happens when the recorded
    // calls end before. Returns the number of nodes.
    size_t run(size_t most)
    {
        uint32_t node = 0;
        bool is_back = false;
        for (size_t count = 0;; ++count)
        {
            if (count == most)
                return count;
            if (!visit(node, count + 1, is_back))
                return count;
            const Outline::Node &own = outline_.nodes[node];
            if (own.ways.empty())
            {
                has_ended = true;
                return count + 1;
            }
            const Outline::Way &way = own.ways[visits[node].way];
            if (way.target == Outline::Way::outside)
            {
                has_ended = true;
                has_returned = !way.jump;
                return count + 1;
            }
            is_back = graph_.goes_back(node + 1, way.target + 1);
            if (is_back)
            {
                Visit &now = visits[node];
                now.next_values = values_;
                now.next_memories = memories_;
                now.next_memory = memory_;
                memory_ = std::make_shared<Snapshot>(memory_);
            }
            node = way.target;
        }
    }

  private:
    const TextSubject &text_;
    const Outline &outline_;
    const Code &code_;
    const Graph &graph_;
    const Trace &trace_;
    Inputs &inputs_;
    std::shared_ptr<Snapshot> memory_;
    std::map<std::string, Number> values_;
    std::map<std::string, Snapshot::Pointer> memories_;
    std::map<std::pair<uint32_t, uint32_t>, size_t> obtained_;
    size_t calls_ = 0;

  public:
    std::vector<Visit> visits;
    std::map<std::string, Number> first_values;
    Snapshot::Pointer first_memory;
    // All that something has read or written.
    std::set<uint64_t> addresses;
    std::vector<Called> named_values;
    // At the end, by their names in the formulas.
    std::map<std::string, Number> results;
    Snapshot::Pointer last_memory;
    // How far the program is from its place in the database.
    uint64_t distance = 0;
    bool has_ended = false, has_returned = false;

  private:
    const std::string &name_of(Term term) const { return outline_.terms->name_of(term); }

    Number find_start(const Outline::Variable &variable) const
    {
        const uint32_t bits = variable.term->bits;
        if (variable.place && variable.kind == Outline::Variable::Kind::parameter)
            for (size_t at = 0; at < text_.subject.registers.size(); ++at)
                if (const Place &whole = text_.subject.registers[at]->place;
                    whole.contains(*variable.place))
                    return resize(shift_right(inputs_.registers[at],
                                              (variable.place->offset - whole.offset) * 8),
                                  bits);
        // Nobody reads it before it gets a value.
        return Number(bits, bits > 64 ? 0 : variable.term->ones);
    }
    static Number resize(const Number &value, uint32_t bits)
    {
        return bits <= value.bits() ? extract(value, 0, bits) : zero_extend(value, bits);
    }
    uint64_t shorten(uint64_t address) const { return address & mask_of(code_.address_bits); }

    Number evaluate(Term term)
    {
        Evaluation evaluation(*outline_.terms, *this);
        return evaluation.value_of(term);
    }
    void write(uint64_t address, uint8_t value)
    {
        memory_->write(shorten(address), value);
        addresses.insert(shorten(address));
    }

    // False when the recorded calls end before.
    bool visit(uint32_t node, size_t time, bool is_back)
    {
        const Outline::Node &own = outline_.nodes[node];
        Visit &now = visits[node];
        const uint32_t dominator = graph_.dominator(node + 1);
        const size_t before = dominator == 0 ? 0 : visits[dominator - 1].last();
        if (now.last() <= before)
            now.was_back = is_back;
        now.times.push_back(time);
        now.values = values_;
        now.memories = memories_;
        now.memory = memory_;
        now.behind.clear();
        now.results.clear();
        now.defined.clear();
        now.next_memory.reset();
        memory_ = std::make_shared<Snapshot>(memory_);
        const std::string number = std::to_string(node) + ".";
        for (size_t at = 0; at < own.statements.size(); ++at)
        {
            if (!execute(own.statements[at], now, number + std::to_string(at)))
                return false;
            std::vector<Number> values;
            for (Term each : own.statements[at].to)
                values.push_back(each->bits == 0 ? Number(1) : values_.at(name_of(each)));
            now.results.push_back(std::move(values));
            now.behind.push_back(memory_);
            memory_ = std::make_shared<Snapshot>(memory_);
        }
        if (!own.ways.empty())
            leave(own, now, number);
        return true;
    }

    bool execute(const Outline::Statement &statement, Visit &now, const std::string &number)
    {
        using Kind = Outline::Statement::Kind;
        switch (statement.kind)
        {
        case Kind::assign:
            give(statement.to.at(0), statement.value);
            break;
        case Kind::store:
        {
            const uint64_t address = evaluate(statement.address).low();
            const Number value = evaluate(statement.value);
            for (uint32_t at = 0; at < value.bits() / 8; ++at)
                write(address + at, uint8_t(extract(value, at * 8, 8).low()));
            break;
        }
        case Kind::obtain:
        {
            const std::pair<uint32_t, uint32_t> step(statement.block, statement.step);
            const auto found = trace_.outside.find(step);
            const size_t count = obtained_[step]++;
            if (found == trace_.outside.end() || count >= found->second.size())
                return false;
            for (Term each : statement.to)
                values_.insert_or_assign(name_of(each), resize(found->second[count], each->bits));
            break;
        }
        case Kind::call:
        {
            if (calls_ == trace_.calls.size())
                return false;
            const Trace::Called &called = trace_.calls[calls_++];
            if (statement.target)
                now.defined.emplace("target@" + number, evaluate(statement.target));
            for (size_t at = 0; at < statement.arguments.size(); ++at)
                now.defined.emplace("argument@" + number + "." + std::to_string(at + 1),
                                    evaluate(statement.arguments[at]));
            for (const auto &[place, value] : statement.others)
                now.defined.emplace("argument@" + number + "." + code_.name_of(place),
                                    evaluate(value));
            for (size_t at = 0; at < statement.to.size(); ++at)
            {
                const MaybeNumber value = called.registers.read(statement.places.at(at));
                const uint32_t bits = statement.to[at]->bits;
                values_.insert_or_assign(name_of(statement.to[at]),
                                         value ? resize(*value, bits) : Number(bits));
            }
            for (const auto &[address, value] : called.writes)
                write(address, value);
            break;
        }
        }
        return true;
    }
    void give(Term to, Term value)
    {
        if (to->bits != 0)
            values_.insert_or_assign(name_of(to), evaluate(value));
        else
            memories_[name_of(to)] =
                value == outline_.memory ? memory_ : memories_.at(name_of(value));
    }

    void leave(const Outline::Node &own, Visit &now, const std::string &number)
    {
        std::vector<size_t> taken;
        for (size_t at = 0; at < own.ways.size(); ++at)
            if (!own.ways[at].condition || !evaluate(own.ways[at].condition).is_zero())
                taken.push_back(at);
        if (taken.size() != 1)
            throw std::runtime_error(std::to_string(taken.size()) + " ways at once");
        now.way = taken[0];
        const Outline::Way &way = own.ways[now.way];
        if (way.target == Outline::Way::outside)
        {
            const std::string name = number + std::to_string(now.way);
            for (size_t at = 0; at < way.results.size(); ++at)
            {
                const auto &[place, value] = way.results[at];
                const std::string place_name = "." + std::to_string(at + 1);
                if (at >= way.result_count)
                    now.defined.emplace("out@" + name + "." + code_.name_of(place),
                                        evaluate(value));
                else if (way.jump)
                    now.defined.emplace("passed@" + name + place_name, evaluate(value));
                else
                    results.emplace("result@end" + (way.result_count == 1 ? "" : place_name),
                                    evaluate(value));
            }
            if (way.jump)
                now.defined.emplace("jump@" + name, evaluate(way.jump));
            last_memory = memory_;
            return;
        }
        // All at once.
        const auto values = values_;
        const auto memories = memories_;
        std::vector<std::pair<Term, Number>> given;
        for (const Outline::Given &each : way.values)
            if (each.to->bits != 0)
                given.emplace_back(each.to, evaluate(each.value));
            else
                memories_[name_of(each.to)] =
                    each.value == outline_.memory ? memory_ : memories.at(name_of(each.value));
        for (const auto &[to, value] : given)
            values_.insert_or_assign(name_of(to), value);
    }

    // For the expressions.

    Number input(const std::string &name, uint32_t) override { return values_.at(name); }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        addresses.insert(shorten(address));
        const Snapshot &from =
            memory == name_of(outline_.memory) ? *memory_ : *memories_.at(memory);
        return from.read(shorten(address)).value();
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        const Number value = inputs_.named(name, bits, of);
        named_values.push_back({name, of, value});
        return value;
    }
    uint64_t locate(uint64_t address) override { return inputs_.locate(address); }
};

// The formulas of a text, read by Z3.
class FormulaCheck
{
  public:
    struct Numbers
    {
        std::atomic<size_t> texts{0}, symbols{0}, stops{0}, ends{0}, first{0}, again{0}, defined{0},
            known{0}, reached{0}, not_reached{0}, next{0};
    };

    FormulaCheck(const TextSubject &text, Numbers &numbers, Random &random)
        : text_(text), numbers_(numbers), graph_(make_graph_of(text.outline)),
          formulas_(write_formulas(text.subject.code, text.outline, text.signature, text.written))
    {
        read();
        read_question(random.below(uint32_t(text.written.lines.size())));
        ++numbers_.texts;
        numbers_.symbols += formulas_.symbols.size();
    }

    const std::string &text() const { return formulas_.text; }

    // What is wrong, or nothing.
    std::string compare(const Trace &trace, Inputs &inputs, Random &random)
    {
        try
        {
            OutlineRun all(text_, graph_, trace, inputs);
            const size_t count = all.run(trace.visits.size() * 2 + 10);
            if (count == 0)
                return "";
            if (all.has_ended)
                compare(all, true);
            // Otherwise it has stopped in the middle of a node.
            if (const size_t stop = 1 + random.below(uint32_t(count));
                stop != count || !all.has_ended)
            {
                OutlineRun part(text_, graph_, trace, inputs);
                part.run(stop);
                compare(part, false);
            }
            return "";
        }
        catch (const z3::exception &problem)
        {
            return std::string("Z3: ") + problem.msg();
        }
        catch (const std::exception &problem)
        {
            return problem.what();
        }
    }

  private:
    using Symbol = Formulas::Symbol;

    [[noreturn]] static void fail(const std::string &problem) { throw std::runtime_error(problem); }

    // The same as in the formulas: the first node stands before the function.
    static Graph make_graph_of(const Outline &outline)
    {
        std::vector<std::vector<uint32_t>> next{{1}};
        for (const Outline::Node &node : outline.nodes)
        {
            std::set<uint32_t> targets;
            std::vector<uint32_t> &all = next.emplace_back();
            for (const Outline::Way &way : node.ways)
                if (way.target != Outline::Way::outside && targets.insert(way.target).second)
                    all.push_back(way.target + 1);
        }
        return Graph(std::move(next));
    }

    // Z3 only tells what a text requires. So every definition becomes the operand of a function
    // that means nothing.
    void read()
    {
        std::string text = formulas_.text;
        std::set<uint32_t> sizes;
        std::string probes;
        const std::string start = "(define-fun ";
        for (size_t at = text.find(start); at != text.npos; at = text.find(start, at + 1))
        {
            const size_t from = at + start.size();
            const size_t end =
                text[from] == '|' ? text.find('|', from + 1) + 1 : text.find(' ', from);
            const std::string name = text.substr(from, end - from);
            if (text.compare(end, 4, " () ") != 0 || name.compare(0, 2, "t@") == 0)
                continue;
            const size_t sort = end + 4;
            uint32_t bits = 1;
            if (text.compare(sort, 6, "Memory") == 0)
                bits = 0;
            else if (text.compare(sort, 10, "(_ BitVec ") == 0)
                bits = uint32_t(std::stoul(text.substr(sort + 10)));
            sizes.insert(bits);
            probes += "(assert (probe@" + std::to_string(bits) + " " + name + "))\n";
            names_.push_back(name);
        }
        const std::vector<Line> &lines = text_.written.lines;
        if (formulas_.conditions.size() != lines.size())
            fail("another number of lines");
        sizes.insert(1);
        for (size_t at = 0; at < lines.size(); ++at)
        {
            const Line &line = lines[at];
            const std::string &condition = formulas_.conditions[at];
            if (condition.empty() ==
                (line.is_start || line.statement || !line.ways.empty() || line.node))
                fail("line " + std::to_string(at + 1) + " has the condition \"" + condition + "\"");
            if (condition.empty())
                continue;
            probes += "(assert (probe@1 " + condition + "))\n";
            names_.push_back("line " + std::to_string(at));
        }
        for (const uint32_t bits : sizes)
            text += "(declare-fun probe@" + std::to_string(bits) + " (" +
                    (bits == 0   ? "Memory"
                     : bits == 1 ? "Bool"
                                 : "(_ BitVec " + std::to_string(bits) + ")") +
                    ") Bool)\n";
        const z3::expr_vector all = context_.parse_string((text + probes).c_str());
        size_t count = 0;
        for (const z3::expr &each : all)
            if (each.is_app() && each.decl().name().str().compare(0, 6, "probe@") == 0)
                definitions_.emplace(names_.at(count++), each.arg(0));
            else
                required_.push_back(each);
        if (count != names_.size())
            fail("definitions are missing");
        for (const Symbol &each : formulas_.symbols)
        {
            symbols_.emplace(plain(each.name), &each);
            if (each.kind == Symbol::Kind::merged)
                find_next(each);
        }
        size_t next = 0;
        for (const auto &[name, value] : definitions_)
            next += plain(name).compare(0, 5, "next@") == 0;
        if (next != std::accumulate(next_.begin(), next_.end(), size_t(0),
                                    [](size_t sum, const auto &each)
                                    { return sum + each.second.size(); }))
            fail("there are values for other rounds of nothing");
        for (const z3::expr &each : all)
            collect(each);
    }
    // Every way back to the node of a symbol gives its variable a value.
    void find_next(const Symbol &symbol)
    {
        const std::string name = plain(symbol.name);
        for (uint32_t node = 0; node < text_.outline.nodes.size(); ++node)
            for (size_t at = 0; at < text_.outline.nodes[node].ways.size(); ++at)
                if (const uint32_t target = text_.outline.nodes[node].ways[at].target;
                    target == symbol.node && graph_.is_reached(node + 1) &&
                    graph_.goes_back(node + 1, target + 1))
                    next_[{node, at}].emplace_back(&symbol,
                                                   definition("next@" + std::to_string(node) + "." +
                                                              std::to_string(at) + "." +
                                                              name.substr(0, name.rfind('.'))));
    }
    // Whether execution can come to a line is the last thing that a text requires then.
    void read_question(size_t line)
    {
        const std::string number = std::to_string(line);
        std::string question;
        try
        {
            question = write_question(formulas_, text_.written, line);
        }
        catch (const std::invalid_argument &)
        {
            if (!formulas_.conditions[line].empty())
                fail("nobody can ask for line " + number);
            return;
        }
        const z3::expr_vector all = context_.parse_string((formulas_.text + question).c_str());
        if (all.size() != required_.size() + 1 ||
            !z3::eq(all.back(), definitions_.at("line " + number)))
            fail("another question for line " + number);
    }
    // Whether execution was there, and nothing that matters for it has happened afterwards.
    bool was_at(const OutlineRun &run, const Line &line) const
    {
        if (line.is_start)
            return true;
        if (line.statement)
            return is_current(run, line.statement->first);
        for (uint32_t node = 0; node < run.visits.size(); ++node)
        {
            const Outline::Node &own = text_.outline.nodes[node];
            if (!is_current(run, node))
                continue;
            if (line.ways.empty() && line.node == own.block)
                return true;
            if (own.ways.empty())
                continue;
            for (const Ways::Way &each : own.ways[run.visits[node].way].of)
                for (const Ways::Way &other : line.ways)
                    if (!(each < other) && !(other < each))
                        return true;
        }
        return false;
    }

    void collect(const z3::expr &root)
    {
        std::vector<z3::expr> open{root};
        while (!open.empty())
        {
            const z3::expr each = open.back();
            open.pop_back();
            if (!each.is_app() || !seen_.insert(each.id()).second)
                continue;
            for (const z3::expr &operand : each.args())
                open.push_back(operand);
            const z3::func_decl function = each.decl();
            const std::string name = function.name().str();
            if (function.decl_kind() != Z3_OP_UNINTERPRETED || name.compare(0, 6, "probe@") == 0)
                continue;
            const bool is_symbol = symbols_.count(name) != 0;
            (is_symbol ? functions_ : operations_).emplace(name, function);
            if (!is_symbol && name.find_last_of('@') == name.npos)
                fail("nobody knows the symbol " + name);
        }
    }

    // Execution was there after the last visit of its dominator, and that holds for this one, too.
    bool is_current(const OutlineRun &run, uint32_t node) const
    {
        for (;;)
        {
            const uint32_t dominator = graph_.dominator(node + 1);
            if (dominator == Graph::none || run.visits[node].times.empty())
                return false;
            if (dominator == 0)
                return true;
            if (run.visits[node].last() <= run.visits[dominator - 1].last())
                return false;
            node = dominator - 1;
        }
    }
    bool was_again(const OutlineRun &run, uint32_t node) const
    {
        const OutlineRun::Visit &visit = run.visits[node];
        const uint32_t dominator = graph_.dominator(node + 1);
        const size_t before = dominator == 0 ? 0 : run.visits[dominator - 1].last();
        if (visit.was_back || std::count_if(visit.times.begin(), visit.times.end(),
                                            [&](size_t time) { return time > before; }) > 1)
            return true;
        // In a loop with several entries, execution can have been at those before it later.
        const std::vector<uint32_t> between = graph_.list_between(node + 1);
        return graph_.is_ambiguous(node + 1) &&
               std::any_of(between.begin(), between.end(), [&](uint32_t each)
                           { return run.visits[each - 1].last() > visit.last(); });
    }

    z3::expr make_number(const Number &value)
    {
        return symbolic_tests::make_number(context_, value);
    }
    z3::expr make_address(uint64_t address)
    {
        return context_.bv_val(address, text_.subject.code.address_bits);
    }
    z3::expr make_memory(const OutlineRun &run, const Snapshot &memory)
    {
        z3::expr value = z3::const_array(context_.bv_sort(text_.subject.code.address_bits),
                                         context_.bv_val(0, 8));
        for (const uint64_t address : run.addresses)
            value = z3::store(value, make_address(address),
                              context_.bv_val(unsigned(memory.read(address).value()), 8));
        return value;
    }

    // Everything has its number, and nothing has two.
    class Solution
    {
      public:
        Solution(z3::context &context, const std::map<std::string, z3::func_decl> &functions)
            : model_(context), functions_(functions)
        {
        }
        bool has(const std::string &name) const { return given_.count(name) != 0; }
        void give(const std::string &name, z3::expr value)
        {
            if (!given_.insert(name).second)
                fail(name + " has two values");
            if (const auto found = functions_.find(name); found != functions_.end())
            {
                z3::func_decl function = found->second;
                model_.add_const_interp(function, value);
            }
        }
        z3::expr evaluate(const z3::expr &value) const { return model_.eval(value, true); }
        z3::model &model() { return model_; }

      private:
        z3::model model_;
        const std::map<std::string, z3::func_decl> &functions_;
        std::set<std::string> given_;
    };

    void compare(const OutlineRun &run, bool has_ended)
    {
        ++numbers_.stops;
        numbers_.ends += has_ended;
        Solution solution(context_, functions_);
        give_operations(solution.model(), operations_, run.named_values);
        for (const Symbol &each : formulas_.symbols)
            give_symbol(run, each, solution);
        // What holds where execution comes to a loop for the first time.
        for (const z3::expr &each : required_)
            if (const Symbol *merged = find_merged(each))
                give_first(run, *merged, each, solution);
        for (const Symbol &each : formulas_.symbols)
            if (!solution.has(plain(each.name)))
                fail("nothing tells what " + each.name + " is the first time");
        for (const z3::expr &each : required_)
            if (!find_merged(each) && matters(run, each) && !solution.evaluate(each).is_true())
                fail("this does not hold: " + each.to_string());
        for (uint32_t node = 0; node < run.visits.size(); ++node)
            compare_node(run, node, has_ended, solution);
        // Many lines have the same condition.
        std::map<unsigned, bool> known;
        for (size_t line = 0; line < text_.written.lines.size(); ++line)
        {
            const auto condition = definitions_.find("line " + std::to_string(line));
            if (condition == definitions_.end())
                continue;
            const bool expected = was_at(run, text_.written.lines[line]);
            if (!expected && !has_ended)
                continue;
            ++(expected ? numbers_.reached : numbers_.not_reached);
            const auto [found, is_new] = known.try_emplace(condition->second.id(), false);
            if (is_new)
                found->second = solution.evaluate(condition->second).is_true();
            if (found->second != expected)
                fail("execution was " + std::string(expected ? "" : "not ") + "at line " +
                     std::to_string(line + 1));
        }
        if (has_ended)
            compare_end(run, solution);
    }

    // `program.0` has no term, and memory has none either.
    void give_symbol(const OutlineRun &run, const Symbol &symbol, Solution &solution)
    {
        const std::string name = plain(symbol.name);
        const std::string variable =
            symbol.term ? text_.outline.terms->name_of(symbol.term) : std::string();
        // Whatever the rules for terms allow.
        const auto give_any = [&]
        {
            const uint32_t bits = symbol.is_memory ? 0 : symbol.term ? symbol.term->bits : 1;
            solution.give(
                name,
                symbol.is_memory
                    ? make_memory(run, *run.first_memory)
                    : make_number(Number(bits, symbol.term && bits <= 64 ? symbol.term->ones : 0)));
        };
        switch (symbol.kind)
        {
        case Symbol::Kind::input:
            solution.give(name, symbol.is_memory ? make_memory(run, *run.first_memory)
                                                 : make_number(run.first_values.at(variable)));
            break;
        case Symbol::Kind::moved:
            solution.give(name, make_address(run.distance));
            break;
        case Symbol::Kind::again:
            solution.give(name, context_.bool_val(is_current(run, symbol.node) &&
                                                  was_again(run, symbol.node)));
            break;
        case Symbol::Kind::result:
        {
            const OutlineRun::Visit &visit = run.visits[symbol.node];
            if (visit.times.empty())
                give_any();
            else if (symbol.is_memory)
                solution.give(name, make_memory(run, *visit.behind.at(symbol.statement)));
            else
            {
                const auto &to = text_.outline.nodes[symbol.node].statements[symbol.statement].to;
                const size_t at = size_t(std::find(to.begin(), to.end(), symbol.term) - to.begin());
                solution.give(name, make_number(visit.results.at(symbol.statement).at(at)));
            }
            break;
        }
        case Symbol::Kind::merged:
            // Otherwise, the formulas have to tell it.
            if (is_current(run, symbol.node) && was_again(run, symbol.node))
            {
                ++numbers_.again;
                solution.give(name, symbol.is_memory
                                        ? make_memory(run, entry_memory(run, symbol))
                                        : make_number(run.visits[symbol.node].values.at(variable)));
            }
            break;
        }
    }

    // `(or again (= symbol value))`.
    const Symbol *find_merged(const z3::expr &required) const
    {
        if (!required.is_or() || required.num_args() != 2 || !required.arg(1).is_eq() ||
            !required.arg(0).is_const() || !required.arg(1).arg(0).is_const())
            return nullptr;
        const auto guard = symbols_.find(required.arg(0).decl().name().str());
        const auto found = symbols_.find(required.arg(1).arg(0).decl().name().str());
        if (guard == symbols_.end() || found == symbols_.end() ||
            guard->second->kind != Symbol::Kind::again ||
            found->second->kind != Symbol::Kind::merged)
            return nullptr;
        if (guard->second->node != found->second->node)
            fail("a value belongs to another loop");
        return found->second;
    }
    void give_first(const OutlineRun &run, const Symbol &symbol, const z3::expr &required,
                    Solution &solution)
    {
        const std::string name = plain(symbol.name);
        if (solution.has(name))
            return;
        solution.give(name, solution.evaluate(required.arg(1).arg(1)));
        if (!is_current(run, symbol.node))
            return;
        ++numbers_.first;
        const z3::expr value = functions_.at(name)();
        if (symbol.is_memory)
            compare_memory(run, value, entry_memory(run, symbol), solution, name);
        else
            compare_number(
                value, run.visits[symbol.node].values.at(text_.outline.terms->name_of(symbol.term)),
                solution, name);
    }
    const Snapshot &entry_memory(const OutlineRun &run, const Symbol &symbol) const
    {
        const OutlineRun::Visit &visit = run.visits[symbol.node];
        return symbol.term ? *visit.memories.at(text_.outline.terms->name_of(symbol.term))
                           : *visit.memory;
    }

    // Whether a requirement is about a place where execution was.
    bool matters(const OutlineRun &run, const z3::expr &required)
    {
        std::vector<z3::expr> open{required};
        bool is_known = true;
        while (!open.empty())
        {
            const z3::expr each = open.back();
            open.pop_back();
            for (const z3::expr &operand : each.args())
                open.push_back(operand);
            if (const auto found = symbols_.find(each.decl().name().str());
                found != symbols_.end() && found->second->kind != Symbol::Kind::input)
                is_known &= is_current(run, found->second->node);
        }
        numbers_.known += is_known;
        return is_known;
    }

    void compare_number(const z3::expr &value, const Number &expected, const Solution &solution,
                        const std::string &name)
    {
        ++numbers_.defined;
        if (const z3::expr found = solution.evaluate(value); !z3::eq(found, make_number(expected)))
            fail(name + " is " + found.to_string() + " instead of 0x" + expected.to_text());
    }
    void compare_memory(const OutlineRun &run, const z3::expr &value, const Snapshot &expected,
                        const Solution &solution, const std::string &name)
    {
        ++numbers_.defined;
        for (const uint64_t address : run.addresses)
            if (const z3::expr found = solution.evaluate(z3::select(value, make_address(address)));
                !z3::eq(found, context_.bv_val(unsigned(expected.read(address).value()), 8)))
                fail(name + " has " + found.to_string() + " at " + std::to_string(address) +
                     " instead of " + std::to_string(expected.read(address).value()));
    }
    const z3::expr &definition(const std::string &name) const
    {
        const auto found = definitions_.find(to_symbol(name));
        if (found == definitions_.end())
            fail("there is no " + name);
        return found->second;
    }

    void compare_node(const OutlineRun &run, uint32_t node, bool has_ended,
                      const Solution &solution)
    {
        const std::string number = std::to_string(node);
        const bool is_here = is_current(run, node);
        // Otherwise, the formulas can be further than the execution.
        if (!is_here && (!has_ended || !graph_.is_reached(node + 1)))
            return;
        compare_number(definition("reached@" + number), Number(1, is_here), solution,
                       "reached@" + number);
        for (size_t at = 0; at < text_.outline.nodes[node].ways.size(); ++at)
        {
            const std::string name = "way@" + number + "." + std::to_string(at);
            compare_number(definition(name), Number(1, is_here && at == run.visits[node].way),
                           solution, name);
        }
        if (!is_here)
            return;
        const OutlineRun::Visit &visit = run.visits[node];
        for (const auto &[name, value] : visit.defined)
            compare_number(definition(name), value, solution, name);
        // The last way can be one that execution did not take anymore.
        const auto next = next_.find({node, visit.way});
        if (next == next_.end() || !visit.next_memory)
            return;
        for (const auto &[symbol, value] : next->second)
        {
            ++numbers_.next;
            const std::string name = "the value for another round of " + symbol->name;
            const std::string variable =
                symbol->term ? text_.outline.terms->name_of(symbol->term) : std::string();
            if (!symbol->is_memory)
                compare_number(value, visit.next_values.at(variable), solution, name);
            else
                compare_memory(run, value,
                               symbol->term ? *visit.next_memories.at(variable)
                                            : *visit.next_memory,
                               solution, name);
        }
    }
    void compare_end(const OutlineRun &run, const Solution &solution)
    {
        compare_number(definition("returned@end"), Number(1, run.has_returned), solution,
                       "returned@end");
        if (!run.has_returned)
            return;
        for (const auto &[name, value] : run.results)
            compare_number(definition(name), value, solution, name);
        compare_memory(run, definition("memory@end"), *run.last_memory, solution, "memory@end");
    }

    const TextSubject &text_;
    Numbers &numbers_;
    const Graph graph_;
    const Formulas formulas_;
    z3::context context_;
    std::vector<std::string> names_;
    std::map<std::string, z3::expr> definitions_;
    std::vector<z3::expr> required_;
    // For each way back: the symbols that get a value, and those values.
    std::map<std::pair<uint32_t, size_t>, std::vector<std::pair<const Symbol *, z3::expr>>> next_;
    // Without the quotes that some names need.
    std::map<std::string, const Symbol *> symbols_;
    std::map<std::string, z3::func_decl> functions_;
    // Those that are no symbols.
    std::map<std::string, z3::func_decl> operations_;
    std::set<unsigned> seen_;
};

// Compares the formulas of some texts with some of their executions.
class FormulaChecks
{
  public:
    // Of so many texts, one is used.
    FormulaChecks(FormulaCheck::Numbers &numbers, uint64_t seed, uint32_t one_in)
        : numbers_(numbers), random_{seed}, one_in_(one_in)
    {
    }

    std::string operator()(const TextSubject &text, const Trace &trace, Inputs &inputs)
    {
        const auto [found, is_new] = all_.try_emplace(&text);
        if (is_new && random_.happens(one_in_))
            try
            {
                found->second = std::make_unique<FormulaCheck>(text, numbers_, random_);
            }
            catch (const z3::exception &problem)
            {
                return std::string("formulas, Z3: ") + problem.msg();
            }
            catch (const std::exception &problem)
            {
                return std::string("formulas: ") + problem.what();
            }
        if (!found->second)
            return "";
        const std::string problem = found->second->compare(trace, inputs, random_);
        return problem.empty() ? "" : "formulas: " + problem + "\n" + found->second->text();
    }

  private:
    FormulaCheck::Numbers &numbers_;
    Random random_;
    uint32_t one_in_;
    std::map<const TextSubject *, std::unique_ptr<FormulaCheck>> all_;
};

inline void print(const FormulaCheck::Numbers &numbers)
{
    std::printf(
        "formulas: %zu texts with %zu symbols; %zu executions, %zu of them to the end, with "
        "%zu values from the first round of a loop, %zu from later ones, and %zu for the next one; "
        "%zu values and %zu facts are right; execution was at a line %zu times, and not there %zu "
        "times\n",
        numbers.texts.load(), numbers.symbols.load(), numbers.stops.load(), numbers.ends.load(),
        numbers.first.load(), numbers.again.load(), numbers.next.load(), numbers.defined.load(),
        numbers.known.load(), numbers.reached.load(), numbers.not_reached.load());
}
} // namespace symbolic_tests
