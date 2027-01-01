// Models of functions whose source says what they calculate: tests/fixtures/symbolic/samples.c,
// without optimization and with it. Z3 proves the results of those without loops. The others are
// executed next to their source, with more rounds than the recorded runs have.
#include "symbolic/explore/insert.hpp"
#include "symbolic/explore/model_machine.hpp"
#include "symbolic/recordings/function_check.hpp"
#include "symbolic_pair.hpp"

#include <random>

using namespace symbolic_tests;

namespace
{
// Where the program is while a model is executed.
constexpr uint64_t moved = 0x10000;

using Memory = std::map<uint64_t, uint8_t>;

uint64_t read(const Memory &memory, uint64_t address, uint32_t bytes)
{
    uint64_t value = 0;
    for (uint32_t at = 0; at < bytes; ++at)
        value |= uint64_t(memory.at(address + at)) << at * 8;
    return value;
}
void write(Memory &memory, uint64_t address, uint64_t value, uint32_t bytes)
{
    for (uint32_t at = 0; at < bytes; ++at)
        memory[address + at] = uint8_t(value >> at * 8);
}

class FirstMemory : public Snapshot
{
  public:
    explicit FirstMemory(Memory memory) : Snapshot(nullptr), memory_(std::move(memory)) {}
    Byte read(uint64_t address) const override
    {
        const auto found = memory_.find(address);
        return found == memory_.end() ? std::nullopt : Byte(found->second);
    }

  private:
    Memory memory_;
};

// For functions that call nothing. Nobody knows more than the arguments and some memory.
class Alone : public Outside
{
  public:
    MaybeNumber named(const std::string &, uint32_t, const std::vector<Number> &) override
    {
        return std::nullopt;
    }
    uint64_t locate(uint64_t address) override { return address + moved; }
    MaybeNumber invent(uint32_t, const std::string &, uint32_t) override { return std::nullopt; }
    Snapshot::Pointer call(uint32_t, const Effect &, Evaluation &, const Snapshot::Pointer &memory,
                           std::vector<MaybeNumber> &) override
    {
        check(false, "nothing is called");
        return memory;
    }
};

class Sample
{
  public:
    Sample(std::string title, const Code &function)
        : name(std::move(title)), code(function), description(describe(function)),
          model(*description.model), t(model.terms), reached_(model.nodes.size())
    {
    }

    Place place_of(const char *name_of_register) const
    {
        for (const Register &each : code.registers)
            if (each.name == name_of_register)
                return each.place;
        throw std::logic_error(std::string("no register ") + name_of_register);
    }
    Term input(const char *name_of_register, uint32_t bits)
    {
        return t.resize(model.start.read(place_of(name_of_register)), bits);
    }
    Term result(uint32_t node, uint32_t bits)
    {
        return t.resize(model.nodes[node].end->read(place_of("rax")), bits);
    }

    // What the processor says, in the result. Each execution has another input for it.
    Term find_outside(const std::string &what)
    {
        std::set<Term> seen;
        std::vector<Term> next{result(list_ends().at(0), 64)};
        while (!next.empty())
        {
            const Term term = next.back();
            next.pop_back();
            if (!seen.insert(term).second)
                continue;
            if (term->op == Op::input && t.name_of(term).rfind(what + "@", 0) == 0)
                return term;
            next.insert(next.end(), term->of.begin(), term->of.end());
        }
        throw std::logic_error("the result of " + name + " has no " + what);
    }

    // The nodes after which nothing in the function comes.
    std::vector<uint32_t> list_ends() const
    {
        std::vector<uint32_t> ends;
        for (uint32_t node = 0; node < model.nodes.size(); ++node)
            if (model.nodes[node].is_reached && model.nodes[node].edges.empty())
                ends.push_back(node);
        return ends;
    }
    std::vector<uint32_t> list_loops() const
    {
        std::set<uint32_t> starts;
        for (const ModelNode &node : model.nodes)
            for (const ModelEdge &edge : node.edges)
                if (node.is_reached && edge.goes_back)
                    starts.insert(edge.target);
        return {starts.begin(), starts.end()};
    }
    std::vector<std::pair<uint32_t, const Effect *>> list_calls() const
    {
        std::vector<std::pair<uint32_t, const Effect *>> calls;
        for (uint32_t node = 0; node < model.nodes.size(); ++node)
            for (const Effect &effect : model.nodes[node].effects)
                if (model.nodes[node].is_reached && effect.kind == Effect::Kind::call)
                    calls.emplace_back(node, &effect);
        return calls;
    }

    // The condition under which execution gets to a node. Only without loops.
    Term reach(uint32_t node)
    {
        if (node == 0)
            return t.truth(true);
        if (!reached_[node])
        {
            Term any = t.truth(false);
            for (uint32_t from = 0; from < model.nodes.size(); ++from)
                for (const ModelEdge &edge : model.nodes[from].edges)
                    if (model.nodes[from].is_reached && edge.target == node)
                        any = t.bit_or(any, t.bit_and(reach(from), edge.condition));
            reached_[node] = any;
        }
        return reached_[node];
    }
    bool is_proved(Term condition)
    {
        Question question(t);
        question.require(t.bit_not(condition));
        return question.ask() == Answer::impossible;
    }

    // Proves that the function always returns this, and nothing else can happen. When it does
    // not return, `unless` holds.
    void check_result(Term wanted, Term unless = nullptr)
    {
        if (!check(list_loops().empty(), name + " has no loops"))
            return;
        Term ends = unless ? unless : t.truth(false);
        for (uint32_t node : list_ends())
        {
            const ModelNode &end = model.nodes[node];
            if (end.leave == ModelNode::Leave::no)
            {
                check(unless && is_proved(t.equal(reach(node), unless)),
                      name + " does not return in node " + std::to_string(node));
                continue;
            }
            check(end.leave == ModelNode::Leave::returns, name + " returns to its caller");
            ends = t.bit_or(ends, t.bit_and(reach(node), end.leave_condition));
            const Term found = result(node, wanted->bits);
            check(is_proved(t.bit_or(t.bit_not(reach(node)), t.equal(found, wanted))),
                  name + " returns " + to_text(t, found) + ", not " + to_text(t, wanted));
        }
        check(is_proved(ends), name + " does something for every input");
    }

    // Executes the model. The result is RAX, and `memory` is that afterwards, where it was known
    // before.
    std::optional<uint64_t> execute(const std::vector<uint64_t> &arguments, Memory &memory)
    {
        constexpr uint64_t stack = 0x7ffffff0;
        Memory all = memory;
        write(all, stack, 0x1234, 8);
        Alone outside;
        ModelMachine machine(model, outside, std::make_shared<FirstMemory>(std::move(all)));
        machine.set_input("rsp", 64, Number(64, stack));
        const char *const names[] = {"rdi", "rsi", "rdx", "rcx"};
        for (size_t at = 0; at < arguments.size(); ++at)
            machine.set_input(names[at], 64, Number(64, arguments[at]));
        const ModelMachine::Outcome outcome = machine.run(1000000);
        if (!check(outcome.kind == ModelMachine::Outcome::Kind::returns &&
                       outcome.target == Number(64, 0x1234) && !outcome.refuted,
                   name + " returns, and every assumption holds"))
            return std::nullopt;
        for (auto &[address, byte] : memory)
        {
            const Snapshot::Byte found = machine.read_memory(address);
            if (!check(found.has_value(), name + " forgets memory"))
                return std::nullopt;
            byte = *found;
        }
        const MaybeNumber value = machine.read(place_of("rax"));
        return value ? value->low() : 0;
    }

    std::string name;
    const Code &code;
    Description description;
    Model &model;
    Terms &t;

  private:
    std::vector<Term> reached_;
};

struct Build
{
    Build(const std::filesystem::path &directory, std::string build, std::string digest,
          uint64_t size, uint64_t address)
        : name(std::move(build)), program{"samples-" + name, std::move(digest), size},
          setting(address)
    {
        for (const auto &entry : std::filesystem::directory_iterator(directory / name))
            if (entry.path().extension() == ".code")
            {
                const std::string function = entry.path().stem().string();
                functions.emplace(function, read_function(directory / name, function));
            }
    }
    bool is_optimized() const { return name == "o2"; }

    std::string name;
    Program program;
    // The address of the variable.
    uint64_t setting;
    std::map<std::string, Code> functions;
};

// Results without loops.

void test_results(const Build &build)
{
    const auto open = [&](const char *name)
    { return Sample(build.name + " " + name, build.functions.at(name)); };
    {
        // It was zero in every recorded run, and is not forgotten.
        Sample s = open("add_setting");
        const Term x = s.input("rdi", 32),
                   setting = s.t.load(s.model.start.memory, s.t.address(64, build.setting), 32);
        s.check_result(s.t.add(x, setting));
    }
    {
        // Recorded runs never had the other result. Somebody can find an input for it.
        Sample s = open("find_secret");
        const Term x = s.input("rdi", 64), three = s.t.number(64, 3),
                   is_secret = s.t.keep(
                       Op::equal, 1,
                       {s.t.keep(Op::multiply, 64, {x, three}), s.t.number(64, 0x36b1f58a9c)}),
                   wanted = s.t.choose(is_secret, s.t.number(32, 7), s.t.number(32, 1));
        s.check_result(wanted);
        Question question(s.t);
        question.require(s.t.equal(s.result(s.list_ends().at(0), 32), s.t.number(32, 7)));
        if (check(question.ask() == Answer::possible, s.name + ": an input for 7"))
            check(question.solution().input("rdi", 64).low() * 3 == 0x36b1f58a9c,
                  s.name + ": another input");
    }
    {
        // The product is never the result, and nothing tells of the condition anymore.
        Sample s = open("add_opaque");
        const Term sum = s.t.add(s.input("rdi", 32), s.input("rsi", 32));
        s.check_result(sum);
        check(s.result(s.list_ends().at(0), 32) == sum, s.name + " is only a sum");
    }
    {
        Sample s = open("check");
        const Term value = s.input("rdi", 32), is_zero = s.t.is_zero(value);
        s.check_result(s.t.add(value, value), is_zero);
        const auto calls = s.list_calls();
        if (check(calls.size() == 1, s.name + " has one call"))
        {
            check(calls[0].second->target == s.t.address(64, build.functions.at("leave").start) &&
                      s.is_proved(s.t.equal(s.t.resize(calls[0].second->more.at(0).second, 32),
                                            s.t.number(32, 3))),
                  s.name + " calls leave(3)");
            check(s.model.nodes[calls[0].first].edges.empty(), s.name + ": it does not come back");
        }
    }
    {
        Sample s = open("find_model");
        const Term leaf = s.input("rdi", 32), a = s.find_outside("cpuid.rax"),
                   b = s.find_outside("cpuid.rbx");
        s.check_result(
            s.t.choose(s.t.is_zero(leaf), s.t.resize(b, 32), s.t.resize(s.t.extract(a, 4, 4), 32)));
    }
    {
        Sample s = open("read_clock");
        check(s.list_calls().size() == 1, s.name + " asks once");
        s.check_result(s.find_outside("__rdtsc.result"));
    }
    {
        // Without optimization, another function has the instruction.
        Sample s = open("find_process");
        const auto calls = s.list_calls();
        if (check(calls.size() == 1, s.name + " has one call"))
        {
            const Effect &call = *calls[0].second;
            check(build.is_optimized()
                      ? call.call->kind == Call::Kind::system && call.call->name == "sys_getpid"
                      : call.target == s.t.address(64, build.functions.at("call_system").start) &&
                            s.is_proved(s.t.equal(call.more.at(0).second, s.t.number(64, 39))),
                  s.name + " asks the kernel");
            for (const auto &[place, term] : call.results)
                if (place == s.place_of("rax"))
                    s.check_result(term);
        }
    }
    {
        Sample s = open("seven");
        s.check_result(s.t.number(32, 7));
    }
    {
        // The start of the loop does not choose anymore what comes next.
        Sample s = open("flat");
        check(s.description.splits == 1, s.name + " is split");
        const Term a = s.input("rdi", 32), b = s.input("rsi", 32);
        s.check_result(s.t.add(
            s.t.choose(s.t.below(b, a), s.t.subtract(a, b), s.t.multiply(b, s.t.number(32, 2))),
            s.t.number(32, 5)));
    }
}

// Functions that do not return, or not to their caller.
void test_ends(const Build &build)
{
    for (const char *name : {"wait_always", "leave"})
    {
        const Sample s(build.name + " " + name, build.functions.at(name));
        check(s.list_ends().empty() && s.list_loops().size() == 1, s.name + " never ends");
        check(s.list_calls().size() == (s.code.name == "leave" ? 1 : 0), s.name + " calls");
    }
    const Sample stop(build.name + " stop", build.functions.at("stop"));
    const std::vector<uint32_t> ends = stop.list_ends();
    check(ends.size() == 1 && stop.model.nodes[ends[0]].leave == ModelNode::Leave::no &&
              stop.list_calls().size() == 1 &&
              stop.list_calls()[0].second->call->kind == Call::Kind::instruction,
          stop.name + " ends with a trap");

    Sample next(build.name + " next_factorial", build.functions.at("next_factorial"));
    const Term factorial = next.t.address(64, build.functions.at("factorial").start),
               n = next.t.add(next.input("rdi", 64), 1);
    const uint32_t end = next.list_ends().at(0);
    const ModelNode &node = next.model.nodes[end];
    if (build.is_optimized())
        // The other function returns to the caller of this one.
        check(node.leave == ModelNode::Leave::jumps && node.leave_target == factorial &&
                  node.end->read(next.place_of("rdi")) == n &&
                  node.end->read(next.place_of("rsp")) == next.model.stack,
              next.name + " ends with a jump");
    else
    {
        const auto calls = next.list_calls();
        check(calls.size() == 1 && calls[0].second->target == factorial &&
                  calls[0].second->more.at(0).second == n,
              next.name + " calls the other function");
        next.check_result(calls.at(0).second->results.at(0).second);
    }
}

// A function that calls itself, and functions in the place of their calls.
void test_calls(const Build &build)
{
    if (!build.is_optimized())
    {
        const Code &code = build.functions.at("factorial");
        Sample s(build.name + " factorial", code);
        const Term n = s.input("rdi", 64), one = s.t.number(64, 1);
        const auto calls = s.list_calls();
        if (check(calls.size() == 1 && calls[0].second->target == s.t.address(64, code.start) &&
                      s.is_proved(s.t.equal(s.reach(calls[0].first),
                                            s.t.bit_not(s.t.below(n, s.t.number(64, 2))))) &&
                      calls[0].second->more.at(0).second == s.t.subtract(n, one),
                  s.name + " calls itself"))
            s.check_result(s.t.choose(s.t.below(n, s.t.number(64, 2)), one,
                                      s.t.multiply(n, calls[0].second->results.at(0).second)));
    }
    std::optional<Code> code = build.functions.at("add_squares");
    size_t inserted = 0;
    for (const char *name : {"store", "square"})
        if (std::optional<Code> next = insert_function(*code, build.functions.at(name)))
        {
            code = std::move(next);
            ++inserted;
        }
    Sample s(build.name + " add_squares", *code);
    const Term a = s.input("rdi", 32), b = s.input("rsi", 32);
    check(inserted != 0 && s.list_calls().empty(), s.name + " has no calls left");
    s.check_result(s.t.add(s.t.multiply(a, a), s.t.multiply(b, b)));
}

// Loops, for sizes that nobody has recorded.

using Numbers = std::mt19937_64;

// Places for some numbers, with others around them that must not change. They can share bytes.
uint64_t add_place(Memory &memory, Numbers &random, uint64_t start, uint64_t bytes)
{
    for (uint64_t at = start - 16; at < start + bytes + 16; ++at)
        if (memory.count(at) == 0)
            memory[at] = uint8_t(random());
    return start;
}

void test_loops(const Build &build)
{
    Numbers random(build.is_optimized() ? 2 : 1);
    const auto below = [&](uint64_t end) { return random() % end; };
    constexpr uint32_t rounds = 60;
    // Without optimization, each loop of the source is one of the model.
    const auto open = [&](const char *name, size_t loops)
    {
        Sample sample(build.name + " " + name, build.functions.at(name));
        const size_t found = sample.list_loops().size();
        check(build.is_optimized() ? found >= loops : found == loops,
              sample.name + " has " + std::to_string(found) + " loops");
        return sample;
    };
    Sample digest = open("digest", 1), sum_matrix = open("sum_matrix", 2), sort = open("sort", 2),
           multiply = open("multiply", 3), copy = open("copy", 1);
    for (uint32_t round = 0; round < rounds; ++round)
    {
        const auto compare = [](Sample &sample, const std::vector<uint64_t> &arguments,
                                Memory memory, const Memory &wanted,
                                std::optional<uint32_t> result = std::nullopt)
        {
            const std::optional<uint64_t> found = sample.execute(arguments, memory);
            check(memory == wanted, sample.name + " stores something else");
            check(found && (!result || uint32_t(*found) == *result),
                  sample.name + " has another result");
        };
        {
            const uint32_t size = uint32_t(round < 8 ? round : below(300));
            Memory memory;
            const uint64_t data = add_place(memory, random, 0x500000 + below(64), size);
            uint32_t h = 2166136261u;
            for (uint32_t at = 0; at < size; ++at)
                h = (h ^ memory.at(data + at)) * 16777619u;
            compare(digest, {data, size}, memory, memory, h);
        }
        {
            const uint32_t rows = uint32_t(below(12)), columns = uint32_t(below(12));
            Memory memory;
            const uint64_t matrix = add_place(memory, random, 0x500000, rows * columns * 4);
            uint32_t sum = 0;
            for (uint32_t at = 0; at < rows * columns; ++at)
                sum += uint32_t(read(memory, matrix + at * 4, 4));
            compare(sum_matrix, {matrix, rows, columns}, memory, memory, sum);
        }
        {
            const uint32_t count = uint32_t(below(18));
            Memory memory;
            const uint64_t values = add_place(memory, random, 0x500000, count * 4);
            std::vector<int32_t> sorted;
            for (uint32_t at = 0; at < count; ++at)
            {
                if (random() % 2 == 0)
                    write(memory, values + at * 4, below(5) - 2, 4);
                sorted.push_back(int32_t(read(memory, values + at * 4, 4)));
            }
            std::sort(sorted.begin(), sorted.end());
            Memory wanted = memory;
            for (uint32_t at = 0; at < count; ++at)
                write(wanted, values + at * 4, uint32_t(sorted[at]), 4);
            compare(sort, {values, count}, memory, wanted);
        }
        {
            // The result can be in the place of an operand.
            const uint32_t size = uint32_t(below(6)), bytes = size * size * 4;
            Memory memory;
            const uint64_t a = add_place(memory, random, 0x500000, bytes),
                           b = add_place(memory, random, 0x501000 - below(3) * 0x1000, bytes),
                           to = add_place(memory, random, a + below(4) * (bytes + 12) / 4 / 4 * 4,
                                          bytes);
            Memory wanted = memory;
            for (uint32_t row = 0; row < size; ++row)
                for (uint32_t column = 0; column < size; ++column)
                {
                    uint32_t sum = 0;
                    for (uint32_t at = 0; at < size; ++at)
                        sum += uint32_t(read(wanted, a + (row * size + at) * 4, 4)) *
                               uint32_t(read(wanted, b + (at * size + column) * 4, 4));
                    write(wanted, to + (row * size + column) * 4, sum, 4);
                }
            compare(multiply, {to, a, b, size}, memory, wanted);
        }
        {
            const uint64_t size = below(80);
            Memory memory;
            const uint64_t from = add_place(memory, random, 0x500100, size),
                           to = add_place(memory, random, 0x500100 - 20 + below(40), size);
            Memory wanted = memory;
            for (uint64_t at = 0; at < size; ++at)
                wanted[to + at] = wanted.at(from + at);
            compare(copy, {to, from, size}, memory, wanted);
        }
    }
    if (build.is_optimized())
    {
        // Eight factors in each round, and a second loop for the rest.
        Sample factorial = open("factorial", 2);
        for (uint64_t n = 0; n < 70; ++n)
        {
            uint64_t product = 1;
            for (uint64_t at = 2; at <= n; ++at)
                product *= at;
            Memory none;
            check(factorial.execute({n}, none) == product,
                  factorial.name + " of " + std::to_string(n));
        }
    }
}

// One round of `digest` is one round of the source, and so are four. Together with the numbers
// before the first one and what comes after the last one, this proves the result for every size.
void test_digest(const Build &build)
{
    Sample s(build.name + " digest", build.functions.at("digest"));
    Terms &t = s.t;
    const Term data = s.input("rdi", 64), size = s.input("rsi", 32),
               first = t.number(32, 2166136261u);
    const auto advance = [&](Term h, Term at, uint32_t count)
    {
        for (uint32_t round = 0; round < count; ++round)
        {
            const Term byte = t.load(s.model.start.memory, t.add(t.add(data, at), round), 8);
            h = t.multiply(t.bit_xor(h, t.resize(byte, 32)), t.number(32, 16777619));
        }
        return h;
    };
    const std::vector<uint32_t> loops = s.list_loops();
    Term done = nullptr;
    for (size_t number = 0; number < loops.size(); ++number)
    {
        const ModelNode &start = s.model.nodes[loops[number]];
        std::optional<size_t> hash, count;
        for (size_t at = 0; at < start.variables.size(); ++at)
            if (start.variables[at].kind == Variable::Kind::rounds)
                count = at;
            else if (start.variables[at].term->bits == 32)
                hash = at;
        if (!check(hash && count, s.name + ": the variables of a loop"))
            return;
        const Term h = start.variables[*hash].term, rounds = start.variables[*count].term;
        // With optimization, the first loop has four bytes in each round, and the second one
        // has the rest.
        const uint32_t step = build.is_optimized() && number == 0 ? 4 : 1;
        Term at = t.multiply(rounds, t.number(64, step));
        if (number != 0)
            at = t.add(done, at);
        else
            done = t.choose(t.below(size, t.number(32, 4)), t.number(64, 0), t.add(at, 4));
        for (const ModelNode &node : s.model.nodes)
            for (const ModelEdge &edge : node.edges)
                if (!node.is_reached || edge.target != loops[number])
                    continue;
                else if (edge.goes_back)
                    check(edge.values[*count] == t.add(rounds, 1) &&
                              ask_different(
                                  t, edge.values[*hash],
                                  advance(
                                      h, build.is_optimized() ? at : t.resize(t.resize(at, 32), 64),
                                      step)) == Answer::impossible,
                          s.name + ": a round of loop " + std::to_string(number));
                else
                    check(t.find_number(edge.values[*count]) == Number(64) &&
                              (number != 0 || edge.values[*hash] == first),
                          s.name + ": before loop " + std::to_string(number));
        if (!build.is_optimized())
        {
            // It goes on as long as there are bytes, and then the result is the number.
            const uint32_t end = s.list_ends().at(0);
            const Term is_over = t.bit_not(t.below(t.resize(rounds, 32), size));
            check(start.edges.size() == 2 && s.model.nodes[end].dominator == loops[number],
                  s.name + " ends after the loop");
            for (const ModelEdge &edge : start.edges)
                check(edge.condition == (edge.target == end ? is_over : t.bit_not(is_over)),
                      s.name + ": when the loop ends");
            check(s.result(end, 32) == h, s.name + ": the result");
        }
    }
}

// Each model fits to both recordings, although nothing of them was used to make it.
void test_recordings(const Build &build, const std::filesystem::path &directory)
{
    const std::vector<PairRecording> recordings =
        open_recordings(directory, {build.name + "-a.rxt", build.name + "-b.rxt"}, build.program);
    std::vector<const Code *> all;
    for (const auto &[name, code] : build.functions)
        all.push_back(&code);
    std::vector<std::unique_ptr<RecordedCalls>> recorded;
    for (const PairRecording &each : recordings)
        recorded.push_back(std::make_unique<RecordedCalls>(*each.store, *each.mapping, all));
    uint64_t calls = 0, equal = 0;
    size_t exact = 0, uncertain = 0;
    for (size_t at = 0; at < all.size(); ++at)
    {
        const std::string &function = all[at]->name, title = build.name + " " + function;
        const Description description = describe(*all[at]);
        std::set<std::string> reasons;
        std::set<Ways::Way, std::less<>> taken;
        uint64_t calls_of_function = 0;
        for (size_t number = 0; number < recorded.size(); ++number)
        {
            FunctionCheckOptions options;
            options.most_calls = 1000;
            const FunctionCheck found = check_function(description, *recorded[number], at, options);
            check(found.wrong == 0 && found.refuted.empty(), title + " contradicts a recording");
            // Addresses tell the same, but not in which copy of a block execution was.
            const RecordedWays ways =
                count_ways(description, *recordings[number].store, *recordings[number].mapping);
            check(ways.refuted.empty(), title + " takes a way that the code does not have");
            for (const auto &[way, seen] : found.ways)
                if (const auto counted = ways.ways.find(way); counted != ways.ways.end())
                {
                    ++exact;
                    check(counted->second.count == seen.count,
                          title + ": way " + std::to_string(way.way) + " out of block " +
                              std::to_string(way.node) + " was taken " +
                              std::to_string(seen.count) + " times, and not " +
                              std::to_string(counted->second.count));
                }
                else
                {
                    ++uncertain;
                    check(ways.uncertain.count(way) != 0,
                          title + " has a way that is not recorded");
                }
            for (const auto &[way, seen] : ways.ways)
                check(found.ways.count(way) != 0, title + " has a way that nobody takes");
            calls_of_function += found.calls;
            equal += found.equal;
            for (const auto &[what, seen] : found.unknown)
                reasons.insert(what.second);
            for (const auto &[way, seen] : found.ways)
                if (description.answers.count(way) != 0)
                    taken.insert(way);
        }
        calls += calls_of_function;
        // A compiler that optimizes knows the result of `seven`.
        check((calls_of_function == 0) == (function == "stop" || function == "wait_always" ||
                                           (build.is_optimized() && function == "seven")),
              title + " has " + std::to_string(calls_of_function) + " calls");
        check(reasons.count(FunctionCheck::unseen_memory) == 0, title + " reads something else");
        if (function == "find_model")
            check(reasons.count("cpuid.rax") && reasons.count("cpuid.rbx"),
                  title + ": what the processor says");
        if (function != "check")
            continue;
        // Nobody has recorded that it ends the program, and the model knows that it can.
        size_t others = 0;
        for (const auto &[way, answer] : description.answers)
            if (taken.count(way) == 0)
            {
                check(answer == Answer::possible, title + ": a way that was not recorded");
                ++others;
            }
        check(taken.size() == 1 && others == 1, title + " has two ways");
    }
    std::printf("%s: %zu functions, %llu recorded calls, %llu equal values, %zu ways counted "
                "exactly and %zu not\n",
                build.name.c_str(), all.size(), static_cast<unsigned long long>(calls),
                static_cast<unsigned long long>(equal), exact, uncertain);
}
} // namespace

int main(int count, char **arguments)
{
    if (count != 2)
    {
        std::fprintf(stderr, "usage: %s DIRECTORY\n", arguments[0]);
        return 2;
    }
    const std::filesystem::path directory = arguments[1];
    for (const Build &build :
         {Build(directory, "o0", "c74f0168afb6ab5680fbf56150d38c98e14fa7ffe8c6061e68b8ca78fc6961ec",
                0x2b74, 0x202af0),
          Build(directory, "o2", "e169455fcc26c8249ca15c719d9173f676163664d45ce362218e7faf119f12b5",
                0x2ba4, 0x202b20)})
    {
        test_results(build);
        test_ends(build);
        test_calls(build);
        test_loops(build);
        test_digest(build);
        test_recordings(build, directory);
    }
    if (failures)
    {
        std::fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    std::puts("symbolic samples: all checks passed");
    return 0;
}
