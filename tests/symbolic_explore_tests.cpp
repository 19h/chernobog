// Models of whole functions: random ones with loops, a frame, pointers and calls, and those in
// files with code. See symbolic_runs.hpp for what is compared.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/fixed.hpp"
#include "symbolic/code/text.hpp"
#include "symbolic/explore/insert.hpp"
#include "symbolic/explore/witness.hpp"
#include "symbolic/print/view.hpp"
#include "symbolic_formulas.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>

using namespace symbolic_tests;

namespace
{
constexpr uint32_t general_registers = 8;
constexpr uint32_t stack_offset = general_registers * 8;
constexpr uint64_t block_bytes = 0x100, first_address = 0x1000, first_constant = 0xa000;
// The last registers belong to the caller.
constexpr uint32_t first_saved = 6;

uint64_t address_of(uint32_t block) { return first_address + block * block_bytes; }

Code make_code(const std::string &name, uint32_t blocks)
{
    Code code;
    code.name = name;
    // Any register can have an argument then.
    code.architecture = "test";
    code.start = first_address;
    code.register_bytes = stack_offset + 8;
    code.stack_pointer = stack_offset;
    for (uint32_t at = 0; at < general_registers; ++at)
        code.registers.push_back({{at * 8, 8}, "r" + std::to_string(at), false});
    code.registers.push_back({{stack_offset, 8}, "rsp", false});
    code.blocks.resize(blocks);
    for (uint32_t number = 0; number < blocks; ++number)
        code.blocks[number].marks.push_back({address_of(number), uint32_t(block_bytes), 0});
    return code;
}

// A function with a frame of 64 bytes.
class Writer
{
  public:
    explicit Writer(uint64_t seed) : random_{mix(seed)} {}

    Code write()
    {
        const uint32_t count = 3 + random_.below(8);
        code_ = make_code("random", count);
        add_numbers();
        for (uint32_t number = 0; number < count; ++number)
        {
            Block &block = code_.blocks[number];
            Builder b(code_, block);
            values_.clear();
            if (number == 0)
                begin(b);
            else if (number + 1 == count)
                end(b, block);
            else
                fill(b, block, number, count);
        }
        check_code(code_);
        return std::move(code_);
    }

  private:
    void go(Block &block, uint32_t target)
    {
        block.end = Block::End::go;
        block.targets = {{target, {}}};
    }

    // Constant memory with eight numbers of 64 bits.
    void add_numbers()
    {
        Constant numbers;
        numbers.address = first_constant;
        for (uint32_t at = 0; at < 8; ++at)
        {
            const uint64_t value = random_.happens(4) ? random_.next() : random_.below(20);
            for (uint32_t byte = 0; byte < 8; ++byte)
                numbers.bytes.push_back(uint8_t(value >> byte * 8));
        }
        code_.constants.push_back(std::move(numbers));
    }
    uint32_t index(Builder &b, uint32_t last)
    {
        return b.calculate(Op::bit_and, take(b, 64), b.number(64, last));
    }
    static uint32_t entry(Builder &b, uint64_t table, uint32_t index, uint32_t size)
    {
        return b.load(b.calculate(Op::add, b.address(table),
                                  b.calculate(Op::multiply, index, b.number(64, size))),
                      size * 8);
    }

    // A jump through a table of addresses, or of distances to the table.
    void jump(Builder &b, Block &block, const std::vector<uint32_t> &targets)
    {
        const bool has_addresses = random_.happens(2);
        const uint32_t last = random_.happens(2) ? 3 : 7, size = has_addresses ? 8 : 4;
        uint32_t index_of = index(b, last);
        if (random_.happens(3))
            // Another table tells the place in this one.
            index_of =
                b.calculate(Op::bit_and, entry(b, first_constant, index_of, 8), b.number(64, last));
        Constant table;
        table.address = first_constant + code_.constants.size() * 0x100;
        std::set<uint32_t> used;
        for (uint32_t at = 0; at <= last; ++at)
        {
            const uint32_t target = targets[random_.below(uint32_t(targets.size()))];
            used.insert(target);
            if (has_addresses)
                table.pointers[at * 8] = address_of(target);
            const uint64_t distance = has_addresses ? 0 : address_of(target) - table.address;
            for (uint32_t byte = 0; byte < size; ++byte)
                table.bytes.push_back(uint8_t(distance >> byte * 8));
        }
        block.end = Block::End::computed;
        block.value = entry(b, table.address, index_of, size);
        if (!has_addresses)
            block.value =
                b.calculate(Op::add, b.address(table.address), b.resize_signed(block.value, 64));
        for (uint32_t target : used)
            block.targets.push_back({target, {}});
        code_.constants.push_back(std::move(table));
    }

    void begin(Builder &b)
    {
        const uint32_t stack = b.read({stack_offset, 8});
        b.store(b.move(stack, uint64_t(0) - 8), b.read({7 * 8, 8}));
        b.write(stack_offset, b.move(stack, uint64_t(0) - 64));
        if (random_.happens(2))
            b.write(2 * 8, b.number(64, random_.below(3)));
        go(code_.blocks[0], 1);
    }

    void end(Builder &b, Block &block)
    {
        const uint32_t stack = b.read({stack_offset, 8});
        b.write(7 * 8, b.load(b.move(stack, 56), 64));
        b.write(stack_offset, b.move(stack, 72));
        block.end = Block::End::computed;
        block.value = b.load(b.move(stack, 64), 64);
    }

    uint32_t take(Builder &b, uint32_t bits)
    {
        if (values_.empty() || random_.happens(3))
        {
            if (random_.happens(2))
                return b.resize(b.read({random_.below(general_registers) * 8, 8}), bits);
            return b.number(bits, random_.happens(2) ? random_.below(9) : random_.next());
        }
        return b.resize(values_[random_.below(uint32_t(values_.size()))], bits);
    }

    uint32_t address(Builder &b)
    {
        uint32_t base;
        switch (random_.below(7))
        {
        case 0:
        case 1:
        case 2:
            base = b.move(b.read({stack_offset, 8}), random_.below(6) * 8);
            break;
        case 3:
            base = b.read({0, 8});
            break;
        case 4:
            base = b.read({8, 8});
            break;
        case 5:
            base = b.address(0x8000 + random_.below(4) * 8);
            break;
        default:
            base = b.read({random_.below(general_registers) * 8, 8});
            break;
        }
        // An index, often one that counts.
        if (random_.happens(4))
        {
            uint32_t index = b.read({2 * 8, 8});
            if (random_.happens(2))
                index = b.calculate(Op::bit_and, index, b.number(64, 3));
            base = b.calculate(Op::add, base, b.calculate(Op::multiply, index, b.number(64, 8)));
        }
        return random_.happens(4) ? b.move(base, random_.below(8)) : base;
    }

    void fill(Builder &b, Block &block, uint32_t number, uint32_t count)
    {
        const uint32_t steps = 1 + random_.below(7);
        for (uint32_t at = 0; at < steps; ++at)
            add(b);
        const auto target = [&] { return 1 + random_.below(count - 1); };
        // Most jumps go forward.
        const auto forward = [&]
        { return random_.happens(4) ? target() : number + 1 + random_.below(count - number - 1); };
        switch (random_.below(9))
        {
        case 0:
        case 1:
            go(block, forward());
            break;
        case 5:
            jump(b, block, {forward(), forward(), number + 1});
            break;
        case 2:
        {
            // A loop that counts.
            const uint32_t next = b.move(b.read({2 * 8, 8}), 1 + random_.below(2));
            b.write(2 * 8, next);
            const uint32_t limit = b.number(64, 1 + random_.below(9));
            block.end = Block::End::branch;
            block.value = random_.happens(2) ? b.calculate(Op::below, next, limit)
                                             : b.invert(b.calculate(Op::equal, next, limit));
            block.targets = {{1 + random_.below(number), {}}, {number + 1, {}}};
            break;
        }
        case 3:
            block.end = Block::End::table;
            block.value = b.calculate(Op::bit_and, take(b, 8), b.number(8, 3));
            block.targets = {{forward(), {0}}, {forward(), {1, 2}}, {number + 1, {}}};
            break;
        case 4:
        {
            const uint32_t yes = forward();
            block.end = Block::End::computed;
            block.value =
                b.choose(compare(b), b.address(address_of(yes)), b.address(address_of(number + 1)));
            block.targets = {{yes, {}}};
            if (yes != number + 1)
                block.targets.push_back({number + 1, {}});
            break;
        }
        default:
            block.end = Block::End::branch;
            block.value = compare(b);
            block.targets = {{forward(), {}}, {number + 1, {}}};
            break;
        }
    }

    uint32_t compare(Builder &b)
    {
        static const Op ops[] = {Op::equal, Op::below, Op::less};
        const uint32_t bits = random_.happens(2) ? 64 : 8;
        return b.calculate(ops[random_.below(3)], take(b, bits), take(b, bits));
    }

    void add(Builder &b)
    {
        static const uint32_t widths[] = {8, 16, 32, 64, 64, 64};
        const uint32_t bits = widths[random_.below(6)];
        switch (random_.below(10))
        {
        case 0:
        case 1:
            values_.push_back(
                random_.happens(6)
                    ? b.load(b.calculate(Op::add, b.address(first_constant), index(b, 56)), bits)
                    : b.load(address(b), bits));
            break;
        case 2:
        case 3:
        {
            const uint32_t value = random_.happens(5) ? address(b) : take(b, bits);
            b.store(address(b), value);
            break;
        }
        case 4:
        case 5:
        {
            static const Op ops[] = {Op::add, Op::subtract, Op::bit_xor, Op::bit_and, Op::multiply};
            values_.push_back(b.calculate(ops[random_.below(5)], take(b, bits), take(b, bits)));
            break;
        }
        case 6:
            if (random_.happens(2))
            {
                Call call;
                call.name = "f";
                call.target = b.address(0x9000);
                for (uint32_t at = random_.below(3); at-- != 0;)
                    call.arguments.push_back({random_.happens(3) ? address(b) : take(b, 64), ""});
                call.results = {{0, 8}};
                const bool has_more = random_.happens(2);
                if (has_more && random_.happens(2))
                    call.more.push_back({0, 8});
                for (uint32_t at = 1; at < first_saved; ++at)
                {
                    // It preserves this one, and can still have an argument there.
                    if (at != 2)
                        call.spoiled.push_back({at * 8, 8});
                    if (has_more && (at != 2 || random_.happens(2)))
                        call.more.push_back({at * 8, 8});
                }
                call.writes_memory = !random_.happens(4);
                b.call(std::move(call));
                values_.clear();
            }
            else if (random_.happens(2))
            {
                // Of the system. Its result comes in a step of its own.
                Call call;
                call.kind = Call::Kind::system;
                call.name = "sys_ask";
                call.arguments.push_back({take(b, 32), "number"});
                call.spoiled = {{8, 8}};
                call.writes_memory = random_.happens(2);
                b.call(std::move(call));
                values_.clear();
                const uint32_t size = random_.happens(3) ? 4 : 8;
                // Something else can follow, too.
                b.write(0,
                        b.outside(size * 8, random_.happens(4) ? "clock" : "sys_ask.result", {}));
            }
            break;
        case 7:
            // A pointer that goes on.
            b.write(3 * 8, b.move(random_.happens(3) ? address(b) : b.read({3 * 8, 8}),
                                  random_.below(3) * 4));
            break;
        default:
        {
            const uint32_t size = random_.happens(3) ? 4 : 8;
            b.write(random_.below(general_registers) * 8, take(b, size * 8));
            break;
        }
        }
    }

    Random random_;
    Code code_;
    std::vector<uint32_t> values_;
};

// The same function after somebody has hidden its order: every block goes back to one place,
// which chooses the next block with a number.
class Flattener
{
  public:
    Flattener(const Code &code, uint64_t seed) : random_{mix(seed + 5)}, old_(code), code_(code) {}

    Code run()
    {
        code_.name = "flattened";
        // A register of its own has the number.
        place_ = {code_.register_bytes, 8};
        code_.register_bytes += 8;
        code_.registers.push_back({place_, "number", false});
        has_table_ = random_.happens(3);
        is_calculated_ = random_.happens(3);
        is_in_frame_ = random_.happens(3);
        for (uint32_t at = 0; at < old_.blocks.size(); ++at)
            numbers_.push_back(has_table_ ? at : random_.next() & 0xffffffff);
        start_ = uint32_t(old_.blocks.size());
        code_.blocks.resize(start_ + 1);
        for (uint32_t at = 0; at < old_.blocks.size(); ++at)
            hide(at);
        choose();
        check_code(code_);
        return std::move(code_);
    }
    // Whether the number is where other stores and calls can change it.
    bool is_in_frame() const { return is_in_frame_; }

  private:
    uint32_t add(Block block)
    {
        code_.blocks.push_back(std::move(block));
        return uint32_t(code_.blocks.size() - 1);
    }
    static uint32_t find_slot(Builder &b) { return b.move(b.read({stack_offset, 8}), 48); }
    uint32_t read(Builder &b) const
    {
        return is_in_frame_ ? b.load(find_slot(b), 64) : b.read(place_);
    }
    void go_on(Builder &b, uint32_t from, uint32_t number)
    {
        if (is_calculated_ && from != 0)
            number = b.calculate(Op::bit_xor, read(b),
                                 b.calculate(Op::bit_xor, number, b.number(64, numbers_[from])));
        if (is_in_frame_)
            b.store(find_slot(b), number);
        else
            b.write(place_.offset, number);
    }

    void hide(uint32_t at)
    {
        const std::vector<Block::Target> targets = old_.blocks[at].targets;
        Block block = old_.blocks[at];
        if (block.end == Block::End::go || (block.end == Block::End::branch && random_.happens(2)))
        {
            Builder b(code_, block);
            go_on(b, at,
                  block.end == Block::End::go
                      ? b.number(64, numbers_[targets[0].block])
                      : b.choose(block.value, b.number(64, numbers_[targets[0].block]),
                                 b.number(64, numbers_[targets[1].block])));
            block.end = Block::End::go;
            block.value = Step::none;
            block.targets = {{start_, {}}};
        }
        else
            for (Block::Target &target : block.targets)
            {
                Block between;
                between.marks = {{old_.blocks[target.block].marks[0].address, 0, 0}};
                Builder b(code_, between);
                go_on(b, at, b.number(64, numbers_[target.block]));
                between.end = Block::End::go;
                between.targets = {{start_, {}}};
                target.block = add(std::move(between));
            }
        code_.blocks[at] = std::move(block);
    }

    void choose()
    {
        const uint32_t wrong = add({});
        code_.blocks[wrong].marks = {{first_address - 0x100, 0, 0}};
        Block block;
        block.marks = {{first_address - 0x200, 0, 0}};
        const uint32_t count = uint32_t(old_.blocks.size());
        if (has_table_)
        {
            Constant table;
            table.address = first_constant + 0x10000;
            table.bytes.resize(count * 8);
            for (uint32_t at = 0; at < count; ++at)
                table.pointers[at * 8] =
                    at == 0 ? first_address - 0x100 : old_.blocks[at].marks[0].address;
            Builder b(code_, block);
            const uint32_t index = b.calculate(Op::multiply, read(b), b.number(64, 8));
            block.value = b.load(b.calculate(Op::add, b.address(table.address), index), 64);
            block.end = Block::End::computed;
            for (uint32_t at = 0; at < count; ++at)
                block.targets.push_back({at == 0 ? wrong : at, {}});
            code_.constants.push_back(std::move(table));
        }
        else if (random_.happens(2))
        {
            Builder b(code_, block);
            block.value = read(b);
            block.end = Block::End::table;
            for (uint32_t at = 1; at < count; ++at)
                block.targets.push_back({at, {numbers_[at]}});
            block.targets.push_back({wrong, {}});
        }
        else
        {
            uint32_t next = wrong;
            for (uint32_t at = count; --at != 0;)
            {
                Block test;
                test.marks = {{first_address - 0x200, 0, 0}};
                Builder b(code_, test);
                test.value = b.calculate(Op::equal, read(b), b.number(64, numbers_[at]));
                test.end = Block::End::branch;
                test.targets = {{at, {}}, {next, {}}};
                if (at == 1)
                    block = std::move(test);
                else
                    next = add(std::move(test));
            }
        }
        code_.blocks[start_] = std::move(block);
    }

    Random random_;
    const Code &old_;
    Code code_;
    Place place_;
    bool has_table_ = false, is_calculated_ = false, is_in_frame_ = false;
    std::vector<uint64_t> numbers_;
    uint32_t start_ = 0;
};

Texts::Numbers text_numbers;
FormulaCheck::Numbers formula_numbers;
// One of so many texts is compared with its formulas, too.
uint32_t formulas_one_in = 4;
// Of views that were stopped, and how many of them had each detail.
Numbers stopped_numbers;
std::array<std::atomic<size_t>, 3> view_numbers{};

// Executes a function next to its model and its texts.
void run_texts(const Subject &subject, Model &model, Texts &texts, const std::string &name,
               uint64_t seed, size_t runs, size_t most_visits, Numbers &numbers)
{
    count_model(model, numbers);
    for (const ModelNode &node : model.nodes)
        for (const ModelEdge &edge : node.edges)
            check(node.is_reached && model.nodes[edge.target].is_reached,
                  name + ": a way to block " + std::to_string(edge.target) +
                      ", which is never reached");
    const Code separate = subject.separate();
    for (size_t run = 1; run <= runs; ++run)
    {
        const std::string input = "input " + std::to_string(run);
        check_run(
            subject, model, name + ", " + input, mix(seed * 1000 + run), most_visits, numbers,
            [&](const Trace &trace, Inputs &inputs) { texts.compare(trace, inputs, input, model); },
            &separate);
    }
}

// Everything that somebody can see of a view.
std::string write_all(View &view, const Signature &signature)
{
    const Model &model = *view.description.model;
    std::string all = name_of(view.detail);
    for (const Assumption &each : model.regions.assumptions())
    {
        all += '\n' + std::to_string(int(each.kind)) + ' ' +
               (each.object ? to_text(model.terms, each.object) : "") + ' ' +
               to_text(model.terms, each.pointer);
        for (const Assumption::Condition &condition : each.conditions)
            all += "\n  " + std::to_string(condition.place) + ' ' +
                   to_text(model.terms, condition.term);
    }
    for (const auto &[way, answer] : view.description.answers)
        all += "\nway " + std::to_string(way.way) + " out of block " + std::to_string(way.node) +
               " is " + name_of(answer);
    return all + '\n' +
           to_text(write_text(*view.description.code, view.outline, signature, Names()));
}

// The first line that two texts do not have in common, and nothing when they are the same.
std::string find_different(const std::string &one, const std::string &other)
{
    std::istringstream a(one), b(other);
    for (std::string left, right;;)
    {
        const bool is_left = bool(std::getline(a, left)), is_right = bool(std::getline(b, right));
        if (!is_left && !is_right)
            return {};
        if (is_left != is_right || left != right)
            return '"' + (is_left ? left : "") + "\" and \"" + (is_right ? right : "") + '"';
    }
}

// What a description calls impossible has a proof, also when it was stopped before others had one.
void check_proofs(const Description &description, const std::string &name)
{
    std::optional<Ways> again;
    for (const auto &[way, answer] : description.answers)
    {
        if (answer != Answer::impossible)
            continue;
        if (!again)
            again.emplace(WayOptions()).ask(*description.model);
        check(again->answers().at(way) == answer, name + ": nobody has proved that way " +
                                                      std::to_string(way.way) + " out of block " +
                                                      std::to_string(way.node) + " is impossible");
    }
}

// Executes the text of a view that was stopped.
void run_view(const Subject &subject, View &view, const Signature &signature,
              const std::string &title, uint64_t seed, size_t runs, size_t most_visits)
{
    Subject viewed(*view.description.code, view.description.origins);
    viewed.written_bytes = subject.written_bytes;
    check_proofs(view.description, title);
    Texts texts(viewed, std::move(view.outline), signature, title, text_numbers);
    run_texts(viewed, *view.description.model, texts, title, seed, runs, most_visits,
              stopped_numbers);
}

// Ends the time of a view everywhere, as long as it makes a difference.
void test_each_stop(const Subject &subject, const std::string &name)
{
    const Signature signature = make_signature(subject.code, false);
    bool is_complete = false;
    for (uint32_t checks = 0; !is_complete && checks < 20000; checks += 1 + checks / 64)
    {
        ViewOptions options;
        options.deadline = Deadline::after_checks(checks);
        View view = make_view(subject.code, signature, options);
        is_complete = view.detail == View::Detail::complete;
        run_view(subject, view, signature,
                 name + ", stopped after exactly " + std::to_string(checks) + " checks, " +
                     name_of(view.detail),
                 3, 20, 80);
    }
    check(is_complete, name + ": a view is never complete");
}

// A view is right wherever its time ends.
void test_stopped(const Subject &subject, const std::string &name, uint64_t seed, size_t runs,
                  size_t most_visits)
{
    Random random{mix(seed * 1000)};
    ViewOptions options;
    const auto some = [&] { return random.below(2u << random.below(14)); };
    const uint32_t checks = some(), describing = some();
    options.deadline = Deadline::after_checks(checks);
    if (random.happens(2))
        options.describing = Deadline::after_checks(describing);
    const Signature signature = make_signature(subject.code, random.happens(2));
    View view = make_view(subject.code, signature, options);
    ++view_numbers[size_t(view.detail)];
    if (random.happens(2))
    {
        // The same again. The addresses of terms are others then, and must not matter. When nothing
        // was left out, it is also the same without a limit.
        const bool is_complete = view.detail == View::Detail::complete;
        options.deadline = is_complete ? Deadline() : Deadline::after_checks(checks);
        if (options.describing)
            options.describing = is_complete ? Deadline() : Deadline::after_checks(describing);
        View again = make_view(subject.code, signature, options);
        const std::string different =
            find_different(write_all(view, signature), write_all(again, signature));
        check(different.empty(), name + ", stopped after " + std::to_string(checks) +
                                     " checks, is not the same again: " + different);
    }
    run_view(subject, view, signature,
             name + ", stopped after " + std::to_string(checks) + " checks, " +
                 name_of(view.detail),
             seed, runs, most_visits);
}

// Returns the function without what is impossible.
Description test_function(const Subject &subject, const std::string &name, uint64_t seed,
                          size_t runs, size_t most_visits, Numbers &numbers,
                          const OutlineOptions *wanted = nullptr)
{
    try
    {
        const auto run_all = [&](const Subject &tested, Model &model, const std::string &title)
        {
            Texts texts(tested, model, title, text_numbers, wanted);
            FormulaChecks formulas(formula_numbers, mix(seed), formulas_one_in);
            texts.also = std::ref(formulas);
            run_texts(tested, model, texts, title, seed, runs, most_visits, numbers);
        };
        test_stopped(subject, name, seed, runs, most_visits);
        run_all(subject, *explore(subject.code), name);
        // The same without what is impossible.
        Description description = describe(subject.code);
        count_answers(description, numbers);
        Subject described(*description.code, description.origins);
        described.written_bytes = subject.written_bytes;
        run_all(described, *description.model, name + ", described");
        if (description.splits != 0)
            for (size_t run = 1; run <= runs; ++run)
                check_same(subject, described, name + ", input " + std::to_string(run),
                           mix(seed * 1000 + run), most_visits);
        return description;
    }
    catch (const std::exception &problem)
    {
        check(false, name + ": " + problem.what());
        return {};
    }
}

void for_each(size_t count, const std::function<void(size_t)> &run)
{
    constexpr size_t parts = 16;
    std::vector<std::thread> threads;
    std::atomic<size_t> next{0};
    for (size_t part = 0; part < parts; ++part)
        threads.emplace_back(
            [&]
            {
                for (size_t at = next++; at < count; at = next++)
                    run(at);
            });
    for (std::thread &thread : threads)
        thread.join();
}

std::set<Ways::Way> list_ways(const Model &model)
{
    std::set<Ways::Way> ways;
    for (uint32_t node = 0; node < model.nodes.size(); ++node)
        if (model.nodes[node].is_reached)
        {
            for (const ModelEdge &edge : model.nodes[node].edges)
                ways.insert({node, edge.way});
            if (model.nodes[node].leave != ModelNode::Leave::no)
                ways.insert({node, Ways::Way::leaves});
        }
    return ways;
}

// Functions for what random ones hardly reach.
class Shapes
{
  public:
    static std::vector<Code> list()
    {
        return {count_with_two_entries(),
                go_on_after_the_end(),
                store_an_address(),
                check_an_index(),
                give_away_a_register(),
                give_an_address_away(),
                check_after_a_call(),
                jump_through_a_table(),
                follow_a_table(),
                go_back_both_ways(),
                go_back_in_the_middle(),
                choose_after_a_proof(),
                enter_by_a_large_number(),
                ask_what_is_known(),
                ask_twice(),
                jump_after_a_proof(),
                jump_to_one_of_four(),
                keep_below_the_stack(),
                store_in_a_loop(),
                store_at_any_index(),
                set_a_flag(),
                wait(),
                jump_to_two_places(),
                use_a_saved_place(),
                give_a_saved_place_away(),
                give_from_loop_to_loop(),
                load_after_other_rounds(),
                use_on_one_way(),
                replace_later(),
                give_in_another_register(),
                compare_a_choice(),
                use_a_part_from_before(),
                load_on_one_way(),
                pass_a_block(),
                count_for_nothing()};
    }
    // All of what some functions do, when the result is in the first register.
    static std::map<std::string, std::string> list_texts()
    {
        return {{"choice", "u64 choice(u64 r0, u64 r1, u64 r2)\n"
                           "{\n"
                           "    u64 v1;\n"
                           "    if (r0 >= 5) {\n"
                           "        v1 = r0 < 7 ? u64[r1] : u64[r2];\n"
                           "        if (v1 >= 9) {\n"
                           "            u64[r1] = 6;\n"
                           "            return r0;\n"
                           "        }\n"
                           "    }\n"
                           "    u64[r1] = 5;\n"
                           "    return r0;\n"
                           "}\n"},
                {"back in the middle", "u64 back in the middle(u64 r5, u64 r2, u64 r3, u64 r4)\n"
                                       "{\n"
                                       "    u64 v1;\n"
                                       "    while (true) {\n"
                                       "        v1 = f(r5);\n"
                                       "        if ((v1 & 1) == 0) {\n"
                                       "            u64[r2] = v1;\n"
                                       "            if ((v1 & 2) != 0) {\n"
                                       "                continue;\n"
                                       "            }\n"
                                       "        }\n"
                                       "        else {\n"
                                       "            u64[r3] = v1;\n"
                                       "        }\n"
                                       "        u64[r4] = v1;\n"
                                       "        if ((v1 & 4) != 0) {\n"
                                       "            break;\n"
                                       "        }\n"
                                       "    }\n"
                                       "    return v1;\n"
                                       "}\n"},
                {"other register", "u64 other register(u64 r2, u64 r3)\n"
                                   "{\n"
                                   "    u64 v1, v2;\n"
                                   "    v1 = &local_20;\n"
                                   "    do {\n"
                                   "        v2 = f(r2, r1: v1);\n"
                                   "        v1 = (v2 & 1) != 0 ? u64[r3] : v1;\n"
                                   "    } while ((v2 & 2) == 0);\n"
                                   "    return v2;\n"
                                   "}\n"},
                {"wait", "u64 wait(u8 r0)\n"
                         "{\n"
                         "    while ((r0 & 1) != 0) {\n"
                         "    }\n"
                         "    return 7;\n"
                         "}\n"},
                {"two places", "u64 two places(u64 r2, u64 r0, u64 r1)\n"
                               "{\n"
                               "    if (r0 >= 5) {\n"
                               "        return (*r2)(...);\n"
                               "    }\n"
                               "    return (*r1)(...);\n"
                               "}\n"}};
    }
    // Functions whose quick model is there after one pass, because it knows in front where values of
    // registers meet.
    static std::vector<Code> list_quick()
    {
        // A call on one way, with its result and a register that it changes. Memory would need
        // another pass.
        Code calls = make_code("call on one way", 3);
        branch(calls, 0, below(calls, 0, 2, 5), 1, 2);
        {
            Builder b(calls, calls.blocks[1]);
            Call one = call(b, b.read({3 * 8, 8}));
            one.writes_memory = false;
            b.call(one);
        }
        go(calls, 1, 2);
        leave(calls, 2);
        // The value from block 2 meets the old one in block 3, and both meet it again in block 4.
        Code meets = make_code("values that meet twice", 5);
        branch(meets, 0, below(meets, 0, 2, 5), 1, 4);
        branch(meets, 1, below(meets, 1, 3, 5), 2, 3);
        write(meets, 2, 4, 7);
        go(meets, 2, 3);
        go(meets, 3, 4);
        leave(meets, 4);
        return {calls, meets};
    }

    // The blocks of a function that execution never reaches, although a condition leads there.
    static std::set<uint32_t> list_unreached(const std::string &name)
    {
        if (name == "known answers")
            return {2};
        if (name == "two questions")
            return {5};
        return name == "one of four" ? std::set<uint32_t>{1} : std::set<uint32_t>{};
    }

    // Functions with the ways for which there is no input. All others have one.
    struct Promise
    {
        Code code;
        std::set<Ways::Way> open;
    };
    static std::vector<Promise> list_promises()
    {
        constexpr uint32_t leaves = Ways::Way::leaves;
        return {{find_in_a_table(), {}},
                {compare_two_calls(), {}},
                {point_into_the_frame(), {{0, 0}, {1, 0}, {3, leaves}}},
                {ask_an_undefined_flag(), {{1, 0}, {1, 1}, {3, leaves}, {4, leaves}}},
                {store_beside_a_table(false), {}},
                {store_beside_a_table(true), {}}};
    }

  private:
    // Nothing in the loop changes its condition.
    static Code wait()
    {
        Code code = make_code("wait", 3);
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            branch(code, 1, is_clear(b, b.read({0, 8}), 1), 2, 1);
        }
        write(code, 2, 0, 7);
        leave(code, 2);
        return code;
    }

    // Two jumps to other functions, and nothing else.
    static Code jump_to_two_places()
    {
        Code code = make_code("two places", 3);
        branch(code, 0, below(code, 0, 0, 5), 1, 2);
        for (uint32_t block : {1u, 2u})
        {
            code.blocks[block].value = Builder(code, code.blocks[block]).read({block * 8, 8});
            code.blocks[block].end = Block::End::computed;
        }
        return code;
    }

    // The frame keeps a register for the caller, and later the same place has something else that
    // another function gets.
    static Code use_a_saved_place()
    {
        Code code = make_code("saved place", 3);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t place = enter(b);
            b.store(place, b.read({first_saved * 8, 8}));
            b.call(call(b, b.number(64, 1)));
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t place = b.move(b.read({stack_offset, 8}), 32);
            b.write(4 * 8, b.load(place, 64));
            b.store(place, b.number(64, 5));
            b.call(call(b, place));
        }
        go(code, 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // Each round stores to another place in the frame, which the function never loads again, and
    // loads from a pointer. It can only find what an earlier round has stored.
    static Code load_after_other_rounds()
    {
        Code code = make_code("other rounds", 3);
        write(code, 0, 2, 0);
        {
            Builder b(code, code.blocks[0]);
            enter(b);
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t round = b.read({2 * 8, 8});
            const uint32_t index = b.calculate(Op::bit_and, round, b.number(64, 3));
            const uint32_t place = b.calculate(Op::add, b.read({stack_offset, 8}),
                                               b.calculate(Op::multiply, index, b.number(64, 8)));
            const uint32_t pointer =
                b.calculate(Op::add, b.read({0, 8}),
                            b.calculate(Op::multiply, index, b.number(64, uint64_t(0) - 16)));
            b.write(4 * 8, b.calculate(Op::add, b.read({4 * 8, 8}), b.load(pointer, 64)));
            b.store(place, round);
            // It changes all memory that others know.
            Call other = call(b, round);
            other.results = {{5 * 8, 8}};
            other.spoiled.clear();
            b.call(other);
        }
        add(code, 1, 2, 1);
        branch(code, 1, below(code, 1, 2, 4), 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // Two ways meet, and only one of them has loaded something. It is used there, and again later.
    static Code use_on_one_way()
    {
        Code code = make_code("one way", 6);
        const auto calculate = [](Builder &b)
        {
            const uint32_t loaded = b.load(b.read({8, 8}), 64);
            const uint32_t larger = b.calculate(Op::multiply, loaded, b.read({2 * 8, 8}));
            return b.calculate(Op::bit_xor, larger, b.read({3 * 8, 8}));
        };
        {
            Builder b(code, code.blocks[0]);
            branch(code, 0, is_clear(b, b.read({0, 8}), 1), 1, 2);
        }
        {
            Builder b(code, code.blocks[1]);
            const uint32_t value = calculate(b);
            b.write(4 * 8, b.calculate(Op::divide, value, b.number(64, 7)));
            b.write(5 * 8, b.calculate(Op::divide, value, b.number(64, 9)));
        }
        go(code, 1, 3);
        write(code, 2, 4, 1);
        go(code, 2, 3);
        {
            Builder b(code, code.blocks[3]);
            branch(code, 3, is_clear(b, b.read({0, 8}), 2), 4, 5);
        }
        {
            Builder b(code, code.blocks[4]);
            b.write(0, calculate(b));
        }
        go(code, 4, 5);
        leave(code, 5);
        return code;
    }

    // A branch gives a register one of two values. Later, another function can replace it. In the
    // end, the register has one of three, of which the last one is not there at that branch. The
    // last way to the end does not tell which of them it is.
    static Code replace_later()
    {
        Code code = make_code("replaced later", 7);
        {
            Builder b(code, code.blocks[0]);
            branch(code, 0, is_clear(b, b.load(b.read({0, 8}), 64), 1), 1, 2);
        }
        write(code, 1, 4, 5);
        go(code, 1, 3);
        {
            Builder b(code, code.blocks[2]);
            b.write(4 * 8, b.read({5 * 8, 8}));
        }
        go(code, 2, 3);
        {
            Builder b(code, code.blocks[3]);
            branch(code, 3, is_clear(b, b.read({8, 8}), 1), 5, 4);
        }
        {
            Builder b(code, code.blocks[4]);
            Call other = call(b, b.read({2 * 8, 8}));
            other.results = {{4 * 8, 8}};
            other.spoiled.clear();
            b.call(other);
            branch(code, 4, is_clear(b, b.read({8, 8}), 2), 5, 6);
        }
        {
            Builder b(code, code.blocks[5]);
            b.store(b.move(b.read({3 * 8, 8}), 8), b.number(64, 9));
        }
        go(code, 5, 6);
        {
            Builder b(code, code.blocks[6]);
            b.store(b.read({3 * 8, 8}), b.read({4 * 8, 8}));
        }
        leave(code, 6);
        return code;
    }

    // A variable of a loop can have an address of the frame, and is in a register that is not for
    // an argument.
    static Code give_in_another_register()
    {
        Code code = make_code("other register", 3);
        {
            Builder b(code, code.blocks[0]);
            b.write(8, enter(b));
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t place = b.read({8, 8});
            Call other = call(b, b.read({2 * 8, 8}));
            other.spoiled = {{8, 8}};
            b.call(other);
            const uint32_t next = b.load(b.read({3 * 8, 8}), 64);
            b.write(8, b.choose(is_clear(b, b.read({0, 8}), 1), place, next));
            branch(code, 1, is_clear(b, b.read({0, 8}), 2), 1, 2);
        }
        leave(code, 2, 64);
        return code;
    }

    // Another function gets the address of a saved register. It comes from a variable of the
    // outer loop, by way of one of the inner loop. Both are variables already when the counter
    // shows that the call is possible.
    static Code give_a_saved_place_away()
    {
        Code code = make_code("given in a loop", 9);
        write(code, 0, 2, 0);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t place = enter(b);
            b.store(place, b.read({first_saved * 8, 8}));
            b.write(5 * 8, b.move(place, uint64_t(0) - 8));
        }
        go(code, 0, 1);
        const auto ask = [&](Builder &b, uint64_t distance)
        { return is_clear(b, b.load(b.move(b.read({3 * 8, 8}), distance), 64), 1); };
        {
            Builder b(code, code.blocks[1]);
            b.write(8, b.read({5 * 8, 8}));
        }
        go(code, 1, 2);
        add(code, 2, 2, 1);
        branch(code, 2, below(code, 2, 2, 3), 4, 3);
        {
            Builder b(code, code.blocks[3]);
            b.call(call(b, b.move(b.read({8, 8}), 8)));
        }
        go(code, 3, 4);
        {
            Builder b(code, code.blocks[4]);
            branch(code, 4, ask(b, 0), 6, 5);
        }
        {
            Builder b(code, code.blocks[5]);
            b.write(8, b.load(b.read({3 * 8, 8}), 64));
        }
        go(code, 5, 6);
        {
            Builder b(code, code.blocks[6]);
            branch(code, 6, ask(b, 8), 2, 7);
        }
        {
            Builder b(code, code.blocks[7]);
            const uint32_t other = b.load(b.move(b.read({3 * 8, 8}), 16), 64);
            b.write(5 * 8, b.choose(ask(b, 24), b.read({5 * 8, 8}), other));
        }
        branch(code, 7, below(code, 7, 2, 9), 1, 8);
        {
            Builder b(code, code.blocks[8]);
            b.write(first_saved * 8, b.load(b.move(b.read({stack_offset, 8}), 32), 64));
        }
        leave(code, 8, 64);
        return code;
    }

    // The same with three loops, one behind the other, which all have two entries. Only one entry
    // of each has the address. Each loop has its own variable for it, and only the last one is
    // given away.
    static Code give_from_loop_to_loop()
    {
        Code code = make_code("given behind loops", 13);
        const auto ask = [&](uint32_t block, uint32_t yes, uint32_t no)
        {
            Builder b(code, code.blocks[block]);
            const uint32_t answer = b.load(b.move(b.read({3 * 8, 8}), block * 8), 64);
            branch(code, block, is_clear(b, answer, 1), yes, no);
        };
        {
            Builder b(code, code.blocks[0]);
            b.store(enter(b), b.read({first_saved * 8, 8}));
        }
        const uint32_t numbers[] = {1, 4, 5};
        for (uint32_t loop = 0; loop < 3; ++loop)
        {
            const uint32_t first = loop * 4;
            ask(first, first + 1, first + 3);
            {
                Builder b(code, code.blocks[first + 1]);
                b.write(numbers[loop] * 8, loop == 0 ? b.move(b.read({stack_offset, 8}), 24)
                                                     : b.read({numbers[loop - 1] * 8, 8}));
            }
            go(code, first + 1, first + 2);
            if (loop == 2)
            {
                Builder b(code, code.blocks[first + 2]);
                Call other = call(b, b.move(b.read({numbers[loop] * 8, 8}), 8));
                other.spoiled.clear();
                b.call(other);
            }
            ask(first + 2, first + 3, first + 4);
            ask(first + 3, first + 2, first + 4);
        }
        {
            Builder b(code, code.blocks[12]);
            b.write(first_saved * 8, b.load(b.move(b.read({stack_offset, 8}), 32), 64));
        }
        leave(code, 12, 64);
        return code;
    }

    // What two ways have given to a variable decides about a third one, which leads to the same
    // place as the first condition.
    static Code compare_a_choice()
    {
        Code code = make_code("choice", 7);
        branch(code, 0, below(code, 0, 0, 5), 5, 1);
        branch(code, 1, below(code, 1, 0, 7), 2, 3);
        for (uint32_t block : {2u, 3u})
        {
            Builder b(code, code.blocks[block]);
            b.write(3 * 8, b.load(b.read({(block - 1) * 8, 8}), 64));
            go(code, block, 4);
        }
        branch(code, 4, below(code, 4, 3, 9), 5, 6);
        for (uint32_t block : {5u, 6u})
        {
            Builder b(code, code.blocks[block]);
            b.store(b.read({8, 8}), b.number(64, block));
            leave(code, block);
        }
        return code;
    }
    // Two values that overlap are loaded before the store, and the result has only the start of
    // the second one. The end of it is not in the first one.
    static Code use_a_part_from_before()
    {
        Code code = make_code("part from before", 1);
        Builder b(code, code.blocks[0]);
        const uint32_t place = b.read({0, 8});
        const uint32_t first = b.load(place, 64), second = b.load(b.move(place, 6), 64);
        b.store(b.read({8, 8}), b.number(64, 9));
        b.write(0, b.calculate(Op::bit_xor, first, b.resize(b.extract(second, 0, 32), 64)));
        leave(code, 0);
        return code;
    }

    // Only one way loads the value. Memory has changed when the ways meet again, and there,
    // nothing tells which one it was. The first store can have a part of the value.
    static Code load_on_one_way()
    {
        Code code = make_code("load on one way", 5);
        {
            Builder b(code, code.blocks[0]);
            b.store(b.read({0, 8}), b.extract(b.read({2 * 8, 8}), 0, 32));
            b.write(4 * 8, b.read({8, 8}));
            branch(code, 0, is_clear(b, b.read({3 * 8, 8}), 2), 1, 3);
        }
        {
            Builder b(code, code.blocks[1]);
            b.write(4 * 8, b.load(b.read({8, 8}), 64));
            branch(code, 1, is_clear(b, b.read({3 * 8, 8}), 1), 2, 3);
        }
        for (uint32_t block : {2u, 3u})
        {
            Builder b(code, code.blocks[block]);
            b.store(b.read({5 * 8, 8}), block == 2 ? b.number(64, 1) : b.read({4 * 8, 8}));
            go(code, block, 4);
        }
        {
            Builder b(code, code.blocks[4]);
            b.write(0, b.read({4 * 8, 8}));
        }
        leave(code, 4);
        return code;
    }

    // The last two conditions decide nothing, and their ways go through blocks that do nothing.
    // Another condition leads to one of these blocks, too. It is executed more often than its
    // line.
    static Code pass_a_block()
    {
        Code code = make_code("passed", 7);
        const auto ask = [&](uint32_t block, uint64_t number, uint32_t yes, uint32_t no)
        {
            Builder b(code, code.blocks[block]);
            branch(code, block, b.calculate(Op::equal, b.read({0, 8}), b.number(64, number)), yes,
                   no);
        };
        ask(0, 1, 2, 1);
        ask(1, 2, 4, 2);
        {
            Builder b(code, code.blocks[2]);
            b.store(b.read({8, 8}), b.number(64, 14));
            branch(code, 2, is_clear(b, b.read({2 * 8, 8}), 1), 3, 6);
        }
        {
            Builder b(code, code.blocks[3]);
            branch(code, 3, is_clear(b, b.read({2 * 8, 8}), 2), 4, 5);
        }
        go(code, 4, 5);
        go(code, 5, 6);
        leave(code, 6);
        return code;
    }

    // One way goes through a loop that counts to seven, and calculates the same in each round. The
    // values after it are calculated and given once.
    static Code count_for_nothing()
    {
        Code code = make_code("for nothing", 4);
        write(code, 0, 4, 0);
        {
            Builder b(code, code.blocks[0]);
            branch(code, 0, is_clear(b, b.read({0, 8}), 1), 1, 2);
        }
        {
            Builder b(code, code.blocks[1]);
            const uint32_t product = b.calculate(Op::multiply, b.read({8, 8}), b.read({3 * 8, 8}));
            const uint32_t other = b.calculate(Op::bit_xor, product, b.read({6 * 8, 8}));
            const uint32_t value = b.calculate(Op::multiply, other, b.read({2 * 8, 8}));
            b.write(5 * 8, value);
            b.write(0, b.calculate(Op::bit_xor, value, b.number(64, 7)));
        }
        add(code, 1, 4, 1);
        {
            Builder b(code, code.blocks[1]);
            branch(code, 1, b.calculate(Op::equal, b.read({4 * 8, 8}), b.number(64, 7)), 3, 1);
        }
        {
            Builder b(code, code.blocks[2]);
            b.write(5 * 8, b.read({6 * 8, 8}));
        }
        go(code, 2, 3);
        write(code, 3, 4, 0);
        leave(code, 3);
        return code;
    }

    // Two addresses lead to the first way, and the processor refuses to store at one of them.
    static Code store_beside_a_table(bool is_reversed)
    {
        Code code = make_code("beside a table", 3);
        Constant table;
        table.address = first_constant;
        table.bytes.resize(8);
        code.constants = {table};
        {
            Builder b(code, code.blocks[0]);
            const uint32_t place = b.read({0, 8});
            b.store(place, b.number(64, 5));
            const auto is_at = [&](uint64_t distance)
            { return b.calculate(Op::equal, place, b.address(table.address + distance)); };
            const uint32_t first = is_at(is_reversed ? 64 : 0);
            const uint32_t second = is_at(is_reversed ? 0 : 64);
            branch(code, 0, b.calculate(Op::bit_or, first, second), 1, 2);
        }
        leave(code, 1);
        leave(code, 2);
        return code;
    }

    // The first input that fits has other numbers in the table than the program.
    static Code find_in_a_table()
    {
        Code code = make_code("find in a table", 4);
        Constant table;
        table.address = first_constant;
        table.bytes = {3, 1, 4, 1, 5, 9, 7, 6};
        code.constants = {table};
        branch(code, 0, below(code, 0, 0, 8), 1, 3);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t found =
                b.load(b.calculate(Op::add, b.address(table.address), b.read({0, 8})), 8);
            branch(code, 1, b.calculate(Op::equal, found, b.number(8, 7)), 2, 3);
        }
        leave(code, 2);
        leave(code, 3);
        return code;
    }

    // Each of two calls can store another number at the same place.
    static Code compare_two_calls()
    {
        Code code = make_code("two calls", 5);
        write(code, 0, 2, 0);
        go(code, 0, 1);
        add(code, 1, 2, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t place = b.read({3 * 8, 8});
            b.call(call(b, place));
            b.write(4 * 8, b.read({5 * 8, 8}));
            b.write(5 * 8, b.load(place, 64));
        }
        branch(code, 1, below(code, 1, 2, 2), 1, 2);
        {
            Builder b(code, code.blocks[2]);
            branch(code, 2, b.calculate(Op::equal, b.read({4 * 8, 8}), b.read({5 * 8, 8})), 3, 4);
        }
        leave(code, 3);
        leave(code, 4);
        return code;
    }

    // Only a pointer into the frame gets to the first way, and there the model is wrong.
    static Code point_into_the_frame()
    {
        Code code = make_code("into the frame", 5);
        for (uint32_t block : {0u, 1u})
        {
            Builder b(code, code.blocks[block]);
            const uint32_t place = b.move(b.read({stack_offset, 8}), uint64_t(0) - 32);
            const uint32_t input = b.read({0, 8});
            if (block == 0)
            {
                b.store(place, b.number(64, 1));
                b.store(input, b.number(64, 2));
                branch(code, 0, b.calculate(Op::equal, input, place), 1, 2);
            }
            else
                branch(code, 1, b.calculate(Op::equal, b.load(place, 64), b.number(64, 1)), 3, 4);
        }
        for (uint32_t block : {2u, 3u, 4u})
            leave(code, block);
        return code;
    }

    // An input leads to a question that no input answers.
    static Code ask_an_undefined_flag()
    {
        Code code = make_code("undefined flag", 5);
        branch(code, 0, below(code, 0, 0, 8), 1, 2);
        branch(code, 1, Builder(code, code.blocks[1]).undefined(1), 3, 4);
        for (uint32_t block : {2u, 3u, 4u})
            leave(code, block);
        return code;
    }

    // A loop with two entries. Both change the counter as much as a round does.
    static Code count_with_two_entries()
    {
        Code code = make_code("two entries", 6);
        branch(code, 0, below(code, 0, 0, 100), 1, 2);
        for (uint32_t block : {1u, 2u})
        {
            add(code, block, 2, 4);
            go(code, block, block + 2);
        }
        go(code, 3, 4);
        add(code, 4, 2, 4);
        branch(code, 4, below(code, 4, 2, 40), 3, 5);
        leave(code, 5);
        return code;
    }

    // At first the register is from 1 to 17. With the bits that it can have then, it is 1 or from
    // 8 to 255. Both together are all numbers of 8 bits.
    static Code set_a_flag()
    {
        Code code = make_code("flag", 3);
        write(code, 0, 2, 1);
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t flags = b.read({2 * 8, 8}), input = b.read({0, 8});
            b.write(2 * 8,
                    b.choose(is_clear(b, input, 1), b.calculate(Op::bit_or, flags, b.number(64, 8)),
                             b.calculate(Op::bit_or, flags, b.number(64, 16))));
            const uint32_t rest = b.calculate(Op::shift_right, input, b.number(64, 1));
            b.write(0, rest);
            branch(code, 1, is_clear(b, rest, 1), 2, 1);
        }
        leave(code, 2);
        return code;
    }

    // The way out of a loop leads back to it, so that the number of rounds has no limit.
    static Code go_on_after_the_end()
    {
        Code code = make_code("goes on", 5);
        write(code, 0, 2, 0);
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t count = b.read({2 * 8, 8});
            b.write(2 * 8, b.move(count, 1));
            b.write(4 * 8, b.calculate(Op::bit_or, b.read({4 * 8, 8}),
                                       b.calculate(Op::bit_and, count, b.number(64, 0xf0))));
            branch(code, 1, b.calculate(Op::equal, count, b.number(64, 2)), 2, 1);
        }
        branch(code, 2, below(code, 2, 0, uint64_t(1) << 62), 3, 4);
        add(code, 3, 0, 1);
        go(code, 3, 1);
        leave(code, 4);
        return code;
    }

    // A round finds the address of the frame that the last one has stored.
    static Code store_an_address()
    {
        Code code = make_code("stored address", 3);
        write(code, 0, 2, 0);
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t place = b.move(b.read({stack_offset, 8}), uint64_t(0) - 40);
            const uint32_t found = b.load(b.read({0, 8}), 64);
            b.store(place, b.read({2 * 8, 8}));
            b.store(found, b.number(64, 7));
            b.write(5 * 8, b.load(place, 64));
            b.store(b.read({0, 8}), place);
        }
        add(code, 1, 2, 1);
        branch(code, 1, below(code, 1, 2, 5), 1, 2);
        leave(code, 2);
        return code;
    }

    // An index has a limit in one block and none in the other.
    static Code check_an_index()
    {
        Code code = make_code("index", 5);
        limit_index(code);
        // The last target is the first one to be executed.
        const uint32_t is_small = below(code, 0, 2, 4);
        branch(code, 0, Builder(code, code.blocks[0]).invert(is_small), 1, 2);
        for (uint32_t block : {1u, 2u})
        {
            Builder b(code, code.blocks[block]);
            const uint32_t stack = b.read({stack_offset, 8});
            const uint32_t index = b.calculate(Op::multiply, b.read({2 * 8, 8}), b.number(64, 8));
            b.store(b.move(stack, uint64_t(0) - 32), b.read({0, 8}));
            b.store(b.move(b.calculate(Op::add, stack, index), uint64_t(0) - 64), b.read({8, 8}));
            b.write((3 + block) * 8, b.load(b.move(stack, uint64_t(0) - 32), 64));
            go(code, block, 3);
        }
        go(code, 3, 4);
        leave(code, 4);
        return code;
    }

    // Another function gets an address that can be the one of a place with a register of the
    // caller.
    static Code give_away_a_register()
    {
        Code code = make_code("given register", 3);
        limit_index(code);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t place = enter(b);
            const uint32_t index = b.calculate(Op::multiply, b.read({2 * 8, 8}), b.number(64, 8));
            b.store(place, b.read({first_saved * 8, 8}));
            b.call(call(b, b.move(b.calculate(Op::add, place, index), uint64_t(0) - 32)));
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            b.write(4 * 8, b.load(b.move(b.read({stack_offset, 8}), 32), 64));
        }
        go(code, 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // Another function gets the address of a variable in a register of which the database says
    // nothing.
    static Code give_an_address_away()
    {
        Code code = make_code("unknown argument", 3);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t place = enter(b);
            b.store(place, b.number(64, 5));
            b.write(8, place);
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            b.call(call(b, b.number(64, 1)));
            b.write(4 * 8, b.load(b.move(b.read({stack_offset, 8}), 32), 64));
        }
        go(code, 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // Only one of the blocks after a call looks at a place that the call has left alone.
    static Code check_after_a_call()
    {
        Code code = make_code("after a call", 4);
        limit_index(code);
        {
            Builder b(code, code.blocks[0]);
            b.call(call(b, enter(b)));
        }
        branch(code, 0, below(code, 0, 2, 4), 1, 2);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t index = b.calculate(Op::multiply, b.read({2 * 8, 8}), b.number(64, 8));
            b.write(4 * 8, b.load(b.calculate(Op::add, b.read({stack_offset, 8}), index), 64));
        }
        go(code, 1, 3);
        go(code, 2, 3);
        leave(code, 3, 64);
        return code;
    }

    // Another table has the index for the next round. All its numbers are entries of the first
    // one, but only the bits of its bytes would allow others.
    static Code follow_a_table()
    {
        Code code = make_code("follow a table", 5);
        write(code, 0, 2, 5);
        go(code, 0, 1);
        Constant table, numbers;
        table.address = first_constant;
        numbers.address = first_constant + 0x100;
        for (uint32_t at = 0; at < 6; ++at)
            table.pointers[at * 8] = address_of(at == 3 ? 4 : 2 + at % 2);
        table.bytes.resize(6 * 8);
        numbers.bytes = {3, 1, 4, 1, 5, 0, 2, 5};
        code.constants = {table, numbers};
        {
            Builder b(code, code.blocks[1]);
            const uint32_t index = b.calculate(Op::multiply, b.read({2 * 8, 8}), b.number(64, 8));
            code.blocks[1].value =
                b.load(b.calculate(Op::add, b.address(table.address), index), 64);
        }
        code.blocks[1].end = Block::End::computed;
        code.blocks[1].targets = {{2, {}}, {3, {}}, {4, {}}};
        for (uint32_t block : {2u, 3u})
        {
            Builder b(code, code.blocks[block]);
            const uint32_t input = b.read({5 * 8, 8});
            const uint32_t place = b.calculate(Op::bit_and, input, b.number(64, 7));
            b.write(
                2 * 8,
                b.resize(b.load(b.calculate(Op::add, b.address(numbers.address), place), 8), 64));
            b.write(5 * 8, b.calculate(Op::shift_right, input, b.number(64, 3)));
            go(code, block, 1);
        }
        leave(code, 4);
        return code;
    }

    // Where the register is 3, the table leads to one place only. The conditions of the other ones
    // do not show that they cannot hold, but together with the first one they do.
    static Code choose_after_a_proof()
    {
        Code code = make_code("table after a proof", 5);
        {
            Builder b(code, code.blocks[0]);
            branch(code, 0, b.calculate(Op::equal, b.read({2 * 8, 8}), b.number(64, 3)), 1, 4);
        }
        {
            Builder b(code, code.blocks[1]);
            const uint32_t next = b.move(b.read({2 * 8, 8}), 1);
            code.blocks[1].value = b.calculate(Op::bit_and, next, b.number(64, 3));
        }
        code.blocks[1].end = Block::End::table;
        code.blocks[1].targets = {{3, {0}}, {2, {1, 2}}, {2, {}}};
        write(code, 2, 0, 5);
        go(code, 2, 3);
        leave(code, 3);
        leave(code, 4);
        return code;
    }

    // Two blocks lead to each other, and both can be the first one. Execution gets there when the
    // counter is large, which looks possible until the number of rounds has a limit.
    static Code enter_by_a_large_number()
    {
        Code code = make_code("large number", 7);
        write(code, 0, 2, 0);
        go(code, 0, 1);
        branch(code, 1, below(code, 1, 2, 20), 2, 3);
        add(code, 2, 2, 1);
        branch(code, 2, below(code, 2, 2, 10), 1, 6);
        {
            // The first pass finds only one of the two ways.
            Builder b(code, code.blocks[3]);
            branch(code, 3, b.number(1, 0), 4, 5);
        }
        for (uint32_t block : {4u, 5u})
        {
            add(code, block, 0, 1);
            branch(code, block, below(code, block, 0, 9), 9 - block, 6);
        }
        leave(code, 6);
        return code;
    }

    // Both ways of a branch lead to the start of the loop, so that its condition tells nothing
    // about the number of rounds.
    static Code go_back_both_ways()
    {
        Code code = make_code("both ways back", 4);
        write(code, 0, 2, 0);
        go(code, 0, 1);
        add(code, 1, 2, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t last = b.calculate(Op::bit_and, b.read({6 * 8, 8}), b.number(64, 31));
            branch(code, 1, b.calculate(Op::equal, b.read({2 * 8, 8}), last), 3, 2);
        }
        branch(code, 2, below(code, 2, 2, 5), 1, 1);
        leave(code, 3);
        return code;
    }

    // A round can begin again before the condition at the end of the loop.
    static Code go_back_in_the_middle()
    {
        Code code = make_code("back in the middle", 6);
        // Nothing counts the rounds.
        {
            Builder b(code, code.blocks[0]);
            enter(b);
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            b.call(call(b, b.read({5 * 8, 8})));
            branch(code, 1, is_clear(b, b.read({0, 8}), 1), 2, 3);
        }
        for (uint32_t block : {2u, 3u})
        {
            Builder b(code, code.blocks[block]);
            b.store(b.read({block * 8, 8}), b.read({0, 8}));
        }
        {
            Builder b(code, code.blocks[2]);
            branch(code, 2, is_clear(b, b.read({0, 8}), 2), 4, 1);
        }
        go(code, 3, 4);
        {
            Builder b(code, code.blocks[4]);
            b.store(b.read({4 * 8, 8}), b.read({0, 8}));
            branch(code, 4, is_clear(b, b.read({0, 8}), 4), 1, 5);
        }
        leave(code, 5, 64);
        return code;
    }

    // Conditions that are always true lead around a block that would change the counter of a
    // loop: x * (x + 1) is even, and a square never has its second bit.
    static Code ask_what_is_known()
    {
        Code code = make_code("known answers", 5);
        write(code, 0, 2, 0);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t x = b.read({0, 8});
            const uint32_t product = b.calculate(Op::multiply, x, b.move(x, 1));
            branch(code, 0, is_clear(b, product, 1), 1, 2);
        }
        add(code, 1, 2, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t x = b.read({8, 8});
            branch(code, 1, is_clear(b, b.calculate(Op::multiply, x, x), 2), 3, 2);
        }
        {
            Builder b(code, code.blocks[2]);
            b.write(2 * 8, b.calculate(Op::bit_xor, b.read({2 * 8, 8}), b.read({5 * 8, 8})));
        }
        go(code, 2, 1);
        branch(code, 3, below(code, 3, 2, 5), 1, 4);
        leave(code, 4);
        return code;
    }

    // Two conditions that are made of the same operations: x * (x + 1) can have its second bit,
    // and (x + 1) * (x + 1) never has it.
    static Code ask_twice()
    {
        Code code = make_code("two questions", 7);
        for (uint32_t block : {0u, 3u})
        {
            Builder b(code, code.blocks[block]);
            // First the numbers, so that both conditions are made in the same order.
            b.number(64, 2);
            const uint32_t x = b.read({0, 8}), next = b.move(x, 1);
            const uint32_t product = b.calculate(Op::multiply, block == 0 ? x : next, next);
            branch(code, block, is_clear(b, product, 2), block + 1, block + 2);
            for (uint32_t way : {block + 1, block + 2})
            {
                write(code, way, 2 + block, way);
                go(code, way, block + 3);
            }
        }
        leave(code, 6);
        return code;
    }

    // Z3 excludes one target of a jump. Another one is where nobody has found code.
    // Only Z3 knows that the second branch is always taken. The jump needs what it checks,
    // because Z3 does not know the table.
    static Code jump_after_a_proof()
    {
        Code code = make_code("proved limit", 8);
        Constant table;
        table.address = first_constant;
        for (uint32_t at = 0; at < 4; ++at)
            table.pointers[at * 8] = address_of(3 + at);
        table.bytes.resize(4 * 8);
        code.constants = {table};
        const auto read_index = [&](Builder &b)
        { return b.calculate(Op::bit_and, b.read({0, 8}), b.number(64, 0xff)); };
        {
            Builder b(code, code.blocks[0]);
            const uint32_t x = read_index(b);
            branch(code, 0,
                   b.calculate(Op::below, b.calculate(Op::multiply, x, x), b.number(64, 16)), 1, 7);
        }
        {
            Builder b(code, code.blocks[1]);
            branch(code, 1, b.calculate(Op::below, read_index(b), b.number(64, 4)), 2, 7);
        }
        Builder b(code, code.blocks[2]);
        const uint32_t index = b.calculate(Op::multiply, read_index(b), b.number(64, 8));
        code.blocks[2].value = b.load(b.calculate(Op::add, b.address(table.address), index), 64);
        code.blocks[2].end = Block::End::computed;
        code.blocks[2].targets = {{3, {}}, {4, {}}, {5, {}}, {6, {}}};
        for (uint32_t block : {3u, 4u, 5u, 6u, 7u})
            leave(code, block);
        return code;
    }
    static Code jump_to_one_of_four()
    {
        Code code = make_code("one of four", 4);
        Builder b(code, code.blocks[0]);
        const uint32_t x = b.read({0, 8});
        const uint32_t is_square = is_clear(b, b.calculate(Op::multiply, x, x), 2);
        const uint32_t index = b.calculate(Op::bit_and, b.read({2 * 8, 8}), b.number(64, 3));
        const auto is = [&](uint64_t number)
        { return b.calculate(Op::equal, index, b.number(64, number)); };
        const uint32_t others =
            b.choose(is(0), b.address(address_of(3)),
                     b.choose(is(1), b.address(0x7000), b.address(address_of(2))));
        code.blocks[0].value = b.choose(is_square, others, b.address(address_of(1)));
        code.blocks[0].end = Block::End::computed;
        code.blocks[0].targets = {{1, {}}, {2, {}}, {3, {}}};
        for (uint32_t block : {1u, 2u, 3u})
            leave(code, block);
        return code;
    }

    // What is below the stack pointer belongs to the function that is called.
    static Code keep_below_the_stack()
    {
        Code code = make_code("below the stack", 2);
        Builder b(code, code.blocks[0]);
        const uint32_t place = b.move(b.read({stack_offset, 8}), uint64_t(0) - 32);
        b.store(place, b.read({5 * 8, 8}));
        b.call(call(b, b.number(64, 0)));
        b.write(4 * 8, b.load(place, 64));
        go(code, 0, 1);
        leave(code, 1);
        return code;
    }

    // The first round stores to an address from outside. The others store to one that came back
    // from a call, which can be the place in the frame that the call got.
    static Code store_in_a_loop()
    {
        Code code = make_code("stores in a loop", 3);
        write(code, 0, 2, 0);
        {
            Builder b(code, code.blocks[0]);
            b.call(call(b, enter(b)));
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t round = b.read({2 * 8, 8});
            b.write(4 * 8, b.load(b.move(b.read({stack_offset, 8}), 32), 64));
            b.store(b.choose(b.is_zero(round), b.read({5 * 8, 8}), b.read({0, 8})),
                    b.move(round, 100));
        }
        add(code, 1, 2, 1);
        branch(code, 1, below(code, 1, 2, 3), 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // In all rounds but the first one, an index can lead out of the frame, to a place that a
    // pointer from outside leads to as well.
    static Code store_at_any_index()
    {
        Code code = make_code("any index", 3);
        write(code, 0, 2, 0);
        {
            Builder b(code, code.blocks[0]);
            enter(b);
        }
        go(code, 0, 1);
        {
            Builder b(code, code.blocks[1]);
            const uint32_t pointer = b.read({0, 8}), round = b.read({2 * 8, 8});
            b.write(4 * 8, b.load(pointer, 64));
            const uint32_t stack = b.read({stack_offset, 8});
            const uint32_t distance = b.calculate(
                Op::bit_and, b.calculate(Op::subtract, pointer, stack), b.number(64, 0xff8));
            const uint32_t index = b.choose(b.is_zero(round), b.number(64, 0), distance);
            b.store(b.calculate(Op::add, stack, index), b.move(round, 100));
        }
        add(code, 1, 2, 1);
        branch(code, 1, below(code, 1, 2, 3), 1, 2);
        leave(code, 2, 64);
        return code;
    }

    // Only the branch before a table tells how many entries it has. The index begins at 5, and a
    // store in between could change nothing in the table.
    static Code jump_through_a_table()
    {
        Code code = make_code("table", 6);
        {
            Builder b(code, code.blocks[0]);
            const uint32_t index = b.move(b.read({2 * 8, 4}), uint64_t(0) - 5);
            b.store(b.read({0, 8}), index);
            b.write(3 * 8, b.resize(index, 64));
            branch(code, 0, b.calculate(Op::below, index, b.number(32, 6)), 1, 4);
        }
        Constant table;
        table.address = first_constant;
        for (uint32_t at = 0; at < 6; ++at)
            table.pointers[at * 8] = address_of(at == 3 ? 5 : at < 3 ? 2 : 3);
        table.bytes.resize(6 * 8);
        code.constants.push_back(std::move(table));
        Builder b(code, code.blocks[1]);
        code.blocks[1].end = Block::End::computed;
        code.blocks[1].value =
            b.load(b.calculate(Op::add, b.address(first_constant),
                               b.calculate(Op::multiply, b.read({3 * 8, 8}), b.number(64, 8))),
                   64);
        code.blocks[1].targets = {{2, {}}, {3, {}}, {5, {}}};
        for (uint32_t block : {2u, 3u, 5u})
            write(code, block, 4, block);
        go(code, 2, 4);
        go(code, 3, 4);
        go(code, 5, 4);
        leave(code, 4);
        return code;
    }

    static uint32_t is_clear(Builder &b, uint32_t value, uint64_t bits)
    {
        return b.is_zero(b.calculate(Op::bit_and, value, b.number(64, bits)));
    }
    static void limit_index(Code &code)
    {
        Builder b(code, code.blocks[0]);
        b.write(2 * 8, b.calculate(Op::bit_and, b.read({2 * 8, 8}), b.number(64, 7)));
    }
    // Makes room for 64 bytes. Returns the address of a place in the middle.
    static uint32_t enter(Builder &b)
    {
        const uint32_t stack = b.move(b.read({stack_offset, 8}), uint64_t(0) - 64);
        b.write(stack_offset, stack);
        return b.move(stack, 32);
    }
    static Call call(Builder &b, uint32_t argument)
    {
        Call call;
        call.name = "f";
        call.target = b.address(0x9000);
        call.arguments = {{argument, ""}};
        call.results = {{0, 8}};
        call.spoiled = {{8, 8}};
        return call;
    }
    static void go(Code &code, uint32_t block, uint32_t target)
    {
        code.blocks[block].end = Block::End::go;
        code.blocks[block].targets = {{target, {}}};
    }
    static void branch(Code &code, uint32_t block, uint32_t condition, uint32_t yes, uint32_t no)
    {
        code.blocks[block].end = Block::End::branch;
        code.blocks[block].value = condition;
        code.blocks[block].targets = {{yes, {}}, {no, {}}};
    }
    static void leave(Code &code, uint32_t block, uint64_t frame = 0)
    {
        Builder b(code, code.blocks[block]);
        const uint32_t stack = b.move(b.read({stack_offset, 8}), frame);
        b.write(stack_offset, b.move(stack, 8));
        code.blocks[block].end = Block::End::computed;
        code.blocks[block].value = b.load(stack, 64);
    }
    static uint32_t below(Code &code, uint32_t block, uint32_t number, uint64_t limit)
    {
        Builder b(code, code.blocks[block]);
        return b.calculate(Op::below, b.read({number * 8, 8}), b.number(64, limit));
    }
    static void write(Code &code, uint32_t block, uint32_t number, uint64_t value)
    {
        Builder b(code, code.blocks[block]);
        b.write(number * 8, b.number(64, value));
    }
    static void add(Code &code, uint32_t block, uint32_t number, uint64_t value)
    {
        Builder b(code, code.blocks[block]);
        b.write(number * 8, b.move(b.read({number * 8, 8}), value));
    }
};

void test_shapes()
{
    Numbers numbers;
    const std::map<std::string, std::string> texts = Shapes::list_texts();
    for (Code &code : Shapes::list())
    {
        check_code(code);
        const std::string name = code.name;
        const Subject subject(std::move(code));
        test_each_stop(subject, name);
        const size_t open = numbers.open;
        const Description description = test_function(subject, name, 1, 200, 80, numbers);
        check((numbers.open != open) == (name == "one of four"),
              name + ": whether a jump can go elsewhere");
        OutlineOptions usual, last_resort;
        last_resort.most_splits = 0;
        last_resort.has_older_memory = false;
        test_function(subject, name + ", usual", 2, 100, 80, numbers, &usual);
        test_function(subject, name + ", last resort", 2, 100, 80, numbers, &last_resort);
        if (const auto text = texts.find(name); text != texts.end())
        {
            const std::unique_ptr<Model> model = explore(subject.code);
            const std::string written =
                Texts::write(subject.code, *model, make_signature(subject.code, false));
            check(written == text->second, name + ": another text:\n" + written);
        }
        const std::set<uint32_t> unreached = Shapes::list_unreached(name);
        for (uint32_t block = 0; description.model && block < description.origins.size(); ++block)
            check(unreached.count(description.origins[block]) == 0 ||
                      !description.model->nodes[block].is_reached,
                  name + ": block " + std::to_string(block) + " is never reached");
        // Without time for questions, or when they are too long, everything stays that the rules
        // do not decide.
        DescribeOptions hurried, brief;
        hurried.ways.most = std::chrono::milliseconds(0);
        brief.ways.most_terms = 1;
        for (const DescribeOptions &options : {hurried, brief})
        {
            const Description all = describe(subject.code, options);
            for (uint32_t block : unreached)
                check(all.model->nodes[block].is_reached, name + ": nobody proved that block " +
                                                              std::to_string(block) +
                                                              " is not reached");
        }
    }
    for (const Code &code : Shapes::list_quick())
    {
        test_function(Subject(code), code.name, 3, 50, 80, numbers);
        ExploreOptions quick;
        quick.is_quick = true;
        std::string reasons;
        quick.explain = [&](const std::string &line) { reasons += "\n" + line; };
        const uint32_t passes = explore(code, quick)->passes;
        check(passes == 1,
              code.name + ": a quick model needs " + std::to_string(passes) + " passes" + reasons);
    }
    print(numbers);
}

void test_random(size_t count)
{
    Numbers numbers;
    // In the first one, a loop with several entries is reached only in some passes. In the next
    // one, all facts of a block together cannot hold. In the others, the text used a value
    // before it was there, or a variable that nothing had set, or would do so when a variable
    // replaced a value everywhere behind it. The last two need a copy of memory as it was, and
    // where it was there on only one of the ways, no copy helps.
    const std::vector<uint64_t> first{46595, 29140, 16299, 24762, 68480, 6043, 8919, 8595};
    for_each(count,
             [&](size_t at)
             {
                 const uint64_t seed = at < first.size() ? first[at] : at - first.size() + 1;
                 test_function(Subject(Writer(seed).write()), "function " + std::to_string(seed),
                               seed, 12, 60, numbers);
             });
    print(numbers);
}

// Gives some inputs of a random function a value. Whether one of them is for all the time.
bool fix_some(Code &code, Random &random, bool has_constants)
{
    bool is_constant = false;
    for (uint32_t count = 1 + random.below(4); count != 0; --count)
    {
        using Kind = Fixed::Kind;
        Fixed fixed;
        const uint32_t size = random.happens(3) ? 1u << random.below(3) : 8;
        const uint32_t offset = random.happens(4) ? random.below(9 - size) : 0;
        fixed.value.is_address = size == 8 && random.happens(8);
        fixed.value.number = fixed.value.is_address ? Number(64, 0x8000 + random.below(4) * 8)
                             : random.happens(3)    ? random.number(size * 8)
                                                    : Number(size * 8, random.below(6));
        fixed.kind = std::array{Kind::place, Kind::place, Kind::slot, Kind::memory,
                                Kind::constant}[random.below(has_constants ? 5 : 4)];
        if (fixed.kind == Kind::place)
            fixed.place = {random.below(general_registers) * 8 + offset, size};
        else
            fixed.address = (fixed.kind == Kind::slot ? 8 : 0x8000) + random.below(4) * 8 + offset;
        try
        {
            fix_value(code, fixed);
            is_constant |= fixed.kind == Kind::constant;
        }
        catch (const std::invalid_argument &)
        {
            // Two of them have a byte in common.
        }
    }
    return is_constant;
}

// Nobody reads an input from a register that has a value from somebody.
void check_fixed(const Code &code, const std::string &name)
{
    Signature signature = make_signature(code, false);
    View view = make_view(code, signature);
    check(view.description.code->fixed.size() == code.fixed.size(), name + " has lost a value");
    const Text text = write_text(*view.description.code, view.outline, signature);
    size_t values = 0;
    for (const Line &line : text.fixed)
        for (const Token &token : line.tokens)
            values += size_t(std::count(token.text.begin(), token.text.end(), '='));
    check(values == code.fixed.size(), name + ": the text does not tell all values");
    for (const Outline::Variable &each : view.outline.variables)
        for (const Fixed &fixed : code.fixed)
            check(each.kind != Outline::Variable::Kind::parameter ||
                      (fixed.kind == Fixed::Kind::place
                           ? !each.place || !fixed.place.contains(*each.place)
                       : fixed.kind == Fixed::Kind::slot
                           ? !each.slot || uint64_t(*each.slot) - fixed.address >= fixed.size()
                           : true),
                  name + ": a value is an input, too");
}

// Functions with values for some inputs, which only get inputs with these values.
void test_fixed(size_t count)
{
    Numbers numbers;
    std::atomic<size_t> constant{0}, refused{0}, shorter{0}, different{0};
    for_each(count,
             [&](size_t at)
             {
                 const uint64_t seed = at + 1;
                 const std::string name = "function " + std::to_string(seed) + " with values";
                 const Code original = Writer(seed).write();
                 Random random{mix(seed + 31)};
                 Code code = original;
                 const bool is_constant = fix_some(code, random, true);
                 if (is_constant && explore(code)->overwritten)
                 {
                     // The text would be wrong, and nobody could see it.
                     bool is_refused = false;
                     try
                     {
                         make_view(code, make_signature(code, false));
                     }
                     catch (const std::invalid_argument &)
                     {
                         is_refused = true;
                     }
                     check(is_refused, name + ": it writes to one of them");
                     ++refused;
                     code = original;
                     fix_some(code, random, false);
                 }
                 else
                     constant += is_constant;
                 check_fixed(code, name);
                 const Subject subject(std::move(code));
                 const Description with = test_function(subject, name, seed, 12, 60, numbers);
                 const Description without = describe(original);
                 if (!with.model)
                     return;
                 shorter += list_ways(*with.model).size() < list_ways(*without.model).size();
                 const Signature signature = make_signature(original, false);
                 different += Texts::write(original, *without.model, signature) !=
                              Texts::write(original, *with.model, signature);
             });
    print(numbers);
    std::printf("%zu of %zu functions have another text with values for some inputs, and %zu have "
                "fewer ways; %zu have a value that never changes, and %zu would change one\n",
                different.load(), count, shorter.load(), constant.load(), refused.load());
    // Many of these functions never read the inputs that were chosen.
    check(different * 5 > count && shorter * 50 > count && constant * 5 > count &&
              refused * 50 > count,
          "values for inputs hardly ever matter");
}

// Each function gets its order back, unless calls and stores can reach the number.
void test_flattened(size_t count)
{
    Numbers numbers;
    std::atomic<size_t> split{0}, in_frame{0}, split_in_frame{0}, blocks{0}, copies{0};
    for_each(count,
             [&](size_t at)
             {
                 const uint64_t seed = at + 1;
                 const Code function = Writer(seed).write();
                 Flattener flattener(function, seed);
                 const Subject subject(flattener.run());
                 const std::string name = "flattened function " + std::to_string(seed);
                 const Description description =
                     test_function(subject, name, seed, 6, 120, numbers);
                 if (!description.model)
                     return;
                 // The first block does not come back to the number.
                 std::map<uint32_t, size_t> found;
                 for (uint32_t block = 0; block < description.origins.size(); ++block)
                     if (const uint32_t origin = description.origins[block];
                         origin != 0 && origin < function.blocks.size() &&
                         description.model->nodes[block].is_reached)
                         ++found[origin];
                 // With one block, there is one number.
                 const bool has_order = description.splits != 0 || found.size() <= 1;
                 if (flattener.is_in_frame())
                 {
                     ++in_frame;
                     split_in_frame += has_order;
                     return;
                 }
                 check(has_order, name + " is still flattened");
                 split += has_order;
                 blocks += found.size();
                 for (const auto &[block, times] : found)
                     copies += times;
             });
    print(numbers);
    // In the others, a store with an index or a call can reach the number.
    check(split_in_frame * 2 > in_frame, "most functions with the number in the frame are split");
    std::printf("%zu of %zu flattened functions have their order back, with %zu copies of %zu "
                "blocks; %zu of %zu with the number in the frame\n",
                split.load(), count - in_frame.load(), copies.load(), blocks.load(),
                split_in_frame.load(), in_frame.load());
}

// Calls of a function, and the function in their place.

// Moves the blocks and the constants of a random function to other addresses.
Code move_function(Code code)
{
    const uint64_t last = address_of(uint32_t(code.blocks.size())),
                   last_constant = first_constant + code.constants.size() * 0x100;
    const auto move = [&](uint64_t &address)
    {
        if ((address >= first_address && address < last) ||
            (address >= first_constant && address < last_constant))
            address += 0x100000;
    };
    move(code.start);
    for (Block &block : code.blocks)
    {
        for (Mark &mark : block.marks)
            move(mark.address);
        for (Step &step : block.steps)
            if (step.op == Op::address)
                move(step.value);
    }
    for (Constant &constant : code.constants)
    {
        move(constant.address);
        for (auto &[at, address] : constant.pointers)
            move(address);
    }
    return code;
}

// Operations that refer to a list of the code.
void add_names(Code &code, Random &random)
{
    for (Block &block : code.blocks)
        if (random.happens(3))
        {
            Builder b(code, block);
            const uint32_t known = b.read({random.below(first_saved) * 8, 8});
            const uint32_t name =
                random.happens(2) ? b.named(64, "mystery", {known}) : b.outside(64, "clock", {});
            const uint32_t wide =
                b.calculate(Op::multiply, b.number(random.number(128)), b.resize(name, 128));
            b.write(random.below(first_saved) * 8, b.extract(wide, 64, 64));
        }
}

// Every call gets an instruction of its own, and most of them go to the function at `start`.
// Returns how many.
size_t add_calls(Code &code, uint64_t start, Random &random)
{
    size_t count = 0;
    const uint64_t first = code.blocks[0].marks[0].address;
    const auto place_of = [&](uint32_t block) { return first + block * block_bytes; };
    for (uint32_t number = 0; number < code.blocks.size(); ++number)
    {
        Block &block = code.blocks[number];
        block.marks = {{place_of(number), 16, 0}};
        for (uint32_t at = 0; at < block.steps.size(); ++at)
        {
            if (block.steps[at].op != Op::call)
                continue;
            Call &call = code.calls[size_t(block.steps[at].value)];
            if (call.kind == Call::Kind::function && !random.happens(4))
            {
                block.steps[call.target].value = start;
                // `Nested` needs them.
                call.results.clear();
                call.spoiled.clear();
                ++count;
            }
            // The next block can begin behind the call.
            Mark &last = block.marks.back();
            const uint32_t next = block.end == Block::End::go ? block.targets[0].block : 0;
            if (at + 1 == block.steps.size() && next > number)
                last.size = uint32_t(place_of(next) - last.address);
            else
                block.marks.push_back({last.address + last.size, 16, at + 1});
        }
    }
    check_code(code);
    return count;
}

// A function whose instructions have addresses of their own, because it can have copies.
struct Numbered
{
    explicit Numbered(const Code &function) : code(function), original(function)
    {
        for (uint32_t number = 0; number < code.blocks.size(); ++number)
        {
            std::vector<Mark> &marks = code.blocks[number].marks;
            // Nothing comes first, so that a block that leads to itself is no instruction that
            // repeats itself.
            marks.insert(marks.begin(), Mark{0, 1, 0});
            for (uint32_t at = 0; at < marks.size(); ++at)
            {
                marks[at].address = places.size();
                marks[at].size = 1;
                places.push_back({number, at});
            }
        }
    }

    Code code;
    const Code &original;
    std::vector<Position> places;
};

// Executes one instruction after the other, and follows calls of one function.
class Nested : public Direct
{
  public:
    Nested(const Subject &subject, const Numbered &callee, Inputs &inputs, Trace &trace,
           uint64_t seed)
        : Direct(subject, inputs, trace, Random{mix(seed + 2)}), subject_(subject), callee_(callee),
          inputs_(inputs), trace_(trace), registers(subject.code.register_bytes)
    {
        for (size_t at = 0; at < subject.registers.size(); ++at)
            registers.write(subject.registers[at]->place.offset, inputs.registers[at]);
    }

    // Until it leaves the function, or cannot go on.
    void run(const Numbered &function)
    {
        for (Position at;;)
        {
            const Block &block = function.original.blocks[at.block];
            if (at.mark != 0)
            {
                if (trace_.real_visits == most_instructions)
                {
                    is_over_ = true;
                    return;
                }
                ++trace_.real_visits;
                next_ = block.marks[at.mark - 1].address + block.marks[at.mark - 1].size;
            }
            const Outcome outcome = Machine(function.code, *this, registers).execute(at);
            if (is_over_ || trace_.is_unknown)
                return;
            if (outcome.kind == Outcome::Kind::instruction)
            {
                at = function.places[size_t(outcome.next)];
                continue;
            }
            trace_.has_stopped = outcome.kind == Outcome::Kind::stop;
            trace_.is_unknown = outcome.kind == Outcome::Kind::unknown;
            if (outcome.kind != Outcome::Kind::computed)
            {
                is_over_ = true;
                return;
            }
            const auto target = std::find_if(
                block.targets.begin(), block.targets.end(),
                [&](const Block::Target &each)
                {
                    return locate(function.original.blocks[each.block].marks[0].address) ==
                           outcome.next;
                });
            if (target == block.targets.end())
            {
                trace_.next = outcome.next;
                return;
            }
            at = {target->block, 0};
        }
    }

    void call(const Call &call, const MaybeNumber &target,
              const std::vector<MaybeNumber> &arguments, RegisterFile &file) override
    {
        if (!target || target->low() != locate(callee_.original.start))
        {
            Direct::call(call, target, arguments, file);
            return;
        }
        const uint64_t back = locate(next_);
        const Number stack = subtract(*file.read(subject_.stack()), Number(64, 8));
        file.write(subject_.stack().offset, stack);
        store(stack, Number(64, back), 64);
        if (trace_.is_unknown)
            return;
        run(callee_);
        // It can also leave for another place.
        if (trace_.next == back)
            trace_.next.reset();
        else
            is_over_ = true;
        returned += !is_over_;
    }

    size_t returned = 0;

  private:
    static constexpr size_t most_instructions = 400;

    const Subject &subject_;
    const Numbered &callee_;
    Inputs &inputs_;
    Trace &trace_;
    // Where the instruction ends.
    uint64_t next_ = 0;
    bool is_over_ = false;

  public:
    RegisterFile registers;
};

// The function with the copies does the same as the calls.
void test_inserted(size_t count)
{
    Numbers numbers;
    std::atomic<size_t> functions{0}, calls{0}, runs{0}, returned{0}, unknown{0};
    for_each(
        count,
        [&](size_t at)
        {
            const uint64_t seed = at + 1;
            const std::string name = "inserted function " + std::to_string(seed);
            Random random{mix(seed + 77)};
            Code caller = Writer(seed).write(),
                 callee = move_function(Writer(seed + count).write());
            add_names(caller, random);
            add_names(callee, random);
            // It can call itself.
            add_calls(callee, random.happens(2) ? callee.start : 0x9000, random);
            const size_t calls_of_function = add_calls(caller, callee.start, random);
            const std::optional<Code> inserted = insert_function(caller, callee);
            check(inserted.has_value() == (calls_of_function != 0),
                  name + ": whether the calls are replaced");
            if (!inserted)
                return;
            ++functions;
            calls += calls_of_function;
            const Subject subject(*inserted);
            const Numbered with_calls(caller), with_copies(*inserted), called(callee);
            for (uint64_t run = 1; run <= 12; ++run)
            {
                const uint64_t input = mix(seed * 1000 + run);
                Inputs inputs(subject, input), same_inputs(subject, input);
                Trace expected, trace;
                Nested right(subject, called, inputs, expected, input),
                    other(subject, called, same_inputs, trace, input);
                right.run(with_calls);
                other.run(with_copies);
                const std::string title = name + ", input " + std::to_string(run);
                ++runs;
                returned += right.returned;
                if (!check(expected.is_unknown == trace.is_unknown, title + " ends elsewhere"))
                    continue;
                // What happens then is not defined.
                unknown += trace.is_unknown;
                if (trace.is_unknown)
                    continue;
                check(expected.next == trace.next && expected.has_stopped == trace.has_stopped &&
                          expected.real_visits == trace.real_visits,
                      title + " goes another way");
                check(right.memory->changes() == other.memory->changes(),
                      title + " has other memory");
                for (const Register *each : subject.registers)
                    check(right.registers.read(each->place) == other.registers.read(each->place),
                          title + ": " + each->name + " is different");
                bool is_same = expected.calls.size() == trace.calls.size();
                for (size_t call = 0; is_same && call < trace.calls.size(); ++call)
                    is_same = expected.calls[call].arguments == trace.calls[call].arguments;
                check(is_same, title + " calls something else");
            }
            if (seed % 5 == 0)
                test_function(subject, name, seed, 4, 100, numbers);
        });
    print(numbers);
    std::printf("%zu functions with copies for %zu calls: %zu of %zu runs are the same, and %zu "
                "calls returned\n",
                functions.load(), calls.load(), runs.load() - unknown.load(), runs.load(),
                returned.load());
    check(functions * 3 > count && unknown * 4 < runs && returned * 2 > runs,
          "too few calls are executed");
}

// What others can see of two runs, and, when somebody wants it, the registers at their end.
std::string find_difference(const Trace &one, const Trace &other, bool has_registers)
{
    if (one.visits.size() != other.visits.size() || one.next != other.next ||
        one.has_stopped != other.has_stopped || one.is_unknown != other.is_unknown)
        return "has another end";
    for (size_t visit = 0; visit < one.visits.size(); ++visit)
        if (one.visits[visit].block != other.visits[visit].block)
            return "goes another way";
    for (size_t call = 0; call < one.calls.size(); ++call)
        if (call >= other.calls.size() || one.calls[call].target != other.calls[call].target ||
            one.calls[call].arguments != other.calls[call].arguments ||
            one.calls[call].writes != other.calls[call].writes)
            return "calls something else";
    if (one.visits.empty())
        return "";
    const Trace::Visit &last = one.visits.back(), &last_other = other.visits.back();
    if (one.next && has_registers && last.registers != last_other.registers)
        return "has other registers";
    std::set<uint64_t> places;
    for (const Trace::Visit *visit : {&last, &last_other})
        for (const Snapshot *each = visit->memory.get(); each; each = each->before().get())
            for (const auto &change : each->changes())
                places.insert(change.first);
    for (const uint64_t place : places)
        if (last.memory->read(place) != last_other.memory->read(place))
            return "has other memory";
    return "";
}

// Called functions change all registers that they do not have to keep, and the function does the
// same as before. When they change the others, it often does something else.
void test_kept_registers(size_t count)
{
    std::atomic<size_t> runs{0}, changed{0}, needed{0}, different{0};
    for_each(
        count,
        [&](size_t at)
        {
            const uint64_t seed = at + 1;
            const std::string name = "function " + std::to_string(seed) + " with careless calls";
            const Subject subject(Writer(seed).write());
            // With and without what the caller can see.
            std::vector<Place> at_end;
            if (seed % 2 == 0)
                for (const Register *each : subject.registers)
                    at_end.push_back(each->place);
            const NeededRegisters all_needed = find_needed_registers(subject.code, at_end);
            // Whether two visits of a block have the same in what is needed after it.
            const auto are_same = [&](const Trace::Visit &one, const Trace::Visit &other)
            {
                for (size_t number = 0; number < subject.registers.size(); ++number)
                {
                    const Place &place = subject.registers[number]->place;
                    for (uint32_t byte = 0; byte < place.size; ++byte)
                        if (all_needed.after[one.block][place.offset + byte] &&
                            extract(*one.registers[number], byte * 8, 8) !=
                                extract(*other.registers[number], byte * 8, 8))
                            return false;
                }
                return true;
            };
            for (uint64_t run = 1; run <= 6; ++run)
            {
                const uint64_t input = mix(seed * 1000 + run);
                // A trace loads from its inputs.
                Inputs inputs(subject, input), same(subject, input), others(subject, input);
                const auto execute_with =
                    [&](Inputs &given, bool changes_needed, std::atomic<size_t> &number)
                {
                    Random random{mix(input + 9)};
                    return execute(
                        subject, given, input, 60,
                        [&](const Call &call, RegisterFile &registers)
                        {
                            const std::vector<Place> &all =
                                all_needed.kept[size_t(&call - subject.single.calls.data())];
                            for (const Register *each : subject.registers)
                            {
                                const auto is_here = [&](const Place &place)
                                { return place == each->place; };
                                if (each->place == subject.stack() ||
                                    std::any_of(call.results.begin(), call.results.end(),
                                                is_here) ||
                                    std::any_of(call.spoiled.begin(), call.spoiled.end(),
                                                is_here) ||
                                    changes_needed != std::any_of(all.begin(), all.end(), is_here))
                                    continue;
                                registers.write(each->place.offset, Number(64, random.next()));
                                ++number;
                            }
                        });
                };
                const Trace expected = execute(subject, inputs, input, 60),
                            careless = execute_with(same, false, changed);
                std::string found = find_difference(expected, careless, !at_end.empty());
                for (size_t visit = 0; found.empty() && visit < expected.visits.size(); ++visit)
                    if (!are_same(expected.visits[visit], careless.visits[visit]))
                        found = "has another register at visit " + std::to_string(visit);
                check(found.empty(), name + ", input " + std::to_string(run) + " " + found);
                different +=
                    !find_difference(expected, execute_with(others, true, needed), !at_end.empty())
                         .empty();
                runs += !expected.calls.empty();
            }
        });
    std::printf("%zu runs with calls that changed %zu registers, and %zu that they have to keep: "
                "%zu runs are different then\n",
                runs.load(), changed.load(), needed.load(), different.load());
    check(changed * 2 > runs && different * 3 > runs, "calls keep too many registers");
}

// Calls that cannot be replaced.
void test_not_inserted()
{
    const auto end = [](Builder &b, Block &block)
    {
        const uint32_t stack = b.read({stack_offset, 8});
        b.write(stack_offset, b.move(stack, 8));
        block.end = Block::End::computed;
        block.value = b.load(stack, 64);
    };
    Code square = make_code("square", 1);
    {
        Builder b(square, square.blocks[0]);
        const uint32_t value = b.read({8, 8});
        b.write(0, b.calculate(Op::multiply, value, value));
        end(b, square.blocks[0]);
    }
    square = move_function(std::move(square));
    // A call in an instruction of its own, and what somebody adds in front of it or after it.
    using Add = std::function<void(Builder &)>;
    const auto call = [&](const Add &before, const Add &in, const Add &after, bool is_direct = true)
    {
        Code code = make_code("caller", 1);
        Block &block = code.blocks[0];
        Builder b(code, block);
        before(b);
        const uint32_t first = uint32_t(b.count());
        Call called;
        called.target = is_direct ? b.address(square.start) : b.read({0, 8});
        called.results = {{0, 8}};
        b.call(std::move(called));
        in(b);
        const uint32_t next = uint32_t(b.count());
        after(b);
        end(b, block);
        block.marks = {{0x1000, 4, 0}, {0x1004, 5, first}, {0x1009, 1, next}};
        check_code(code);
        return code;
    };
    const Add nothing = [](Builder &) {};
    uint32_t kept = 0;
    const Add keep = [&](Builder &b) { kept = b.read({16, 8}); },
              keep_number = [&](Builder &b) { kept = b.number(64, 5); },
              use = [&](Builder &b) { b.write(24, kept); };
    check(insert_function(call(nothing, nothing, nothing), square).has_value(), "a call");
    check(insert_function(call(keep_number, nothing, use), square).has_value(),
          "a number from before the call");
    check(!insert_function(call(keep, nothing, use), square), "a value from before the call");
    check(!insert_function(call(keep, use, nothing), square), "more in the same instruction");
    check(!insert_function(call(nothing, nothing, nothing, false), square), "an unknown target");
    check(!insert_function(square, square), "no call");

    Code jump = square;
    Builder b(jump, jump.blocks[0]);
    jump.blocks[0].value = b.address(0x9000);
    check(!insert_function(call(nothing, nothing, nothing), jump), "a jump to another function");

    Code other = square;
    other.architecture = "x86";
    check(!insert_function(call(nothing, nothing, nothing), other), "another processor");

    // Both functions know a part of the same table.
    Code caller = call(nothing, nothing, nothing);
    const auto add_table = [](Code &code, uint64_t address, uint32_t size)
    {
        Constant table;
        table.address = address;
        for (uint32_t at = 0; at < size; ++at)
            table.bytes.push_back(uint8_t(address + at));
        if (address <= 0x8010 && address + size >= 0x8018)
            table.pointers[uint32_t(0x8010 - address)] = 0x1234;
        code.constants.push_back(std::move(table));
    };
    for (uint64_t address = 0x7ff0; address <= 0x8030; address += 8)
        for (uint32_t size = 8; size <= 0x40; size += 8)
        {
            Code first = caller, second = square;
            add_table(first, 0x8000, 0x20);
            add_table(second, address, size);
            const std::optional<Code> both = insert_function(first, second);
            if (!check(both.has_value(), "two tables"))
                continue;
            for (uint64_t at = 0x7fe0; at < 0x8080; at += 8)
            {
                const std::optional<ConstantValue> found = read_constant(*both, at, 64),
                                                   one = read_constant(first, at, 64),
                                                   two = read_constant(second, at, 64);
                const std::optional<ConstantValue> &wanted = one ? one : two;
                check(found.has_value() == wanted.has_value() &&
                          (!found || (found->number == wanted->number &&
                                      found->is_address == wanted->is_address)),
                      "two tables at " + std::to_string(address) + " and " + std::to_string(at));
            }
        }
}

Code read(const std::filesystem::path &path)
{
    std::ifstream file(path, std::ios::binary);
    std::ostringstream text;
    text << file.rdbuf();
    return parse_code(text.str());
}

// Executes the code with an input that was found for a way. What nobody can choose, such as a flag
// that the processor leaves undefined, gets random numbers.
class Promised : public World
{
  public:
    Promised(const Subject &subject, const Witness &witness, uint64_t stack, uint64_t seed)
        : subject_(subject), witness_(witness), inputs_(subject, seed),
          registers_(subject.code.register_bytes)
    {
        for (const Register *each : subject.registers)
        {
            const uint32_t bits = each->place.size * 8;
            const auto found = witness.registers.find(each->name);
            registers_.write(each->place.offset, each->place == subject.stack()
                                                     ? Number(bits, stack)
                                                 : found != witness.registers.end() ? found->second
                                                                                    : Number(bits));
        }
    }

    // What is different from the input, or nothing.
    std::string run()
    {
        for (time_ = 0; time_ < witness_.ways.size(); ++time_)
        {
            const Ways::Way &way = witness_.ways[time_];
            const Block &block = subject_.code.blocks[way.node];
            const Outcome outcome =
                Machine(subject_.single, *this, registers_).execute({way.node, 1});
            if (!problem_.empty())
                return problem_;
            const std::string place =
                "visit " + std::to_string(time_) + ", block " + std::to_string(way.node) + ": ";
            std::optional<uint32_t> next;
            if (outcome.kind == Outcome::Kind::instruction)
                next = uint32_t(outcome.next / 2);
            else if (outcome.kind == Outcome::Kind::computed)
            {
                for (const Block::Target &each : block.targets)
                    if (locate(subject_.code.blocks[each.block].marks.at(0).address) ==
                        outcome.next)
                        next = each.block;
            }
            else
                return place + "execution does not go on";
            if (way.way == Ways::Way::leaves)
                return next ? place + "it does not leave the function"
                       : time_ + 1 != witness_.ways.size() ? place + "there are ways after the end"
                                                           : "";
            if (next != block.targets.at(way.way).block)
                return place + "it takes another way";
            if (time_ + 1 != witness_.ways.size() && witness_.ways[time_ + 1].node != *next)
                return place + "the next way begins elsewhere";
        }
        return "";
    }

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        uint8_t bytes[Number::most_bits / 8];
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const uint64_t place = shorten(address.value().low() + at);
            const auto found = written_.find(place);
            const auto given = witness_.memory.find(place);
            const std::optional<uint8_t> constant = inputs_.find_constant(place);
            bytes[at] = found != written_.end()          ? found->second
                        : constant                       ? *constant
                        : given != witness_.memory.end() ? given->second
                                                         : 0;
        }
        return Number::from_bytes(bytes, bits / 8);
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const uint64_t place = shorten(address.value().low() + at);
            if (inputs_.find_constant(place))
                problem_ = "visit " + std::to_string(time_) + ": it writes to constant memory";
            written_[place] = uint8_t(extract(value.value(), at * 8, 8).low());
        }
    }
    void call(const Call &call, const MaybeNumber &, const std::vector<MaybeNumber> &,
              RegisterFile &registers) override
    {
        const std::vector<Step> &steps = block().steps;
        const auto step = std::find_if(
            steps.begin(), steps.end(), [&](const Step &each)
            { return each.op == Op::call && &subject_.single.calls[size_t(each.value)] == &call; });
        const std::string place = place_of(size_t(step - steps.begin()));
        const auto give = [&](const std::vector<Place> &places, const std::string &what)
        {
            for (const Place &each : places)
                for (uint32_t at = 0; at < each.size; at += Number::most_bits / 8)
                    registers.write(each.offset + at,
                                    find(what + std::to_string(each.offset + at) + place,
                                         std::min(each.size - at, Number::most_bits / 8) * 8));
        };
        give(call.results, "result");
        give(call.spoiled, "spoiled");
        if (const auto found = witness_.changes.find({time_, "memory" + place});
            found != witness_.changes.end())
            for (const auto &[address, byte] : found->second)
                written_[address] = byte;
    }
    MaybeNumber name(const Step &step, const Named &named,
                     const std::vector<MaybeNumber> &operands) override
    {
        if (step.op == Op::outside && named.name == "undefined")
            return inputs_.invent(named.name + "@", time_, step.bits);
        if (step.op == Op::outside)
            return find(named.name + place_of(size_t(&step - block().steps.data())), step.bits);
        std::vector<Number> of;
        for (const MaybeNumber &operand : operands)
            of.push_back(operand.value());
        return inputs_.named(named.name, step.bits, of);
    }
    uint64_t locate(uint64_t address) override { return address + witness_.distance; }

  private:
    const Block &block() const { return subject_.single.blocks[witness_.ways[time_].node]; }
    std::string place_of(size_t step) const
    {
        return "@" + std::to_string(witness_.ways[time_].node) + "." + std::to_string(step);
    }
    Number find(const std::string &name, uint32_t bits)
    {
        const auto found = witness_.given.find({time_, name});
        if (found != witness_.given.end() && found->second.bits() == bits)
            return found->second;
        problem_ = "visit " + std::to_string(time_) + ": the input has no " + name;
        return Number(bits);
    }
    uint64_t shorten(uint64_t address) const
    {
        return address & mask_of(subject_.code.address_bits);
    }

    const Subject &subject_;
    const Witness &witness_;
    Inputs inputs_;
    RegisterFile registers_;
    std::unordered_map<uint64_t, uint8_t> written_;
    size_t time_ = 0;
    std::string problem_;
};

struct WitnessNumbers
{
    // All ways, those with an input, and those of them that need no results of calls.
    std::atomic<size_t> ways{0}, found{0}, alone{0};
    // Ways that random inputs take, and those of them without an input that was found: because
    // something decides that nobody can choose, and all others.
    std::atomic<size_t> taken{0}, undecided{0}, missed{0};
    std::atomic<size_t> questions{0}, milliseconds{0};
    // Writes what is missing.
    bool is_explained = false;
};

// Whoever tries an input has to begin with these values.
void check_values(const Code &code, const Witness &witness, uint64_t stack, const std::string &name)
{
    for (const Fixed &fixed : code.fixed)
    {
        const Number value = fixed.value.at(witness.distance);
        if (fixed.kind == Fixed::Kind::place)
        {
            const Register &whole = *code.find_register(fixed.place);
            const auto found = witness.registers.find(whole.name);
            check(found != witness.registers.end() &&
                      extract(found->second, (fixed.place.offset - whole.place.offset) * 8,
                              value.bits()) == value,
                  name + " has another value in " + whole.name);
            continue;
        }
        for (uint32_t at = 0; at < fixed.size(); ++at)
        {
            const auto found = witness.memory.find(
                fixed.address + at + (fixed.kind == Fixed::Kind::slot ? stack : witness.distance));
            check(found != witness.memory.end() && found->second == extract(value, at * 8, 8).low(),
                  name + " has another value in memory");
        }
    }
}

// Searches inputs for all ways of a model, and executes the code with them.
Witnesses check_witnesses(const Description &description, const std::string &name,
                          WitnessNumbers &numbers, const Deadline &deadline = {})
{
    WitnessOptions options;
    options.deadline = deadline;
    options.distance = moved;
    // The steps are limited, so that every run finds the same. Only products of large numbers
    // can take longer, because Z3 does not count all steps for them.
    options.most = std::chrono::seconds(15);
    options.most_questions = 10;
    options.most_steps = 300;
    const auto start = std::chrono::steady_clock::now();
    Witnesses result = find_witnesses(description, options);
    const size_t milliseconds = size_t(std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::steady_clock::now() - start)
                                           .count());
    numbers.milliseconds += milliseconds;
    numbers.questions += result.questions;
    if (numbers.is_explained && milliseconds > 500)
        std::printf("%s: %zu ms and %zu questions\n", name.c_str(), milliseconds, result.questions);
    const Subject subject(*description.code, description.origins);
    const std::set<Ways::Way> ways = list_ways(*description.model);
    numbers.ways += ways.size();
    for (const Ways::Way &way : ways)
        check(result.found.count(way) + result.open.count(way) == 1,
              name + ": way " + std::to_string(way.way) + " out of block " +
                  std::to_string(way.node) + " has an input, or a reason why not");
    std::set<const Witness *> checked;
    for (const auto &each_found : result.found)
    {
        const Ways::Way &way = each_found.first;
        const std::shared_ptr<const Witness> &witness = each_found.second;
        const std::string title = name + ", the input for way " + std::to_string(way.way) +
                                  " out of block " + std::to_string(way.node);
        check(ways.count(way) != 0, title + ": there is no such way");
        check(std::any_of(witness->ways.begin(), witness->ways.end(), [&](const Ways::Way &each)
                          { return each.node == way.node && each.way == way.way; }),
              title + " does not take it");
        ++numbers.found;
        numbers.alone += witness->given.empty();
        if (!checked.insert(witness.get()).second)
            continue;
        check_values(*description.code, *witness, options.stack, title);
        for (uint64_t seed : {1, 2})
        {
            const std::string problem = Promised(subject, *witness, options.stack, seed).run();
            check(problem.empty(), title + ", " + problem);
        }
    }
    // Everything that a random input does can be found, too.
    std::set<Ways::Way> taken;
    for (uint64_t seed = 1; seed <= 20; ++seed)
    {
        Inputs inputs(subject, mix(seed));
        const Trace trace = execute(subject, inputs, seed, 60);
        for (size_t at = 0; at + 1 < trace.visits.size(); ++at)
            for (const Ways::Way &way : ways)
                if (way.node == trace.visits[at].block && way.way != Ways::Way::leaves &&
                    description.code->blocks[way.node].targets[way.way].block ==
                        trace.visits[at + 1].block)
                    taken.insert(way);
        if (trace.next)
            taken.insert({trace.visits.back().block, Ways::Way::leaves});
    }
    numbers.taken += taken.size();
    for (const auto &[way, reason] : result.open)
    {
        const bool is_taken = taken.count(way) != 0;
        numbers.undecided += is_taken && reason == Witnesses::Reason::undecided;
        numbers.missed += is_taken && reason != Witnesses::Reason::undecided;
        if (numbers.is_explained && reason != Witnesses::Reason::undecided)
            std::printf("%s, way %d out of block %u has no input%s: %s\n", name.c_str(),
                        int(way.way), way.node, is_taken ? ", but execution takes it" : "",
                        name_of(reason));
    }
    return result;
}

// A random function with operations that only have a name. Some are flattened, and some have values
// for inputs.
Code write_with_names(uint64_t seed)
{
    Random random{mix(seed + 11)};
    Code code = Writer(seed).write();
    add_names(code, random);
    if (random.happens(4))
        code = Flattener(code, seed).run();
    if (random.happens(3))
        fix_some(code, random, false);
    return code;
}

void show_witnesses(uint64_t seed)
{
    const Subject subject(write_with_names(seed));
    const Description description = describe(subject.code);
    std::puts(to_text(*description.model).c_str());
    WitnessNumbers numbers;
    numbers.is_explained = true;
    check_witnesses(description, "function " + std::to_string(seed), numbers);
}

void test_witnesses(size_t count, bool is_explained = false)
{
    WitnessNumbers numbers, stopped;
    numbers.is_explained = is_explained;
    // Searches that were stopped and have found less than others.
    std::atomic<size_t> fewer{0};
    const auto test = [&](Code code, const std::string &name, uint64_t seed)
    {
        const Subject subject(std::move(code));
        const Description description = describe(subject.code);
        Random random{mix(seed + 23)};
        const size_t found =
            check_witnesses(description, name + ", described", numbers).found.size();
        // The same when it ends at any time.
        const uint32_t checks = random.below(2u << random.below(12));
        const Witnesses some = check_witnesses(
            description, name + ", stopped after " + std::to_string(checks) + " checks", stopped,
            Deadline::after_checks(checks));
        fewer += some.found.size() < found;
        // No input takes a way that was removed.
        Description plain;
        plain.code = std::make_unique<const Code>(subject.code);
        plain.model = explore(*plain.code);
        const Witnesses result = check_witnesses(plain, name, numbers);
        const std::set<Ways::Way> ways = list_ways(*description.model);
        for (const auto &[way, witness] : result.found)
            check(description.splits != 0 || ways.count(way) != 0,
                  name + ": an input takes way " + std::to_string(way.way) + " out of block " +
                      std::to_string(way.node) + ", which is called impossible");
    };
    uint64_t number = 0;
    for (Code &code : Shapes::list())
    {
        const std::string name = code.name;
        test(std::move(code), name, --number);
    }
    for (Shapes::Promise &each : Shapes::list_promises())
    {
        const Subject subject(std::move(each.code));
        const Description description = describe(subject.code);
        const Witnesses result = check_witnesses(description, subject.code.name, numbers);
        for (const Ways::Way &way : list_ways(*description.model))
            check(result.open.count(way) == each.open.count(way),
                  subject.code.name + ": whether way " + std::to_string(way.way) +
                      " out of block " + std::to_string(way.node) + " has an input");
        for (const Ways::Way &way : each.open)
            check(result.open.count(way) != 0, subject.code.name + ": block " +
                                                   std::to_string(way.node) +
                                                   " has an open way less");
    }
    for_each(count,
             [&](size_t at)
             {
                 const uint64_t seed = at + 1;
                 test(write_with_names(seed), "function " + std::to_string(seed), seed);
             });
    std::printf("%zu of %zu ways have an input, %zu of them without calls; random inputs take %zu "
                "ways: for %zu of them nobody can choose an input, and for %zu none was found; "
                "%zu questions, %.1f s\n",
                numbers.found.load(), numbers.ways.load(), numbers.alone.load(),
                numbers.taken.load(), numbers.undecided.load(), numbers.missed.load(),
                numbers.questions.load(), double(numbers.milliseconds.load()) / 1000);
    check(numbers.missed * 50 < numbers.taken, "most ways that can be taken have an input");
    std::printf("searches that were stopped at any time: %zu found less, %zu of %zu ways have an "
                "input\n",
                fewer.load(), stopped.found.load(), stopped.ways.load());
    check(fewer * 10 > count && stopped.found * 10 > stopped.ways,
          "searches are hardly ever stopped in the middle");
}

// Another thread cancels the work at any time. Then there is a view, or nothing.
void test_cancelled(size_t count)
{
    std::atomic<size_t> ready{0}, cancelled{0};
    for_each(count,
             [&](size_t at)
             {
                 const std::string name = "function " + std::to_string(at + 1) + ", cancelled";
                 const Code code = Writer(at + 1).write();
                 Random random{mix(at + 17)};
                 const std::chrono::microseconds wait(random.below(2u << random.below(16)));
                 ViewOptions options;
                 std::thread other(
                     [wait, deadline = options.deadline]
                     {
                         std::this_thread::sleep_for(wait);
                         deadline.cancel();
                     });
                 try
                 {
                     const Signature signature = make_signature(code, false);
                     View view = make_view(code, signature, options);
                     check(view.detail == View::Detail::complete, name + ", but not complete");
                     write_text(*view.description.code, view.outline, signature);
                     find_witnesses(view.description,
                                    [&]
                                    {
                                        WitnessOptions search;
                                        search.deadline = options.deadline;
                                        return search;
                                    }());
                     ++ready;
                 }
                 catch (const OutOfTime &stop)
                 {
                     check(stop.is_cancelled, name + ": " + stop.what());
                     ++cancelled;
                 }
                 catch (const std::exception &problem)
                 {
                     check(false, name + ": " + problem.what());
                 }
                 other.join();
             });
    std::printf("%zu views were ready before somebody cancelled them, and %zu were not\n",
                ready.load(), cancelled.load());
    check(ready != 0 && cancelled != 0, "views are always cancelled, or never");
    // Here it happens at the last question, and not much comes after it.
    for (const Code &code : Shapes::list_quick())
    {
        ViewOptions options;
        options.describe.ways.explain = [&](const std::string &) { options.deadline.cancel(); };
        bool has_stopped = false;
        try
        {
            make_view(code, make_signature(code, false), options);
        }
        catch (const OutOfTime &stop)
        {
            has_stopped = stop.is_cancelled;
        }
        check(has_stopped, code.name + ": there is a view although somebody has cancelled it");
    }
}

// Files with code, or directories with them.
struct FileOptions
{
    size_t runs = 6;
    // Without what is impossible, and with split loops.
    bool is_described = false;
    // Writes every question for Z3.
    bool has_questions = false;
};

void test_files(const std::vector<std::string> &names, const FileOptions &options)
{
    std::vector<std::filesystem::path> files;
    for (const std::string &name : names)
        if (std::filesystem::is_directory(name))
        {
            for (const auto &each : std::filesystem::directory_iterator(name))
                if (each.path().extension() == ".code")
                    files.push_back(each.path());
        }
        else
            files.push_back(name);
    std::sort(files.begin(), files.end());
    check(!files.empty(), "there are no files with code");
    Numbers numbers;
    std::mutex mutex;
    std::vector<std::pair<double, std::string>> times;
    for_each(
        files.size(),
        [&](size_t at)
        {
            const std::string name = files[at].filename().string();
            try
            {
                Subject subject(read(files[at]));
                // Nobody knows how large the variables are whose addresses it gives away.
                subject.written_bytes = 1;
                const auto start = std::chrono::steady_clock::now();
                Description description;
                DescribeOptions all;
                if (options.has_questions)
                    all.ways.explain = [&](const std::string &line)
                    { std::printf("%s, %s\n", name.c_str(), line.c_str()); };
                if (options.is_described)
                    description = describe(subject.code, all);
                else
                    description.model = explore(subject.code);
                const std::chrono::duration<double> time = std::chrono::steady_clock::now() - start;
                Model &model = *description.model;
                count_model(model, numbers);
                count_answers(description, numbers);
                std::optional<Subject> described;
                if (options.is_described)
                {
                    described.emplace(*description.code, description.origins);
                    described->written_bytes = 1;
                }
                for (size_t run = 1; run <= options.runs; ++run)
                {
                    const std::string title = name + ", input " + std::to_string(run);
                    const uint64_t seed = mix((at + 1) * 1000 + run);
                    check_run(described ? *described : subject, model, title, seed, 80, numbers);
                    if (description.splits != 0)
                        check_same(subject, *described, title, seed, 80);
                }
                const std::lock_guard<std::mutex> lock(mutex);
                times.emplace_back(time.count(), name);
                if (description.splits != 0)
                    std::printf("%s: %zu loops were split, %zu blocks instead of %zu\n",
                                name.c_str(), description.splits, description.code->blocks.size(),
                                subject.code.blocks.size());
                for (size_t node = 0; node < model.nodes.size(); ++node)
                    if (const Block &block = model.code->blocks[node];
                        model.nodes[node].leave != ModelNode::Leave::no &&
                        block.end == Block::End::computed && !block.targets.empty())
                        std::printf("%s: the jump of block %zu can go elsewhere\n", name.c_str(),
                                    node);
            }
            catch (const std::exception &problem)
            {
                check(false, name + ": " + problem.what());
            }
        });
    print(numbers);
    if (times.empty())
        return;
    std::sort(times.begin(), times.end());
    std::printf("time for a model: %.4f s in the middle, 95 %% within %.3f s, longest",
                times[times.size() / 2].first, times[times.size() * 95 / 100].first);
    for (size_t at = 0; at < std::min<size_t>(times.size(), 5); ++at)
        std::printf(" %.1f s (%s)", times[times.size() - 1 - at].first,
                    times[times.size() - 1 - at].second.c_str());
    std::puts("");
}

void show(const Subject &subject, const std::string &name, uint64_t seed)
{
    ExploreOptions options;
    options.explain = [](const std::string &line) { std::puts(line.c_str()); };
    for (size_t at = 0; at < subject.code.blocks.size(); ++at)
    {
        std::printf("block %zu leads to", at);
        for (const Block::Target &target : subject.code.blocks[at].targets)
            std::printf(" %u", target.block);
        std::puts("");
    }
    std::puts(to_text(*explore(subject.code, options)).c_str());
    DescribeOptions all;
    all.split.explain = all.ways.explain = options.explain;
    const Description description = describe(subject.code, all);
    std::printf("without what is impossible, after %zu loops were split:\n", description.splits);
    std::puts(to_text(*description.model).c_str());
    std::puts(Texts::write(subject.code, *explore(subject.code), make_signature(subject.code, true))
                  .c_str());
    Numbers numbers;
    test_function(subject, name, seed, 200, 80, numbers);
}
} // namespace

int main(int count, char **arguments)
{
    // Without anything: some random functions, or many with `--long`. Otherwise files with code,
    // or directories with them, whose models are only made with `--time`. With `--describe`, it
    // removes what is impossible and splits loops, and `--questions` after it writes what Z3 is
    // asked. `--show` writes the model and the text of one function, and `--code` the code of a
    // random one.
    std::vector<std::string> all(arguments + 1, arguments + count);
    FileOptions options;
    if (all.size() > 1 && all[0] == "--time")
    {
        all.erase(all.begin());
        options.runs = 0;
    }
    if (all.size() > 1 && all[0] == "--describe")
    {
        all.erase(all.begin());
        options.is_described = true;
    }
    if (all.size() > 1 && options.is_described && all[0] == "--questions")
    {
        all.erase(all.begin());
        options.has_questions = true;
    }
    if (options.runs == 0 || options.is_described)
        test_files(all, options);
    else if (all.size() == 2 && all[0] == "--show-flattened")
    {
        const uint64_t seed = std::strtoull(all[1].c_str(), nullptr, 10);
        show(Subject(Flattener(Writer(seed).write(), seed).run()), "function", seed);
    }
    else if (all.size() == 2 && all[0] == "--code")
        std::fputs(to_text(Writer(std::strtoull(all[1].c_str(), nullptr, 10)).write()).c_str(),
                   stdout);
    else if (all.size() == 2 && all[0] == "--show")
    {
        if (std::filesystem::exists(all[1]))
            show(Subject(read(all[1])), all[1], 1);
        else if (const uint64_t seed = std::strtoull(all[1].c_str(), nullptr, 10); seed != 0)
            show(Subject(Writer(seed).write()), "function", seed);
        else
            for (Code &code : Shapes::list())
                if (code.name == all[1])
                    show(Subject(std::move(code)), all[1], 1);
    }
    else if (all.size() == 2 && all[0] == "--show-witnesses")
        show_witnesses(std::strtoull(all[1].c_str(), nullptr, 10));
    else if (all.size() == 2 && all[0] == "--witnesses")
        test_witnesses(size_t(std::strtoull(all[1].c_str(), nullptr, 10)), true);
    else if (!all.empty() && all[0] != "--long")
        test_files(all, options);
    else
    {
        test_shapes();
        test_random(all.empty() ? 5000 : 100000);
        test_fixed(all.empty() ? 1000 : 20000);
        test_flattened(all.empty() ? 1000 : 20000);
        test_not_inserted();
        test_kept_registers(all.empty() ? 5000 : 100000);
        test_inserted(all.empty() ? 2000 : 40000);
        test_witnesses(all.empty() ? 200 : 5000);
        test_cancelled(all.empty() ? 1000 : 20000);
        print(text_numbers);
        print(formula_numbers);
        print(stopped_numbers);
        std::printf("views that were stopped at any time: %zu complete, %zu partial, %zu quick\n",
                    view_numbers[0].load(), view_numbers[1].load(), view_numbers[2].load());
        // Few random functions need a second model, and only those can be partial before the text.
        for (const std::atomic<size_t> &each : view_numbers)
            check(each * 50 > view_numbers[0] + view_numbers[1] + view_numbers[2],
                  "views have hardly ever one of their details");
    }
    if (failures)
    {
        std::fprintf(stderr, "%d failures\n", failures.load());
        return 1;
    }
    std::puts("symbolic models: all functions passed");
    return 0;
}
