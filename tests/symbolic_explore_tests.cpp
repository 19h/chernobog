// Models of whole functions: random ones with loops, a frame, pointers and calls, and those in
// files with code. See symbolic_runs.hpp for what is compared.
#include "symbolic/code/builder.hpp"
#include "symbolic/code/text.hpp"
#include "symbolic/explore/explorer.hpp"
#include "symbolic_runs.hpp"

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
constexpr uint64_t block_bytes = 0x100, first_address = 0x1000;
// The last registers belong to the caller.
constexpr uint32_t first_saved = 6;

uint64_t address_of(uint32_t block) { return first_address + block * block_bytes; }

Code make_code(const std::string &name, uint32_t blocks)
{
    Code code;
    code.name = name;
    code.architecture = "x86-64";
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
        switch (random_.below(8))
        {
        case 0:
        case 1:
            go(block, forward());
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
            values_.push_back(b.load(address(b), bits));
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
                for (uint32_t at = 1; at < first_saved; ++at)
                    if (at != 2)
                        call.spoiled.push_back({at * 8, 8});
                call.writes_memory = !random_.happens(4);
                b.call(std::move(call));
                values_.clear();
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

void test_function(const Subject &subject, const std::string &name, uint64_t seed, size_t runs,
                   size_t most_visits, Numbers &numbers)
{
    try
    {
        const std::unique_ptr<Model> model = explore(subject.code);
        count_model(*model, numbers);
        for (size_t run = 1; run <= runs; ++run)
            check_run(subject, *model, name + ", input " + std::to_string(run),
                      mix(seed * 1000 + run), most_visits, numbers);
    }
    catch (const std::exception &problem)
    {
        check(false, name + ": " + problem.what());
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

// Functions for what random ones hardly reach.
class Shapes
{
  public:
    static std::vector<Code> list()
    {
        return {count_with_two_entries(), go_on_after_the_end(),  store_an_address(),
                check_an_index(),         give_away_a_register(), check_after_a_call()};
    }

  private:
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
    for (Code &code : Shapes::list())
    {
        check_code(code);
        const std::string name = code.name;
        test_function(Subject(std::move(code)), name, 1, 200, 80, numbers);
    }
    print(numbers);
}

void test_random(size_t count)
{
    Numbers numbers;
    for_each(count,
             [&](size_t at)
             {
                 const uint64_t seed = at + 1;
                 test_function(Subject(Writer(seed).write()), "function " + std::to_string(seed),
                               seed, 12, 60, numbers);
             });
    print(numbers);
}

Code read(const std::filesystem::path &path)
{
    std::ifstream file(path, std::ios::binary);
    std::ostringstream text;
    text << file.rdbuf();
    return parse_code(text.str());
}

// Files with code, or directories with them.
void test_files(const std::vector<std::string> &names, size_t runs)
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
    for_each(files.size(),
             [&](size_t at)
             {
                 const std::string name = files[at].filename().string();
                 try
                 {
                     Subject subject(read(files[at]));
                     // Nobody knows how large the variables are whose addresses it gives away.
                     subject.written_bytes = 1;
                     const auto start = std::chrono::steady_clock::now();
                     const std::unique_ptr<Model> model = explore(subject.code);
                     const std::chrono::duration<double> time =
                         std::chrono::steady_clock::now() - start;
                     count_model(*model, numbers);
                     for (size_t run = 1; run <= runs; ++run)
                         check_run(subject, *model, name + ", input " + std::to_string(run),
                                   mix((at + 1) * 1000 + run), 80, numbers);
                     const std::lock_guard<std::mutex> lock(mutex);
                     times.emplace_back(time.count(), name);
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
    Numbers numbers;
    test_function(subject, name, seed, 12, 80, numbers);
}
} // namespace

int main(int count, char **arguments)
{
    // Without anything: some random functions, or many with `--long`. Otherwise files with code,
    // or directories with them, whose models are only made with `--time`. `--show` writes the
    // model of one function.
    std::vector<std::string> all(arguments + 1, arguments + count);
    if (all.size() > 1 && all[0] == "--time")
    {
        all.erase(all.begin());
        test_files(all, 0);
    }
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
    else if (!all.empty() && all[0] != "--long")
        test_files(all, 6);
    else
    {
        test_shapes();
        test_random(all.empty() ? 5000 : 100000);
    }
    if (failures)
    {
        std::fprintf(stderr, "%d failures\n", failures.load());
        return 1;
    }
    std::puts("symbolic models: all functions passed");
    return 0;
}
