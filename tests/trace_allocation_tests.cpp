// Memory that programs get from functions. Programs that run at random know what they
// have, and the recordings must show the same.
#include "trace/allocations.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <functional>
#include <map>
#include <set>

using namespace chernobog::trace;
using End = Allocation::End;

namespace
{
constexpr uint64_t unknown = Allocation::unknown;
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    // The first ones tell enough.
    if (++failures <= 40)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
    bool one_of(uint64_t count) { return !below(count); }
};

// ---- A program that runs at random ----

constexpr uint64_t program = 0x558123400000, library = 0x7f0000000000, other = 0x7f0000100000,
                   loader = 0x7f0000200000, heap = 0x20000000, stacks = 0x7ffe0000;
constexpr uint64_t first_context = 7, contexts = 2;

enum Cell : uint16_t
{
    rax,
    rdi,
    rsi,
    rdx,
    rsp
};

enum Function : uint32_t
{
    allocates,
    allocates_many,
    resizes,
    releases,
    functions
};
constexpr const char *names[] = {"malloc", "calloc", "realloc", "free"};
constexpr uint64_t at_library(uint32_t function) { return 0x1000 + 0x100 * function; }
// Import stubs of the program and of another library, and functions of the program that
// end with one of the functions.
constexpr uint64_t at_stub(uint32_t function) { return 0x2000 + 0x10 * function; }
constexpr uint64_t at_tail(uint32_t function) { return 0x3000 + 0x100 * function; }

// How a program calls a function.
enum class Way : uint8_t
{
    stub,
    // From a library with a stub of its own.
    other_stub,
    direct,
    // A function that ends with a jump to it, or that only moves the arguments.
    tail,
    mover
};

class HeapModel
{
  public:
    HeapModel(rxt::RecordingWriter &file, uint64_t seed)
        : lane_(file, "", first_context), random_{seed}
    {
        Output process;
        process.varint(first_context);
        process.varint(1);
        lane_.system_event(rxt::system_code::process, std::move(process));
        uint64_t number = 0;
        for (const uint64_t base : {program, library, other, loader})
            load(number++, base, base == program);
    }

    void run(size_t operations)
    {
        // What a stub is for can be seen when it is used again after it was bound.
        for (uint32_t round = 0; round < 2; ++round)
            for (uint32_t function = 0; function < functions; ++function)
                for (const Way way : {Way::stub, Way::other_stub})
                {
                    call(function, way);
                    finish_all();
                }
        for (size_t done = 0; done < operations;)
        {
            if (random_.one_of(5))
                switch_context();
            if (!threads_[current_].waiting.empty())
            {
                go_on();
                continue;
            }
            ++done;
            if (random_.one_of(4))
                step(program + 0x1000);
            else if (random_.one_of(6))
                call_emulated();
            else if (random_.one_of(40) && !there_.empty())
                // Something forgets the memory, and the recording cannot tell.
                forgotten_.insert(some_address());
            else
                call(uint32_t(random_.below(functions)), Way(random_.below(5)));
        }
        if (random_.one_of(2))
            finish_all();
        finish();
    }

    // In the order of the first event that is known.
    std::vector<Allocation> list;
    uint64_t unplaced = 0;
    uint64_t events() const { return lane_.instructions(); }

  private:
    struct Thread
    {
        // What it does next, the last one first.
        std::vector<std::function<void()>> waiting;
        std::vector<uint64_t> returns;
        // Where the last return went.
        uint64_t landing = 0;
        // Something that was allocated, which its next instruction finds.
        std::optional<Allocation> found;
        // Whether it has called a function that has not begun, whether a result is on
        // its way, and whether that is an error.
        bool is_entering = false, is_allocating = false, is_failing = false;
    };

    // ---- Instructions ----

    void load(uint64_t number, uint64_t base, bool is_program)
    {
        Output module;
        for (const uint64_t field : {number, base, uint64_t(0x10000), uint64_t(0),
                                     uint64_t(is_program), uint64_t(rxt::ImageFormat::elf)})
            module.varint(field);
        module.data({});
        module.data({});
        module.text("/lib/" + std::to_string(number));
        lane_.system_event(rxt::system_code::loaded, std::move(module));
    }

    void switch_context()
    {
        current_ = random_.below(contexts);
        lane_.switch_to(first_context + current_);
    }

    uint64_t stack() const
    {
        return stacks + 0x10000 * current_ + 0x8000 - 8 * threads_[current_].returns.size();
    }

    // Returns the event of the instruction.
    uint64_t step(uint64_t address, const std::vector<uint8_t> &bytes = {0x90},
                  const std::vector<std::pair<Cell, uint64_t>> &changes = {})
    {
        const uint64_t event = lane_.instructions();
        Thread &thread = threads_[current_];
        if (thread.found)
        {
            Allocation found = *thread.found;
            thread.found.reset();
            found.begin = event;
            allocate(found);
        }
        for (const auto &[cell, value] : changes)
            lane_.change(cell, value);
        lane_.instruction(lane_.site(address, 64, {bytes.data(), bytes.size()}));
        return event;
    }

    uint64_t call_instruction(uint64_t address, uint8_t opcode)
    {
        const std::vector<uint8_t> bytes = opcode == 0xff
                                               ? std::vector<uint8_t>{0xff, 0xd0}
                                               : std::vector<uint8_t>{opcode, 0, 0, 0, 0};
        const uint64_t next = address + bytes.size();
        threads_[current_].returns.push_back(next);
        lane_.access(true, stack(), 8, next);
        return step(address, bytes, {{rsp, stack()}});
    }

    uint64_t return_instruction(uint64_t address)
    {
        Thread &thread = threads_[current_];
        thread.landing = thread.returns.back();
        lane_.access(false, stack(), 8, thread.landing);
        thread.returns.pop_back();
        return step(address, {0xc3}, {{rsp, stack()}});
    }

    // The instruction behind the call that returned last.
    void land() { step(threads_[current_].landing); }

    // ---- What the program has ----

    uint64_t some_address()
    {
        auto entry = there_.begin();
        std::advance(entry, random_.below(there_.size()));
        return entry->first;
    }

    // Memory that no thread has, or that the recording wrongly believes to be there.
    // The emulated system can also give out a part of what another function got.
    uint64_t new_address(uint64_t size)
    {
        if (!forgotten_.empty() && random_.one_of(2))
        {
            const uint64_t address = *forgotten_.begin();
            forgotten_.erase(forgotten_.begin());
            return address + (random_.one_of(2) ? 0x10 * random_.below(0x18) : 0);
        }
        for (;;)
        {
            const uint64_t address = heap + 0x10 * random_.below(0x2000);
            const bool is_free = std::none_of(
                there_.begin(), there_.end(), [&](const auto &entry)
                { return entry.first < address + size + 1 && address < entry.first + 0x400; });
            const bool is_reserved =
                std::any_of(reserved_.begin(), reserved_.end(), [&](uint64_t taken)
                            { return taken < address + size + 1 && address < taken + 0x400; });
            if (is_free && !is_reserved)
                return address;
        }
    }

    static uint64_t size_of(const Allocation &allocation)
    {
        return allocation.size == unknown || !allocation.size ? 1 : allocation.size;
    }

    void allocate(const Allocation &allocation)
    {
        reserved_.erase(allocation.address);
        for (auto entry = there_.begin(); entry != there_.end();)
        {
            Allocation &old = list[entry->second];
            const uint64_t end = allocation.address + size_of(allocation),
                           old_end = old.address + size_of(old);
            const bool is_part = old.address < allocation.address && end <= old_end &&
                                 old.allocated.function != allocation.allocated.function;
            if (old.address < end && allocation.address < old_end && !is_part)
            {
                old.end = End::replaced;
                old.last = std::max(allocation.allocated.event, old.begin);
                entry = there_.erase(entry);
            }
            else
                ++entry;
        }
        there_[allocation.address] = list.size();
        seen_.insert(allocation.address);
        list.push_back(allocation);
    }

    void release(uint64_t address, uint64_t event, uint32_t function, End end)
    {
        const auto known = there_.find(address);
        size_t number = list.size();
        if (known != there_.end())
        {
            number = known->second;
            there_.erase(known);
        }
        else
        {
            Allocation allocation;
            allocation.address = address;
            allocation.is_repeated = seen_.count(address);
            list.push_back(allocation);
        }
        seen_.insert(address);
        forgotten_.erase(address);
        list[number].end = end;
        list[number].last = event;
        list[number].released = {event, function};
    }

    // ---- Calls ----

    // What a call is given and what it gives back.
    struct Work
    {
        uint32_t function = 0;
        uint64_t pointer = 0, size = 0, count = 1, value = 0;
    };

    Work choose_work(uint32_t function)
    {
        Work work;
        work.function = function;
        work.size = random_.one_of(12) ? 0 : 1 + random_.below(0x100);
        if (function == allocates_many)
            work.count = random_.below(4);
        if (function == resizes || function == releases)
        {
            // Some are wrong.
            if (random_.one_of(15))
                work.pointer = heap + 0x40000 + 0x10 * random_.below(8);
            else if (!there_.empty() && !random_.one_of(8))
                work.pointer = some_address();
        }
        const bool is_released = function == resizes && work.pointer && !work.size;
        if (function != releases && !is_released && !random_.one_of(8))
        {
            work.value = new_address(work.size * work.count);
            if (function == resizes && work.pointer && random_.one_of(3) &&
                there_.count(work.pointer))
                work.value = work.pointer;
            reserved_.insert(work.value);
        }
        return work;
    }

    std::vector<std::pair<Cell, uint64_t>> arguments_of(const Work &work) const
    {
        switch (work.function)
        {
        case allocates:
            return {{rdi, work.size}, {rsi, 1}};
        case allocates_many:
            return {{rdi, work.count}, {rsi, work.size}};
        case resizes:
            return {{rdi, work.pointer}, {rsi, work.size}};
        default:
            return {{rdi, work.pointer}, {rsi, 2}};
        }
    }

    // `event` is the instruction that called or jumped to the function.
    void begin(const Work &work, uint64_t event)
    {
        const bool is_kept = work.function == resizes && !work.value && work.size;
        if (work.pointer && !is_kept)
            release(work.pointer, event, work.function,
                    work.function == resizes ? End::resized : End::released);
        Thread &thread = threads_[current_];
        thread.is_entering = true;
        thread.is_allocating = work.function != releases;
        thread.is_failing = is_kept;
    }

    void end(const Work &work, uint64_t event)
    {
        Thread &thread = threads_[current_];
        if (work.value)
        {
            Allocation allocation;
            allocation.address = work.value;
            allocation.size = work.size * work.count;
            allocation.allocated = {event, work.function};
            thread.found = allocation;
        }
        // This shows that it returned.
        land();
        thread.is_allocating = thread.is_failing = false;
    }

    // Adds what the thread does next, in its order.
    void plan(std::vector<std::function<void()>> steps)
    {
        std::vector<std::function<void()>> &waiting = threads_[current_].waiting;
        std::move(steps.rbegin(), steps.rend(), std::back_inserter(waiting));
    }

    void call(uint32_t function, Way way)
    {
        const Work work = choose_work(function);
        const auto event = std::make_shared<uint64_t>();
        const uint64_t body = library + at_library(function);
        const uint64_t base = way == Way::other_stub ? other : program;
        const uint64_t stub = base + at_stub(function), tail = program + at_tail(function);
        const std::vector<std::pair<Cell, uint64_t>> arguments = arguments_of(work);
        const auto go = [=](uint64_t address, uint8_t opcode)
        {
            return [=]
            {
                *event = call_instruction(address, opcode);
                begin(work, *event);
            };
        };
        // The first use of a stub looks for its function.
        const bool is_bound = !bound_.insert(stub).second;
        const auto pass_stub = [=]
        {
            step(stub, {0xff, 0x25, 0, 0, 0, 0});
            if (is_bound)
                return;
            step(base + 0x2800 + 0x10 * function, {0x68, 0, 0, 0, 0});
            step(base + 0x2805 + 0x10 * function, {0xe9, 0, 0, 0, 0});
            step(base + 0x2f00, {0xff, 0x25, 0, 0, 0, 0});
            step(loader + 0x1000);
            call_instruction(loader + 0x1001, 0xe8);
            return_instruction(loader + 0x1100);
            step(loader + 0x1006, {0xff, 0xe0});
        };
        std::vector<std::function<void()>> steps;
        switch (way)
        {
        case Way::stub:
        case Way::other_stub:
            steps = {[=] { step(base + 0x1010, {0x90}, arguments); }, go(base + 0x1011, 0xe8),
                     pass_stub};
            break;
        case Way::direct:
            steps = {[=] { step(other + 0x1020, {0x90}, arguments); }, go(other + 0x1021, 0xff)};
            break;
        case Way::tail:
            // It is there for a while before it gets the arguments.
            steps = {[=] { step(program + 0x1030, {0x90}, {{rdi, 77}, {rsi, 78}}); },
                     [=] { call_instruction(program + 0x1031, 0xe8); }};
            for (uint64_t at = 0; at < 8; ++at)
                steps.push_back([=] { step(tail + at); });
            steps.push_back([=] { step(tail + 8, {0x90}, arguments); });
            steps.push_back(
                [=]
                {
                    // Not the jump of the stub, which says nothing about the program.
                    *event = step(tail + 9, {0xe9, 0, 0, 0, 0});
                    begin(work, *event);
                });
            steps.push_back(pass_stub);
            break;
        case Way::mover:
            steps = {[=] { step(other + 0x1040, {0x90}, {{rdi, 77}, {rsi, 78}}); },
                     go(other + 0x1041, 0xe8),
                     [=] { step(other + 0x4000 + 0x10 * function, {0x90}, arguments); },
                     [=] { step(other + 0x4001 + 0x10 * function, {0xff, 0xe0}); }};
            break;
        }
        steps.push_back(
            [=]
            {
                step(body);
                threads_[current_].is_entering = false;
            });
        if (function == resizes)
        {
            // It uses the other functions. That is not what the program does.
            steps.push_back([=] { step(body + 1, {0x90}, {{rdi, 0x5000}}); });
            for (const uint32_t inner : {uint32_t(allocates), uint32_t(releases)})
            {
                steps.push_back([=] { call_instruction(body + 2 + 5 * inner, 0xe8); });
                steps.push_back([=]
                                { step(library + at_library(inner), {0x90}, {{rax, 0x5000}}); });
                steps.push_back([=] { return_instruction(library + at_library(inner) + 0x20); });
                steps.push_back([=] { land(); });
            }
        }
        steps.push_back([=] { step(body + 0x1f, {0x90}, {{rax, work.value}, {rdi, 5}}); });
        steps.push_back([=] { return_instruction(body + 0x20); });
        steps.push_back([=] { end(work, *event); });
        plan(std::move(steps));
    }

    // HeapAlloc and HeapFree of an emulated system.
    void call_emulated()
    {
        const bool is_release = random_.one_of(2) && !there_.empty();
        const uint64_t size = random_.below(0x100), pointer = is_release ? some_address() : 0,
                       value = is_release          ? 1
                               : random_.one_of(8) ? 0
                                                   : new_address(size);
        const uint64_t event = call_instruction(program + 0x1050, 0xff);
        Output called;
        called.varint(first_context + current_);
        called.varint(0);
        called.text(is_release ? "HeapFree" : "HeapAlloc");
        called.varint(3);
        for (const uint64_t argument : {uint64_t(0x1234), uint64_t(0), is_release ? pointer : size})
            called.varint(argument);
        lane_.system_event(rxt::system_code::called, std::move(called));
        Output returned;
        for (const uint64_t field : {first_context + current_, uint64_t(0), uint64_t(0), value})
            returned.varint(field);
        lane_.system_event(rxt::system_code::returned, std::move(returned));
        threads_[current_].returns.pop_back();
        const uint32_t function = find_emulated(is_release ? "HeapFree" : "HeapAlloc");
        if (is_release)
            release(pointer, event, function, End::released);
        else if (value)
        {
            Allocation allocation;
            allocation.address = value;
            allocation.size = size;
            allocation.allocated = {event, function};
            threads_[current_].found = allocation;
        }
        step(program + 0x1052, {0x90}, {{rax, value}, {rsp, stack()}});
    }

    uint32_t find_emulated(const std::string &name)
    {
        return emulated_.try_emplace(name, uint32_t(functions + emulated_.size())).first->second;
    }

    // ---- The end ----

    void go_on()
    {
        std::vector<std::function<void()>> &waiting = threads_[current_].waiting;
        const std::function<void()> next = std::move(waiting.back());
        waiting.pop_back();
        next();
    }

    void finish_all()
    {
        for (current_ = 0; current_ < contexts; ++current_)
        {
            lane_.switch_to(first_context + current_);
            while (!threads_[current_].waiting.empty())
                go_on();
            step(program + 0x1000);
        }
        current_ = contexts - 1;
    }

    void finish()
    {
        for (current_ = 0; current_ < contexts; ++current_)
        {
            // Without these ends, the recording cannot show what the program did.
            const Thread &thread = threads_[current_];
            if (thread.is_entering || thread.is_failing)
                lane_.switch_to(first_context + current_);
            while (thread.is_entering || thread.is_failing)
                go_on();
            unplaced += thread.is_allocating;
        }
        lane_.finish(rxt::EndReason::completed, "");
    }

    rxt::LaneWriter lane_;
    Random random_;
    uint64_t current_ = 0;
    Thread threads_[contexts];
    std::set<uint64_t> bound_;
    // Positions in the list by addresses, as the recording shows it.
    std::map<uint64_t, size_t> there_;
    std::set<uint64_t> seen_, forgotten_, reserved_;
    std::map<std::string, uint32_t> emulated_;
};

rxt::Config make_config(uint32_t chunk)
{
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::external_writes, Capability::external_registers,
          Capability::modules, Capability::system_calls, Capability::transitions,
          Capability::outcomes, Capability::lifecycle})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = chunk;
    for (const char *const name : {"rax", "rdi", "rsi", "rdx", "rsp"})
        config.architecture.add(name, rxt::RegisterClass::scalar, 64);
    return config;
}

// ---- Comparison ----

std::string describe(const Allocation &allocation)
{
    char text[300];
    std::snprintf(text, sizeof(text),
                  "%#llx size %lld from %lld to %lld by %lld/%u, %s by %lld/%u%s",
                  (unsigned long long)allocation.address, (long long)allocation.size,
                  (long long)allocation.begin, (long long)allocation.last,
                  (long long)allocation.allocated.event, allocation.allocated.function,
                  name_of(allocation.end), (long long)allocation.released.event,
                  allocation.released.function, allocation.is_repeated ? ", repeated" : "");
    return text;
}

void test_random(uint64_t seed)
{
    const uint32_t chunk = uint32_t(seed % 5 ? 20 + seed % 200 : 1 + seed % 11);
    const std::string title =
        "seed " + std::to_string(seed) + ", chunks of " + std::to_string(chunk) + ": ";
    const auto bytes = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file([&](Bytes part)
                              { bytes->insert(bytes->end(), part.begin(), part.end()); },
                              make_config(chunk));
    file.add_lane();
    HeapModel model(file, seed);
    model.run(40 + seed % 300);
    file.finish();
    const Store store(bytes, {bytes->data(), bytes->size()});

    // By the names of the library, or by those of the import stubs in the program.
    std::vector<AllocatorFunction> wanted;
    const bool has_stubs = seed & 1;
    for (uint32_t function = 0; function < functions; ++function)
    {
        AllocatorFunction entry;
        entry.name = names[function];
        entry.rule = *find_allocator(names[function]);
        const uint64_t address = has_stubs ? at_stub(function) : at_library(function);
        entry.code.addresses = {{address, address}};
        entry.code.images = {has_stubs ? 0u : 1u};
        wanted.push_back(entry);
    }
    const std::shared_ptr<const Allocations> found = store.allocations(wanted);
    check(store.allocations(wanted) == found, title + "the same question again");
    check(found->unplaced_calls() == model.unplaced,
          title + std::to_string(found->unplaced_calls()) + " calls without a place instead of " +
              std::to_string(model.unplaced));
    const std::vector<Allocation> &list = found->list();
    if (!check(list.size() == model.list.size(), title + std::to_string(list.size()) +
                                                     " allocations instead of " +
                                                     std::to_string(model.list.size())))
        return;
    for (size_t at = 0; at < list.size(); ++at)
        if (!check(describe(list[at]) == describe(model.list[at]),
                   title + "number " + std::to_string(at) + "\n  found  " + describe(list[at]) +
                       "\n  wanted " + describe(model.list[at])))
            return;

    Random random{seed};
    for (size_t trial = 0; trial < 20; ++trial)
    {
        const uint64_t event = random.below(store.events());
        std::set<std::string> there, expected;
        for (const Allocation &allocation : found->there(event))
            there.insert(describe(allocation));
        for (const Allocation &allocation : found->list())
            if (!allocation.is_repeated &&
                (allocation.begin == unknown || allocation.begin <= event) &&
                event <= allocation.last)
                expected.insert(describe(allocation));
        check(there == expected, title + "what is there for event " + std::to_string(event));
        const Allocation &some = model.list[random.below(model.list.size())];
        const uint64_t address =
            some.address + (some.size == unknown || !some.size ? 0 : random.below(some.size));
        const std::optional<FoundAllocation> owner = found->find(event, address);
        const Allocation *best = nullptr;
        bool is_there = false;
        for (const Allocation &allocation : model.list)
        {
            if (allocation.is_repeated || !allocation.contains(address))
                continue;
            const bool now = (allocation.begin == unknown || allocation.begin <= event) &&
                             event <= allocation.last;
            if (now && (!is_there || allocation.begin != unknown))
                best = &allocation;
            else if (!is_there && allocation.last < event &&
                     (!best || best->last < allocation.last))
                best = &allocation;
            is_there |= now;
        }
        check(owner.has_value() == (best != nullptr) &&
                  (!owner ||
                   (owner->is_there == is_there && describe(owner->allocation) == describe(*best))),
              title + "the owner of an address at event " + std::to_string(event) + "\n  found  " +
                  (owner ? describe(owner->allocation) : "nothing") + "\n  wanted " +
                  (best ? describe(*best) : "nothing"));
    }
}

// ---- Names and arguments ----

void test_functions()
{
    check(find_allocator("malloc")->kind == AllocatorRule::Kind::allocate, "malloc allocates");
    check(find_allocator("_ZdlPvm")->kind == AllocatorRule::Kind::release, "delete releases");
    check(!find_allocator("mallocs"), "an unknown name");
    std::map<std::string, std::set<std::string>> spellings;
    for (const auto &[spelling, name] : allocator_spellings())
    {
        check(find_allocator(name).has_value(), "the function " + name);
        spellings[name].insert(spelling);
    }
    for (const char *const name : {"malloc", ".malloc", "_malloc", "j_malloc", "malloc_0"})
        check(spellings["malloc"].count(name), std::string("the spelling ") + name);

    const auto places = [](const char *name, rxt::Isa isa, uint8_t mode, bool is_windows)
    {
        const std::optional<Prototype> prototype =
            allocator_prototype(*find_allocator(name), isa, mode, is_windows);
        std::string text;
        if (!prototype)
            return text;
        for (const Parameter &argument : prototype->arguments)
        {
            const std::string stack = argument.stack ? "+" + std::to_string(*argument.stack) : "?";
            text += (argument.place.empty() ? stack : argument.place) + " ";
        }
        return text + "-> " + prototype->result->place;
    };
    using rxt::Isa;
    const auto is = [&](const std::string &found, const std::string &text)
    { check(found == text, "places are " + found + " instead of " + text); };
    // The others are not needed.
    is(places("realloc", Isa::x86_64, 64, false), "rdi rsi ? ? -> rax");
    is(places("HeapReAlloc", Isa::x86_64, 64, true), "? ? r8 r9 -> rax");
    is(places("realloc", Isa::x86_64, 32, false), "+0 +4 ? ? -> eax");
    is(places("calloc", Isa::aarch64, 64, false), "x0 x1 ? ? -> x0");
    is(places("calloc", Isa::aarch32, 32, false), "r0 r1 ? ? -> r0");
    is(places("calloc", Isa::riscv64, 64, false), "x10 x11 ? ? -> x10");
    is(places("malloc", Isa::hexagon, 32, false), "");
}
} // namespace

int main(int argc, char **argv)
{
    const uint64_t first = argc == 3 ? std::strtoull(argv[1], nullptr, 0) : 1;
    const uint64_t count = argc == 3 ? std::strtoull(argv[2], nullptr, 0) : 300;
    test_functions();
    for (uint64_t seed = first; seed < first + count; ++seed)
        test_random(seed);
    if (!failures)
        std::printf("trace allocation tests passed\n");
    return failures != 0;
}
