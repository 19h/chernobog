// How execution went on: types of instructions, what happened between them, where
// branches went, and which return belongs to which call.
#include "trace/calls.hpp"
#include "trace/coverage.hpp"
#include "trace/file.hpp"
#include "trace/happenings.hpp"
#include "trace/report.hpp"
#include "trace/rxt/flow.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <map>
#include <set>
#include <string>

using namespace chernobog::trace;
using rxt::Flow;

namespace
{
int failures = 0;

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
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
};

Output numbers(std::initializer_list<uint64_t> values)
{
    Output payload;
    for (const uint64_t value : values)
        payload.varint(value);
    return payload;
}

// ---- Types of instructions ----

struct Instruction
{
    Flow flow;
    std::vector<uint8_t> bytes;
    const char *text;
};

void test_instructions(rxt::Isa isa, uint8_t mode, const std::vector<Instruction> &instructions)
{
    for (const Instruction &entry : instructions)
    {
        check(rxt::classify(isa, mode, {entry.bytes.data(), entry.bytes.size()}) == entry.flow,
              std::string("type of ") + entry.text);
        // Nothing may be read beyond the end.
        for (size_t size = 0; size < entry.bytes.size(); ++size)
        {
            const std::vector<uint8_t> part(entry.bytes.begin(),
                                            entry.bytes.begin() + ptrdiff_t(size));
            rxt::classify(isa, mode, {part.data(), part.size()});
        }
        check(rxt::classify(isa, mode, {}) == Flow::unknown,
              "type of an instruction without bytes");
    }
}

struct Word
{
    Flow flow;
    uint32_t word;
    const char *text;
};

void test_words(rxt::Isa isa, const std::vector<Word> &words)
{
    std::vector<Instruction> instructions;
    for (const Word &entry : words)
        instructions.push_back({entry.flow,
                                {uint8_t(entry.word), uint8_t(entry.word >> 8),
                                 uint8_t(entry.word >> 16), uint8_t(entry.word >> 24)},
                                entry.text});
    test_instructions(isa, 0, instructions);
}

void test_x86()
{
    constexpr uint8_t bits_64 = 64, bits_32 = 32;
    test_instructions(rxt::Isa::x86_64, bits_64,
                      {{Flow::sequential, {0x90}, "nop"},
                       {Flow::sequential, {0x48, 0x89, 0xc3}, "mov rbx, rax"},
                       {Flow::sequential, {0xff, 0xc0}, "inc eax"},
                       {Flow::sequential, {0xff, 0x35, 0, 0, 0, 0}, "push [rip]"},
                       {Flow::conditional_jump, {0x74, 0x10}, "je"},
                       {Flow::conditional_jump, {0x0f, 0x85, 0, 1, 0, 0}, "jne"},
                       {Flow::conditional_jump, {0x2e, 0x0f, 0x85, 0, 1, 0, 0}, "jne,pn"},
                       {Flow::conditional_jump, {0xe3, 0xfe}, "jrcxz"},
                       {Flow::conditional_jump, {0xc7, 0xf8, 0, 0, 0, 0}, "xbegin"},
                       {Flow::sequential, {0xc7, 0xc0, 0, 0, 0, 0}, "mov eax, 0"},
                       {Flow::jump, {0xeb, 0xfe}, "jmp"},
                       {Flow::jump, {0xe9, 0, 0, 0, 0}, "jmp"},
                       {Flow::jump, {0xd5, 0, 0xa1, 0, 0, 0, 0, 0, 0, 0, 0}, "jmpabs"},
                       {Flow::conditional_jump, {0xd5, 0x80, 0x85, 0, 0, 0, 0}, "jne"},
                       {Flow::indirect_jump, {0xff, 0xe0}, "jmp rax"},
                       {Flow::indirect_jump, {0x41, 0xff, 0xe3}, "jmp r11"},
                       {Flow::indirect_jump, {0x3e, 0xff, 0xe0}, "notrack jmp rax"},
                       {Flow::indirect_jump, {0xff, 0x25, 0, 0, 0, 0}, "jmp [rip]"},
                       {Flow::call, {0xe8, 0, 0, 0, 0}, "call"},
                       {Flow::indirect_call, {0xff, 0xd0}, "call rax"},
                       {Flow::indirect_call, {0x41, 0xff, 0x55, 0}, "call [r13]"},
                       {Flow::ret, {0xc3}, "ret"},
                       {Flow::ret, {0xf3, 0xc3}, "rep ret"},
                       {Flow::ret, {0xc2, 8, 0}, "ret 8"},
                       {Flow::ret, {0x48, 0xcf}, "iretq"},
                       {Flow::ret, {0x48, 0x0f, 0x07}, "sysretq"},
                       {Flow::system, {0x0f, 0x05}, "syscall"},
                       {Flow::system, {0xcd, 0x80}, "int 0x80"},
                       {Flow::system, {0xcc}, "int3"},
                       {Flow::system, {0x0f, 0x01, 0xc1}, "vmcall"},
                       {Flow::sequential, {0x0f, 0x01, 0xd0}, "xgetbv"},
                       {Flow::sequential, {0xf3, 0x0f, 0x1e, 0xfa}, "endbr64"},
                       {Flow::unknown, {0x0f}, "a part of an instruction"}});
    test_instructions(rxt::Isa::x86_64, bits_32,
                      {{Flow::sequential, {0x40}, "inc eax"},
                       {Flow::sequential, {0xd5, 0x0a}, "aad"},
                       {Flow::call, {0x9a, 0, 0, 0, 0, 0x33, 0}, "call far"},
                       {Flow::jump, {0xea, 0, 0, 0, 0, 0x33, 0}, "jmp far"}});
    test_instructions(rxt::Isa::x86_64, rxt::unknown_mode,
                      {{Flow::call, {0xe8, 0, 0, 0, 0}, "call in an unknown mode"},
                       {Flow::indirect_jump, {0x41, 0xff, 0xe3}, "jmp r11 in an unknown mode"},
                       {Flow::ret, {0xc3}, "ret in an unknown mode"}});
}

void test_arm()
{
    test_words(rxt::Isa::aarch64, {{Flow::sequential, 0xd503201f, "nop"},
                                   {Flow::sequential, 0x91000400, "add x0, x0, #1"},
                                   {Flow::jump, 0x14000001, "b"},
                                   {Flow::jump, 0x17ffffff, "b"},
                                   {Flow::call, 0x94000001, "bl"},
                                   {Flow::conditional_jump, 0x54000020, "b.eq"},
                                   {Flow::conditional_jump, 0xb4000040, "cbz x0"},
                                   {Flow::conditional_jump, 0x37000040, "tbnz w0, #0"},
                                   {Flow::indirect_jump, 0xd61f0200, "br x16"},
                                   {Flow::indirect_jump, 0xd71f0a11, "braa x16, x17"},
                                   {Flow::indirect_call, 0xd63f0100, "blr x8"},
                                   {Flow::indirect_call, 0xd73f0909, "blraa x8, x9"},
                                   {Flow::ret, 0xd65f03c0, "ret"},
                                   {Flow::ret, 0xd65f0bff, "retaa"},
                                   {Flow::ret, 0xd69f03e0, "eret"},
                                   {Flow::system, 0xd4000001, "svc #0"},
                                   {Flow::system, 0xd4200000, "brk #0"}});
    const std::vector<Word> words = {{Flow::sequential, 0xe1a00000, "mov r0, r0"},
                                     {Flow::sequential, 0xe35f0000, "cmp pc, #0"},
                                     {Flow::sequential, 0xe129f000, "msr cpsr_fc, r0"},
                                     {Flow::sequential, 0xe300f123, "movw pc, #0x123"},
                                     {Flow::sequential, 0xe58df000, "str pc, [sp]"},
                                     {Flow::sequential, 0xe5ddf000, "ldrb pc, [sp]"},
                                     {Flow::jump, 0xea000000, "b"},
                                     {Flow::conditional_jump, 0x0a000000, "beq"},
                                     {Flow::call, 0xeb000000, "bl"},
                                     {Flow::call, 0xfa000000, "blx"},
                                     {Flow::indirect_call, 0xe12fff33, "blx r3"},
                                     {Flow::indirect_jump, 0xe12fff13, "bx r3"},
                                     {Flow::ret, 0xe12fff1e, "bx lr"},
                                     {Flow::ret, 0xe1a0f00e, "mov pc, lr"},
                                     {Flow::indirect_jump, 0xe1a0f003, "mov pc, r3"},
                                     {Flow::indirect_jump, 0xe08ff103, "add pc, pc, r3, lsl #2"},
                                     {Flow::ret, 0xe8bd8010, "pop {r4, pc}"},
                                     {Flow::ret, 0xe49df004, "pop {pc}"},
                                     {Flow::indirect_jump, 0xe59ff000, "ldr pc, [pc]"},
                                     {Flow::indirect_jump, 0xe79ff103, "ldr pc, [pc, r3, lsl #2]"},
                                     {Flow::sequential, 0xe713f211, "sdiv r3, r1, r2"},
                                     {Flow::ret, 0xf8bd0a00, "rfeia sp!"},
                                     {Flow::ret, 0xe160006e, "eret"},
                                     {Flow::system, 0xef000000, "svc 0"},
                                     {Flow::system, 0xe1200070, "bkpt"}};
    test_words(rxt::Isa::aarch32, words);
    const std::vector<Instruction> thumb = {
        {Flow::sequential, {0x00, 0xbf}, "nop"},
        {Flow::sequential, {0x08, 0xbf}, "it eq"},
        {Flow::sequential, {0x00, 0xde}, "udf"},
        {Flow::conditional_jump, {0x00, 0xd0}, "beq"},
        {Flow::conditional_jump, {0x08, 0xb1}, "cbz r0"},
        {Flow::jump, {0xfe, 0xe7}, "b"},
        {Flow::indirect_jump, {0x18, 0x47}, "bx r3"},
        {Flow::ret, {0x70, 0x47}, "bx lr"},
        {Flow::indirect_call, {0x98, 0x47}, "blx r3"},
        {Flow::ret, {0x10, 0xbd}, "pop {r4, pc}"},
        {Flow::ret, {0xf7, 0x46}, "mov pc, lr"},
        {Flow::indirect_jump, {0x9f, 0x46}, "mov pc, r3"},
        {Flow::indirect_jump, {0x9f, 0x44}, "add pc, r3"},
        {Flow::system, {0x00, 0xdf}, "svc 0"},
        {Flow::system, {0x00, 0xbe}, "bkpt 0"},
        {Flow::call, {0x00, 0xf0, 0x00, 0xf8}, "bl"},
        {Flow::call, {0x00, 0xf0, 0x00, 0xe8}, "blx"},
        {Flow::jump, {0x00, 0xf0, 0x00, 0xb8}, "b.w"},
        {Flow::conditional_jump, {0x00, 0xf0, 0x00, 0x80}, "beq.w"},
        {Flow::conditional_jump, {0x40, 0xf0, 0x01, 0xc0}, "wls lr, r0"},
        {Flow::sequential, {0x40, 0xf0, 0x01, 0xe0}, "dls lr, r0"},
        {Flow::sequential, {0xef, 0xf3, 0x05, 0x80}, "mrs r0, ipsr"},
        {Flow::sequential, {0xbf, 0xf3, 0x5f, 0x8f}, "dmb sy"},
        {Flow::ret, {0xde, 0xf3, 0x00, 0x8f}, "eret"},
        {Flow::system, {0xf0, 0xf7, 0x00, 0x80}, "smc #0"},
        {Flow::sequential, {0xf0, 0xf7, 0x00, 0xa0}, "udf.w"},
        {Flow::indirect_jump, {0xdf, 0xe8, 0x03, 0xf0}, "tbb [pc, r3]"},
        {Flow::ret, {0xbd, 0xe8, 0xf0, 0x81}, "pop.w {r4-r8, pc}"},
        {Flow::ret, {0x5d, 0xf8, 0x04, 0xfb}, "ldr pc, [sp], #4"},
        {Flow::indirect_jump, {0xdf, 0xf8, 0x00, 0xf0}, "ldr.w pc, [pc]"},
        {Flow::unknown, {0x00, 0xf0}, "a part of an instruction"}};
    test_instructions(rxt::Isa::aarch32, 1, thumb);
    test_instructions(rxt::Isa::cortex_m, 0, thumb);
    // A CPU that also runs AArch32 code
    test_instructions(rxt::Isa::aarch64, 5, thumb);
    // The bytes alone do not tell.
    test_instructions(rxt::Isa::aarch32, rxt::unknown_mode,
                      {{Flow::unknown, {0x00, 0x00, 0x00, 0xeb}, "bl in an unknown mode"}});
    test_instructions(rxt::Isa::aarch64, rxt::unknown_mode,
                      {{Flow::unknown, {0x01, 0x00, 0x00, 0x94}, "bl in an unknown mode"}});
}

void test_riscv()
{
    test_words(rxt::Isa::riscv64, {{Flow::sequential, 0x00000013, "nop"},
                                   {Flow::conditional_jump, 0x00000063, "beqz zero"},
                                   {Flow::jump, 0x0000006f, "j"},
                                   {Flow::call, 0x000000ef, "jal ra"},
                                   {Flow::indirect_call, 0x000780e7, "jalr a5"},
                                   {Flow::indirect_jump, 0x00078067, "jr a5"},
                                   {Flow::ret, 0x00008067, "ret"},
                                   {Flow::system, 0x00000073, "ecall"},
                                   {Flow::system, 0x00100073, "ebreak"},
                                   {Flow::ret, 0x10200073, "sret"},
                                   {Flow::ret, 0x30200073, "mret"},
                                   {Flow::sequential, 0x10500073, "wfi"},
                                   {Flow::sequential, 0xc0002573, "rdcycle a0"}});
    test_instructions(rxt::Isa::riscv64, 0,
                      {{Flow::sequential, {0x01, 0x00}, "c.nop"},
                       {Flow::sequential, {0x05, 0x25}, "c.addiw a0, 1"},
                       {Flow::jump, {0x01, 0xa0}, "c.j"},
                       {Flow::conditional_jump, {0x01, 0xc1}, "c.beqz a0"},
                       {Flow::conditional_jump, {0x01, 0xe1}, "c.bnez a0"},
                       {Flow::ret, {0x82, 0x80}, "c.jr ra"},
                       {Flow::indirect_jump, {0x82, 0x87}, "c.jr a5"},
                       {Flow::indirect_call, {0x82, 0x97}, "c.jalr a5"},
                       {Flow::system, {0x02, 0x90}, "c.ebreak"},
                       {Flow::sequential, {0x3e, 0x85}, "c.mv a0, a5"}});
}

// ---- Programs that run at random ----

// Something that happened between two instructions.
struct Note
{
    Kind kind;
    // The context to which it happened, unless it concerns all.
    std::optional<uint64_t> context;
    // Of an exception
    rxt::Cause cause = rxt::Cause::unknown;
    uint64_t source = 0;
};

struct Step
{
    uint64_t context = 0, address = 0;
    size_t size = 0;
    Flow flow = Flow::unknown;
    std::optional<rxt::Outcome> outcome;
    // What happened after the previous instruction of the lane.
    std::vector<Note> notes;
    // Of a call: where the caller went on after it. Of a return: its call.
    std::optional<size_t> end;
    // Of a return: the address to which it went.
    uint64_t target = 0;
    // Whether calls of this place ended in an order that addresses do not show.
    bool is_ambiguous = false;

    bool is_completed() const { return !outcome || *outcome == rxt::Outcome::emulated; }
    bool is_call() const { return flow == Flow::call || flow == Flow::indirect_call; }
};

struct Behaviour
{
    // Signals and faults, which call a handler.
    bool has_signals = false;
    // Gaps and windows
    bool has_breaks = false;
    // The program leaves functions as with `longjmp`.
    bool leaves_calls = false;
};

// Three threads of two processes that run the same functions. All functions have
// the same instructions.
class LaneModel
{
  public:
    LaneModel(rxt::RecordingWriter &file, Behaviour behaviour, uint64_t seed)
        : writer_(file, "", first_context), behaviour_(behaviour), random_{seed}
    {
        for (uint64_t context = first_context; context < first_context + 3; ++context)
            threads_[context].pc = random_function();
        enter_process();
    }
    void step()
    {
        for (uint64_t count = random_.below(4) ? 0 : 1 + random_.below(3); count; --count)
            change();
        run();
    }
    void finish()
    {
        for (int count = 0; count < 2; ++count)
            talk();
        for (auto &[context, thread] : threads_)
            forget(thread);
        for (Step &entry : steps)
            entry.is_ambiguous |= ambiguous_.count({entry.context, place_of(entry)}) != 0;
        writer_.finish(rxt::EndReason::completed, "");
    }

    std::vector<Step> steps;
    // What happened after the last instruction.
    const std::vector<Note> &rest() const { return notes_; }

  private:
    static constexpr uint64_t first_context = 7;
    static constexpr uint64_t trampoline = 0x9000, handler = 0x8000;

    // The caller goes on at an address after a return.
    struct Arrival
    {
        size_t call;
        // Not when the emulator carried out the function.
        std::optional<size_t> ret;
        // A signal came first, and told where the thread was.
        bool is_seen = false;
    };
    struct Frame
    {
        uint64_t target = 0;
        // Missing when execution was left out since the call.
        std::optional<size_t> call;
        bool is_handler = false;
        // Of a handler: what was going to happen before.
        std::optional<Arrival> arrival;
    };
    struct Thread
    {
        uint64_t pc = 0;
        std::vector<Frame> stack;
        std::optional<Arrival> arrival;
        // The handler that has returned to the trampoline.
        std::optional<Frame> done;
    };

    uint64_t random_function() { return 0x1000 * (1 + random_.below(4)); }
    static uint64_t process_of(uint64_t context) { return context == first_context ? 100 : 200; }
    // The address behind a call, or to which a return went.
    uint64_t place_of(const Step &entry) const
    {
        return entry.flow == Flow::ret ? entry.target : entry.address + entry.size;
    }

    void note(Kind kind, uint16_t code, std::initializer_list<uint64_t> fields,
              std::optional<uint64_t> context = std::nullopt)
    {
        notes_.push_back({kind, context});
        writer_.system_event(code, numbers(fields));
    }
    void enter_process()
    {
        process_ = process_of(current_);
        note(Kind::process, rxt::system_code::process, {process_, process_});
    }
    // A thread ends, or another one starts with its number. Mostly this happens to
    // threads that never run here.
    void change_thread(bool is_end)
    {
        uint64_t context = 100 + random_.below(3);
        if (!random_.below(12))
        {
            context = first_context + random_.below(3);
            Thread &thread = threads_.at(context);
            forget(thread);
            thread = Thread();
            thread.pc = random_function();
        }
        if (is_end)
            note(Kind::thread_ended, rxt::system_code::thread, {context, 1, 0}, context);
        else
            note(Kind::thread_started, rxt::system_code::thread, {context, 0}, context);
    }
    // Mostly things without consequences.
    void talk()
    {
        const uint64_t context = first_context + random_.below(3);
        switch (random_.below(8))
        {
        case 0:
            note(Kind::system_call, rxt::system_code::called, {context, 0, 0, 0}, context);
            break;
        case 1:
            note(Kind::system_return, rxt::system_code::returned, {context, 1, 5, 0, 9}, context);
            break;
        case 2:
            change_thread(false);
            break;
        case 3:
            change_thread(true);
            break;
        case 4:
            note(Kind::unmapped, rxt::system_code::unmapped, {0x1000, 0x1000});
            break;
        case 5:
            // Without a register
            note(Kind::registers, uint16_t(rxt::EventCode::registers), {});
            break;
        case 6:
            note(Kind::memory, uint16_t(rxt::EventCode::memory_unknown), {0x5000, 8});
            break;
        default:
            // Of a later version
            writer_.system_event(9999, numbers({context}));
        }
    }
    void change()
    {
        const uint64_t kind = random_.below(40);
        if (kind < 28)
            talk();
        else if (kind < 36)
        {
            current_ = first_context + random_.below(3);
            notes_.push_back({Kind::context_switch});
            writer_.switch_to(current_);
            if (process_of(current_) != process_)
                enter_process();
        }
        else if (kind < 38 && behaviour_.has_breaks)
            leave_out();
        else if (behaviour_.has_signals)
            interrupt(random_.below(2) ? rxt::Cause::signal : rxt::Cause::interrupt);
    }
    // The next instructions of a thread cannot be connected to earlier ones.
    void forget(Thread &thread)
    {
        const auto drop = [&](std::optional<Arrival> &arrival)
        {
            if (arrival && arrival->ret && !arrival->is_seen)
                steps[*arrival->ret].end.reset();
            arrival.reset();
        };
        drop(thread.arrival);
        if (thread.done)
            drop(thread.done->arrival);
        for (Frame &frame : thread.stack)
        {
            drop(frame.arrival);
            frame.call.reset();
        }
    }
    void leave_out()
    {
        if (random_.below(2))
            note(Kind::gap, uint16_t(rxt::EventCode::gap), {5});
        else
            note(Kind::window, uint16_t(rxt::EventCode::window), {steps.size()});
        for (auto &[context, thread] : threads_)
        {
            forget(thread);
            if (random_.below(2))
                continue;
            // It can be anywhere now.
            thread = Thread();
            thread.pc = random_function() + (random_.below(2) ? 6 : 0);
        }
    }
    // A handler runs before the thread goes on.
    void interrupt(rxt::Cause cause)
    {
        Thread &thread = threads_[current_];
        const auto handlers = std::count_if(thread.stack.begin(), thread.stack.end(),
                                            [](const Frame &frame) { return frame.is_handler; });
        if (handlers > 1 || thread.done)
            return;
        Output payload = numbers({current_, uint64_t(cause), 11, 0, 0, thread.pc});
        payload.text("");
        writer_.system_event(rxt::system_code::exception, std::move(payload));
        notes_.push_back({Kind::exception, current_, cause, thread.pc});
        Frame frame;
        frame.target = thread.pc;
        frame.is_handler = true;
        frame.arrival = thread.arrival;
        if (frame.arrival)
            frame.arrival->is_seen = true;
        thread.arrival.reset();
        thread.stack.push_back(frame);
        thread.pc = handler;
    }

    // The instruction at the address of the thread.
    void run()
    {
        Thread &thread = threads_[current_];
        Step entry;
        entry.context = current_;
        entry.address = thread.pc;
        entry.notes = std::move(notes_);
        notes_.clear();
        const uint64_t base = thread.pc & ~uint64_t(0xfff);
        const std::vector<uint8_t> code = code_at(thread.pc, entry.flow);
        entry.size = code.size();
        const size_t number = steps.size();
        if (thread.arrival)
            steps[thread.arrival->call].end = number;
        thread.arrival.reset();

        const bool is_trampoline = base == trampoline;
        const uint64_t next = thread.pc + code.size();
        const uint64_t chance = random_.below(40);
        if (is_trampoline)
            entry.outcome = rxt::Outcome::emulated;
        else if (chance == 0)
            entry.outcome = rxt::Outcome::rewound;
        else if (chance == 1 && behaviour_.has_signals)
            entry.outcome = random_.below(2) ? rxt::Outcome::faulted : rxt::Outcome::partial;
        else if (entry.is_call() && (thread.stack.size() > 6 || !random_.below(4)))
            entry.outcome = rxt::Outcome::emulated;
        if (entry.outcome)
            writer_.system_event(uint16_t(rxt::EventCode::outcome),
                                 numbers({uint64_t(*entry.outcome)}));
        writer_.instruction(writer_.site(entry.address, 64, {code.data(), code.size()}));
        steps.push_back(entry);

        if (!entry.is_completed())
        {
            if (entry.outcome != rxt::Outcome::rewound)
                interrupt(rxt::Cause::instruction);
            return;
        }
        if (is_trampoline)
        {
            note(Kind::system_call, rxt::system_code::called, {current_, 0, 0, 0}, current_);
            note(Kind::resumed, rxt::system_code::resumed, {current_}, current_);
            thread.pc = thread.done->target;
            thread.arrival = thread.done->arrival;
            thread.done.reset();
            return;
        }
        switch (entry.flow)
        {
        case Flow::call:
        case Flow::indirect_call:
            if (entry.outcome)
            {
                thread.pc = next;
                thread.arrival = Arrival{number, std::nullopt};
                return;
            }
            thread.stack.push_back({next, number});
            thread.pc = random_function();
            return;
        case Flow::ret:
            return_from(thread, number);
            return;
        case Flow::conditional_jump:
            if (random_.below(2))
                thread.pc = next;
            else
                thread.pc = base + (thread.pc - base == 8 ? 6 : 14);
            return;
        case Flow::indirect_jump:
            if (!behaviour_.leaves_calls || !leave_functions(thread))
                thread.pc = random_function();
            return;
        default:
            thread.pc = next;
        }
    }
    std::vector<uint8_t> code_at(uint64_t address, Flow &flow) const
    {
        const auto choose = [&](Flow kind, std::vector<uint8_t> bytes)
        {
            flow = kind;
            return bytes;
        };
        if (address == trampoline)
            return choose(Flow::system, {0x0f, 0x05});
        switch (address & 0xfff)
        {
        case 0:
            return choose(Flow::sequential, {0x90});
        case 1:
            return choose(Flow::call, {0xe8, 0, 0, 0, 0});
        case 6:
            return choose(Flow::indirect_call, {0xff, 0xd0});
        case 8:
            return choose(Flow::conditional_jump, {0x74, 0xfc});
        case 10:
            return choose(Flow::conditional_jump, {0x75, 0x02});
        case 12:
            return choose(Flow::indirect_jump, {0xff, 0xe0});
        default:
            return choose(Flow::ret, {0xc3});
        }
    }
    void return_from(Thread &thread, size_t number)
    {
        if (thread.stack.empty())
        {
            thread.pc = random_function();
            return;
        }
        const Frame frame = thread.stack.back();
        thread.stack.pop_back();
        if (frame.is_handler)
        {
            thread.pc = trampoline;
            thread.done = frame;
            return;
        }
        steps[number].target = thread.pc = frame.target;
        if (!frame.call)
            return;
        steps[number].end = frame.call;
        thread.arrival = Arrival{*frame.call, number};
    }
    bool leave_functions(Thread &thread)
    {
        uint64_t count = 1 + random_.below(3);
        std::optional<uint64_t> target;
        for (; count && !thread.stack.empty() && !thread.stack.back().is_handler; --count)
        {
            target = thread.stack.back().target;
            const auto same =
                std::count_if(thread.stack.begin(), thread.stack.end(), [&](const Frame &frame)
                              { return !frame.is_handler && frame.target == *target; });
            // The return of an outer call looks like that of this one.
            if (same > 1)
                ambiguous_.insert({current_, *target});
            thread.stack.pop_back();
        }
        if (!target)
            return false;
        thread.pc = (*target & ~uint64_t(0xfff)) + 8;
        return true;
    }

    rxt::LaneWriter writer_;
    Behaviour behaviour_;
    Random random_;
    uint64_t current_ = first_context, process_ = 0;
    std::map<uint64_t, Thread> threads_;
    std::vector<Note> notes_;
    std::set<std::pair<uint64_t, uint64_t>> ambiguous_;
};

struct Neighbours
{
    std::vector<Kind> before, after;
};

// Shares out what happened between two instructions, one of which can be missing.
void share_out(const std::vector<Note> &notes, const Step *left, const Step *right,
               std::vector<Kind> &after_left, std::vector<Kind> &before_right)
{
    bool has_switched = false;
    for (const Note &note : notes)
    {
        has_switched |= note.kind == Kind::context_switch;
        bool is_left = !right;
        if (left && right && left->context != right->context)
            is_left = note.kind == Kind::registers ? !has_switched : note.context == left->context;
        (is_left ? after_left : before_right).push_back(note.kind);
    }
}

// Where the context of an instruction went on.
std::optional<uint64_t> find_target(const LaneModel &lane, size_t number)
{
    const Step &start = lane.steps[number];
    if (!start.is_completed())
        return std::nullopt;
    for (size_t at = number + 1; at <= lane.steps.size(); ++at)
    {
        const bool is_end = at == lane.steps.size();
        for (const Note &note : is_end ? lane.rest() : lane.steps[at].notes)
        {
            if (note.kind == Kind::gap || note.kind == Kind::window)
                return std::nullopt;
            if (note.kind != Kind::exception || note.context != start.context)
                continue;
            const bool is_own =
                note.cause == rxt::Cause::instruction && note.source == start.address;
            return is_own ? std::nullopt : std::optional<uint64_t>(note.source);
        }
        if (!is_end && lane.steps[at].context == start.context)
            return lane.steps[at].address;
    }
    return std::nullopt;
}

struct Recorded
{
    std::shared_ptr<std::vector<uint8_t>> file;
    std::deque<LaneModel> lanes;
    // Lane and instruction of each event.
    std::vector<std::pair<uint32_t, size_t>> events;
};

rxt::Config make_config(uint32_t chunk_instructions)
{
    using rxt::Capability;
    rxt::Config config;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::external_writes, Capability::modules,
          Capability::mappings, Capability::system_calls, Capability::exceptions,
          Capability::outcomes, Capability::transitions, Capability::external_registers,
          Capability::lifecycle})
        config.capabilities |= uint64_t(capability);
    config.chunk_instructions = chunk_instructions;
    return config;
}

std::vector<Kind> kinds_of(const std::vector<Happening> &happenings)
{
    std::vector<Kind> kinds;
    for (const Happening &happening : happenings)
        kinds.push_back(happening.kind);
    return kinds;
}

std::vector<std::string> names_of(const Value &list)
{
    std::vector<std::string> names;
    for (const Value &entry : *list.items())
        names.push_back(*entry.find("kind")->get_text());
    return names;
}
std::vector<std::string> names_of(const std::vector<Kind> &kinds)
{
    std::vector<std::string> names;
    for (const Kind kind : kinds)
        names.push_back(name_of(kind));
    return names;
}

// Compares what every row tells.
void test_rows(const Store &store, const Recorded &recorded,
               const std::vector<Neighbours> &neighbours, const std::string &name)
{
    const Table table = describe_events(store, {}, 0, recorded.events.size());
    check(table.rows.size() == recorded.events.size(), name + ": number of rows");
    for (size_t event = 0; event < table.rows.size(); ++event)
    {
        const auto [lane, number] = recorded.events[event];
        const Step &step = recorded.lanes[lane].steps[number];
        const Value &row = table.rows[event];
        const std::string title = name + ": row " + std::to_string(event);
        const Happenings around = find_happenings(store, event);
        check(kinds_of(around.before) == neighbours[event].before &&
                  kinds_of(around.after) == neighbours[event].after,
              title + " has what happened around it");
        check(names_of(*row.find("before")) == names_of(neighbours[event].before) &&
                  names_of(*row.find("after")) == names_of(neighbours[event].after),
              title + " tells what happened around it");
        check(*row.find("flow")->get_text() == name_of(step.flow), title + " has its type");
        const std::optional<uint64_t> target = find_target(recorded.lanes[lane], number);
        const Value *shown = row.find("target"), *taken = row.find("taken");
        const bool is_transfer = chernobog::trace::is_transfer(step.flow);
        char text[32] = "null";
        if (target && is_transfer)
            std::snprintf(text, sizeof text, "\"0x%llx\"",
                          static_cast<unsigned long long>(*target));
        check(shown->json() == text, title + " tells where it went on");
        const bool is_choice = target && step.flow == Flow::conditional_jump;
        check(taken->json() == (!is_choice                            ? "null"
                                : *target == step.address + step.size ? "false"
                                                                      : "true"),
              title + " tells whether it jumped");
    }
}

template <typename Error, typename Work> bool throws(const Work &work)
{
    try
    {
        work();
    }
    catch (const Error &)
    {
        return true;
    }
    return false;
}

// Compares queries for types with a look at every event.
void test_types(const Store &store, const Recorded &recorded,
                const std::vector<Neighbours> &neighbours, Random &random, const std::string &name)
{
    for (int round = 0; round < 60; ++round)
    {
        const std::string title = name + " with types " + std::to_string(round);
        Filter filter;
        for (uint64_t count = random.below(3); count; --count)
            filter.flows.insert(Flow(1 + random.below(8)));
        for (uint64_t count = random.below(3); count; --count)
            filter.kinds.insert(Kind(random.below(kind_count)));
        if (!random.below(3))
            filter.context = 7 + random.below(3);
        if (!random.below(3))
            filter.lane = uint32_t(random.below(recorded.lanes.size()));
        if (!random.below(3))
            filter.spaces = {uint32_t(random.below(store.history().spaces().size()))};
        if (!random.below(3))
        {
            const uint64_t first = 0x1000 * random.below(10);
            filter.addresses = {{first, first + random.below(0x3000)}};
        }
        if (!random.below(3))
        {
            filter.begin = random.below(recorded.events.size() + 1);
            filter.end = filter.begin + random.below(recorded.events.size() + 1);
        }

        bool is_told = true;
        for (size_t kind = 0; kind < kind_count; ++kind)
            is_told &= !filter.kinds.contains(Kind(kind)) ||
                       tells_all(store.recording().config(), Kind(kind));
        if (!is_told)
        {
            check(throws<UnavailableError>([&] { Query(store, filter); }),
                  title + ": a type that the recording does not tell");
            continue;
        }

        std::vector<uint64_t> expected;
        // Executions, those that did not complete, and the first event.
        std::map<uint64_t, std::array<uint64_t, 3>> addresses, covered;
        SettingReader settings(store);
        for (uint64_t event = 0; event < recorded.events.size(); ++event)
        {
            const auto [lane, number] = recorded.events[size_t(event)];
            const Step &step = recorded.lanes[lane].steps[number];
            const Neighbours &around = neighbours[size_t(event)];
            const auto is_wanted = [&](Kind kind) { return filter.kinds.contains(kind); };
            const bool has_kind =
                std::any_of(around.before.begin(), around.before.end(), is_wanted) ||
                std::any_of(around.after.begin(), around.after.end(), is_wanted) ||
                (step.outcome &&
                 is_wanted(Kind(size_t(Kind::faulted) + size_t(*step.outcome) - 1)));
            if (event < filter.begin || event >= filter.end ||
                (filter.context && *filter.context != step.context) ||
                (filter.lane && *filter.lane != lane) ||
                (!filter.spaces.empty() && settings.setting(event).space != filter.spaces[0]) ||
                (!filter.addresses.empty() && (step.address < filter.addresses[0].first ||
                                               step.address > filter.addresses[0].last)) ||
                !((filter.flows.empty() && filter.kinds.empty()) || has_kind ||
                  filter.flows.contains(step.flow)))
                continue;
            expected.push_back(event);
            std::array<uint64_t, 3> &counts =
                addresses.try_emplace(step.address, std::array<uint64_t, 3>{0, 0, event})
                    .first->second;
            ++counts[0];
            counts[1] += !step.is_completed();
        }
        const Query query(store, filter);
        check(query.count() == expected.size(), title + ": number of events");
        check(query.list(0, recorded.events.size() + 1) == expected, title + ": list of events");
        check(query.list_before(recorded.events.size(), recorded.events.size() + 1) == expected,
              title + ": list from the end");
        const uint64_t event = random.below(recorded.events.size() + 1);
        const auto after = std::lower_bound(expected.begin(), expected.end(), event);
        check(query.next(event) ==
                  (after == expected.end() ? std::nullopt : std::optional<uint64_t>(*after)),
              title + ": next event");
        check(query.previous(event) ==
                  (after == expected.begin() ? std::nullopt : std::optional<uint64_t>(after[-1])),
              title + ": previous event");
        for (const CoveredAddress &entry : find_coverage(store, filter, {true, true}))
            covered[entry.address] = {entry.executions, entry.failures, entry.first};
        check(covered == addresses, title + ": coverage");
    }
}

struct Tally
{
    size_t expected = 0, found = 0;
};

// Compares the ends of all calls with the stacks of the model.
void test_calls(const Store &store, const Recorded &recorded, bool leaves_calls, Tally &tally,
                const std::string &name)
{
    for (uint64_t event = 0; event < recorded.events.size(); ++event)
    {
        const auto [lane, number] = recorded.events[size_t(event)];
        const Step &step = recorded.lanes[lane].steps[number];
        const std::string title = name + ": event " + std::to_string(event);
        const auto find = [&](bool is_call)
        { return is_call ? find_return(store, event) : find_call(store, event); };
        for (const bool is_call : {true, false})
        {
            const bool fits = is_call ? step.is_call() : step.flow == Flow::ret;
            if (!fits || !step.is_completed())
            {
                check(throws<std::invalid_argument>([&] { find(is_call); }),
                      title + (is_call ? " is no call" : " is no return"));
                continue;
            }
            if (step.is_ambiguous)
                continue;
            const CallEnd end = find(is_call);
            const std::optional<uint64_t> wanted =
                step.end ? store.event_of(lane, *step.end) : std::nullopt;
            tally.expected += wanted.has_value();
            tally.found += wanted && end.event == wanted && end.is_certain;
            // A jump out of a function can look like its return.
            const bool can_be_wrong = leaves_calls && end.event && !end.is_certain;
            check(end.event == wanted || can_be_wrong,
                  title + " has the other end of its call; " +
                      (end.event ? "found " + std::to_string(*end.event) : end.reason));
            check((end.is_certain == end.event.has_value() || can_be_wrong) &&
                      end.reason.empty() == end.is_certain,
                  title + " tells whether it is certain");
        }
    }
}

void test_random(uint32_t chunk_instructions, Behaviour behaviour, uint64_t seed, Tally &tally)
{
    const std::string name = "random program " + std::to_string(seed) + " with chunks of " +
                             std::to_string(chunk_instructions) +
                             (behaviour.has_signals ? ", signals" : "") +
                             (behaviour.has_breaks ? ", gaps" : "") +
                             (behaviour.leaves_calls ? ", jumps out of functions" : "");
    Recorded recorded;
    recorded.file = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file(
        [&](Bytes bytes)
        { recorded.file->insert(recorded.file->end(), bytes.begin(), bytes.end()); },
        make_config(chunk_instructions));
    for (uint64_t lane = 0; lane < 2; ++lane)
        recorded.lanes.emplace_back(file, behaviour, seed * 10 + lane);
    Random random{seed};
    for (int count = 0; count < 900; ++count)
        recorded.lanes[random.below(recorded.lanes.size())].step();
    for (LaneModel &lane : recorded.lanes)
        lane.finish();
    file.finish();

    const Store store(recorded.file, {recorded.file->data(), recorded.file->size()});
    store.verify();
    recorded.events.resize(size_t(store.events()));
    std::vector<Neighbours> neighbours(recorded.events.size());
    for (uint32_t number = 0; number < recorded.lanes.size(); ++number)
    {
        const LaneModel &lane = recorded.lanes[number];
        std::vector<Kind> none;
        std::vector<Kind> *after = &none;
        for (size_t at = 0; at <= lane.steps.size(); ++at)
        {
            const Step *left = at ? &lane.steps[at - 1] : nullptr;
            if (at == lane.steps.size())
            {
                share_out(lane.rest(), left, nullptr, *after, none);
                break;
            }
            const uint64_t event = store.event_of(number, at).value();
            recorded.events[size_t(event)] = {number, at};
            Neighbours &around = neighbours[size_t(event)];
            share_out(lane.steps[at].notes, left, &lane.steps[at], *after, around.before);
            after = &around.after;
        }
    }
    test_rows(store, recorded, neighbours, name);
    test_types(store, recorded, neighbours, random, name);
    test_calls(store, recorded, behaviour.leaves_calls, tally, name);
}

void test_programs()
{
    for (const bool has_signals : {false, true})
        for (const bool has_breaks : {false, true})
            for (const bool leaves_calls : {false, true})
            {
                Tally tally;
                for (uint64_t seed = 1; seed <= 3; ++seed)
                    for (const uint32_t chunk : {1, 5, 64, 2000})
                        test_random(chunk, {has_signals, has_breaks, leaves_calls}, seed, tally);
                // Too many ends that are unclear would hide mistakes.
                check(tally.expected > 1000 && tally.found * 10 > tally.expected * 7,
                      "ends of calls that are found: " + std::to_string(tally.found) + " of " +
                          std::to_string(tally.expected));
            }
}

// ---- Machines ----

// A CPU can go on with another thread whenever the system runs.
void test_machine_calls()
{
    using rxt::Capability;
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    rxt::Config config;
    config.capabilities = uint64_t(Capability::instruction_bytes) | uint64_t(Capability::domains) |
                          uint64_t(Capability::transitions) | uint64_t(Capability::outcomes) |
                          uint64_t(Capability::exceptions);
    config.chunk_instructions = 100;
    rxt::RecordingWriter file(
        [&](Bytes bytes) { memory->insert(memory->end(), bytes.begin(), bytes.end()); }, config);
    rxt::LaneWriter lane(file, "", 0);
    const auto run = [&](uint64_t address, std::vector<uint8_t> code)
    { lane.instruction(lane.site(address, 64, {code.data(), code.size()})); };
    const auto call = [&] { run(0x1000, {0xe8, 0, 0, 0, 0}); };
    const auto function = [&] { run(0x2000, {0xc3}); };
    const auto end = [&] { run(0x1005, {0x90}); };
    const auto set_privilege = [&](uint64_t privilege)
    { lane.system_event(rxt::system_code::privilege, numbers({privilege})); };
    set_privilege(0);
    call(); // 0
    function();
    end();
    set_privilege(3);
    call(); // 3
    function();
    end();
    call(); // 6
    set_privilege(0);
    run(0x9000, {0x90});
    set_privilege(3);
    function();
    end();
    lane.finish(rxt::EndReason::completed, "");
    file.finish();
    const Store store(memory, {memory->data(), memory->size()});
    const auto is_end = [](const CallEnd &found, uint64_t event, bool is_certain)
    { return found.event == event && found.is_certain == is_certain; };
    check(is_end(find_return(store, 0), 2, false) && is_end(find_call(store, 1), 0, false),
          "a call of a kernel is not certain");
    check(is_end(find_return(store, 3), 5, true) && is_end(find_call(store, 4), 3, true),
          "a call of a program is certain");
    check(is_end(find_return(store, 6), 9, false) && is_end(find_call(store, 8), 6, false),
          "a call during which the system ran is not certain");
}

// ---- Recordings of RAX ----

void test_recordings(const std::string &folder)
{
    // The first two have real instructions.
    for (const char *name : {"programs.rxt", "machine.rxt", "contexts.rxt", "x86_64.rxt"})
    {
        const auto file = MappedFile::open(folder + "/" + name);
        const Store store(file, file->bytes());
        const rxt::Recording &recording = store.recording();
        const rxt::Isa isa = recording.config().architecture.isa;
        const bool is_real =
            std::string(name) == "programs.rxt" || recording.config().has(rxt::Capability::domains);
        for (size_t lane = 0; is_real && lane < recording.lanes().size(); ++lane)
            for (const rxt::Form &form : store.lane(lane).forms)
                check(rxt::classify(isa, form.mode, {form.bytes.data(), form.bytes.size()}) ==
                          form.flow,
                      std::string(name) + ": type of an instruction");
        // Each kind finds the events that have it.
        for (size_t number = 0; number < kind_count; ++number)
        {
            const Kind kind = Kind(number);
            std::vector<uint64_t> expected;
            for (uint64_t event = 0; event < store.events(); ++event)
            {
                const Happenings around = find_happenings(store, event);
                const std::optional<rxt::Outcome> outcome = store.execution(event).outcome;
                bool has_kind =
                    outcome && Kind(size_t(Kind::faulted) + size_t(*outcome) - 1) == kind;
                for (const auto *list : {&around.before, &around.after})
                    for (const Happening &happening : *list)
                        has_kind |= happening.kind == kind;
                if (has_kind)
                    expected.push_back(event);
            }
            Filter filter;
            filter.kinds = {kind};
            const std::string title = std::string(name) + ": events with " + name_of(kind);
            const bool is_known = tells_all(recording.config(), kind) || !expected.empty();
            if (is_known)
                check(Query(store, filter).list(0, 100000) == expected, title);
            else
                check(throws<UnavailableError>([&] { Query(store, filter); }), title);
        }
    }

    // An older trace does not tell what follows what.
    const auto file = MappedFile::open(folder + "/partial.rxt");
    const Store store(file, file->bytes());
    check(!find_continuation(store, store.execution(0)), "where an unknown context goes on");
    Filter filter;
    filter.flows = {Flow::call};
    check(throws<UnavailableError>([&] { Query(store, filter); }),
          "calls in a recording that does not tell them");
}

void test_names()
{
    std::set<std::string> names;
    for (size_t kind = 0; kind < kind_count; ++kind)
        names.insert(name_of(Kind(kind)));
    for (size_t flow = 1; flow <= size_t(Flow::system); ++flow)
        names.insert(name_of(Flow(flow)));
    check(names.size() == kind_count + size_t(Flow::system), "every type has a name of its own");
    check(!name_of(Flow::unknown), "an unknown type has no name");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FOLDER\n", argv[0]);
        return 2;
    }
    test_x86();
    test_arm();
    test_riscv();
    test_names();
    test_programs();
    test_machine_calls();
    test_recordings(argv[1]);
    return failures ? 1 : 0;
}
