// Which functions called each other. Programs that run at random know what is on
// their stacks, and the recordings must show the same.
#include "trace/invocations.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <map>
#include <string>

using namespace chernobog::trace;
using End = Invocation::End;
using Type = Invocation::Kind;

namespace
{
std::atomic<int> failures{0};

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    // The first ones tell enough.
    if (++failures <= 50)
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
};

struct Behaviour
{
    // Whether the recording has the stack pointer.
    bool has_stack = true;
    bool is_arm = false;
    bool has_signals = false;
    // Gaps and windows, and threads that end.
    bool has_breaks = false;
    // `longjmp`, and returns that are only jumps.
    bool leaves_calls = false;
    // Threads with several stacks.
    bool changes_stacks = false;

    std::string name() const
    {
        return std::string(is_arm ? "Arm" : "x86") + (has_stack ? "" : ", no registers") +
               (has_signals ? ", signals" : "") + (has_breaks ? ", breaks" : "") +
               (leaves_calls ? ", jumps out of functions" : "") +
               (changes_stacks ? ", stacks" : "");
    }
};

struct Step
{
    uint64_t context = 0, address = 0;
    size_t size = 0;
    // The invocations around it, the outermost one first.
    std::vector<size_t> frames;
    uint64_t stack = 0;
};

// An invocation as it really was.
struct Frame
{
    Type kind = Type::start;
    End end = End::unfinished;
    std::optional<size_t> parent;
    // Numbers of steps.
    std::optional<size_t> caller, first, last, next;
    // Where a jump went that was one of its first instructions.
    std::optional<uint64_t> reached;
    // The place behind the call.
    uint64_t return_address = 0, stack = 0, function = 0;
    // Whether it removes its arguments from the stack.
    bool has_arguments = false;
    // Of the thread, when it began and when it was over.
    uint64_t instructions_before = 0, instructions_after = 0, own = 0;
    // What it had before its last change of stacks.
    std::optional<size_t> last_before;
    uint64_t instructions_before_end = 0;
    uint64_t context = 0;
    std::vector<size_t> calls;
    // Of a handler: what was going to happen before.
    std::vector<size_t> waiting;
};

// Offsets in every function. Instructions between them are not shown.
enum Offset : uint64_t
{
    entry = 0x00,
    plain = 0x08,
    direct_call = 0x10,
    indirect_call = 0x18,
    ret = 0x20,
    ret_with_arguments = 0x28,
    indirect_jump = 0x30,
    direct_jump = 0x38,
    call_next = 0x40,
    landing = 0x60
};
constexpr uint64_t handler = 0x8000, trampoline = 0x9000, emulated_function = 0xa000;
constexpr uint64_t stack_distance = 0x400000;

class LaneModel
{
  public:
    LaneModel(rxt::RecordingWriter &file, Behaviour behaviour, uint64_t seed)
        : writer_(file, "", first_context), behaviour_(behaviour), random_{seed}
    {
        for (uint64_t context = first_context; context < first_context + 3; ++context)
            start_thread(context);
    }

    void step()
    {
        if (!random_.below(9))
        {
            current_ = first_context + random_.below(3);
            writer_.switch_to(current_);
        }
        Thread &thread = threads_[current_];
        if (behaviour_.has_breaks && !random_.below(120))
            leave_out();
        else if (behaviour_.has_breaks && !random_.below(150))
            end_thread(thread);
        if (behaviour_.has_signals && !random_.below(25))
            interrupt(thread, 3, thread.pc);
        act(thread);
    }
    void finish()
    {
        for (auto &[context, thread] : threads_)
            finish_all(thread, End::unfinished);
        writer_.finish(rxt::EndReason::completed, "");
    }

    std::vector<Step> steps;
    std::vector<Frame> frames;

  private:
    static constexpr uint64_t first_context = 7;

    struct Stack
    {
        uint64_t bottom = 0;
        std::vector<size_t> frames;
    };
    struct Thread
    {
        uint64_t context = 0;
        uint64_t pc = 0, sp = 0;
        // What the recording has as its stack pointer.
        std::optional<uint64_t> known_sp;
        uint64_t instructions = 0;
        std::optional<size_t> last;
        // The one that runs comes last.
        std::vector<Stack> stacks;
        uint64_t next_stack = 0;
        // Returned ones whose caller has not gone on yet.
        std::vector<size_t> waiting;
        // What the last instruction has done, which only the next one shows: those
        // that are over, and whether another stack is used.
        std::vector<size_t> unsettled;
        bool has_other_stack = false;
        // Whether a handler has just given it back.
        bool is_resumed = false;
        // The one that ends with a jump, until this has arrived.
        std::optional<size_t> jumped;

        std::vector<size_t> &frames() { return stacks.back().frames; }
    };

    uint64_t random_function() { return 0x1000 * (1 + random_.below(4)); }
    static uint64_t function_of(uint64_t address) { return address & ~uint64_t(0xfff); }
    uint64_t word() const { return behaviour_.is_arm ? 0 : 8; }

    Stack make_stack(Thread &thread)
    {
        Stack stack;
        stack.bottom =
            (thread.context << 40) + 0x100000000 - stack_distance * (++thread.next_stack % 200);
        return stack;
    }
    void start_thread(uint64_t context)
    {
        Thread &thread = threads_[context];
        const std::optional<uint64_t> known_sp = thread.known_sp;
        const uint64_t next_stack = thread.next_stack;
        thread = Thread();
        thread.context = context;
        thread.known_sp = known_sp;
        thread.next_stack = next_stack;
        thread.stacks.push_back(make_stack(thread));
        thread.sp = thread.stacks.back().bottom - 0x1000;
        thread.pc = random_function() + (random_.below(2) ? entry : landing);
    }

    // ---- Instructions ----

    void emit(Thread &thread, uint64_t address, const std::vector<uint8_t> &x86, uint32_t arm,
              uint64_t sp, std::optional<rxt::Outcome> outcome = std::nullopt)
    {
        arrive(thread, address);
        if (thread.frames().empty())
            push(thread, Type::start, function_of(address));
        settle(thread);
        const size_t number = steps.size();
        for (const size_t frame : thread.waiting)
            frames[frame].next = number;
        thread.waiting.clear();
        std::vector<uint8_t> code = x86;
        if (behaviour_.is_arm)
            code = {uint8_t(arm), uint8_t(arm >> 8), uint8_t(arm >> 16), uint8_t(arm >> 24)};
        steps.push_back({thread.context, address, code.size(), thread.frames(), thread.sp});
        ++thread.instructions;
        if ((address & 0xfff) == indirect_jump)
            thread.jumped = thread.frames().back();
        Frame &inner = frames[thread.frames().back()];
        if (!inner.first)
            inner.first = number;
        ++inner.own;
        for (const size_t frame : thread.frames())
        {
            frames[frame].last = number;
            frames[frame].instructions_after = thread.instructions;
        }
        thread.last = number;

        if (behaviour_.has_stack && thread.known_sp != thread.sp)
        {
            Output payload;
            payload.varint(0);
            payload.u64(thread.sp);
            writer_.system_event(uint16_t(rxt::EventCode::registers), std::move(payload));
        }
        if (outcome)
        {
            Output payload;
            payload.varint(uint64_t(*outcome));
            writer_.system_event(uint16_t(rxt::EventCode::outcome), std::move(payload));
        }
        if (behaviour_.has_stack)
            writer_.change(0, sp);
        thread.known_sp = thread.sp = sp;
        writer_.instruction(
            writer_.site(address, behaviour_.is_arm ? 0 : 64, {code.data(), code.size()}));
    }
    void emit_plain(Thread &thread, uint64_t sp)
    {
        const uint64_t offset = thread.pc & 0xfff;
        // The instruction at the place where execution has to go on, or any other.
        const bool is_free = offset == plain;
        emit(thread, is_free ? function_of(thread.pc) + plain : thread.pc, {0x90}, 0xd503201f, sp);
        thread.pc = function_of(thread.pc) + plain;
    }
    // Goes to an instruction of the same function.
    uint64_t at(const Thread &thread, uint64_t offset) const
    {
        return function_of(thread.pc) + offset;
    }

    // ---- Invocations ----

    size_t push(Thread &thread, Type kind, uint64_t function)
    {
        Frame frame;
        frame.kind = kind;
        frame.context = thread.context;
        frame.function = function;
        frame.instructions_before = frame.instructions_after = thread.instructions;
        if (!thread.frames().empty())
        {
            frame.parent = thread.frames().back();
            frames[*frame.parent].calls.push_back(frames.size());
        }
        thread.frames().push_back(frames.size());
        frames.push_back(frame);
        return frames.size() - 1;
    }
    // The thread goes on at an address.
    void arrive(Thread &thread, uint64_t address)
    {
        if (thread.jumped && !thread.frames().empty() && thread.frames().back() == *thread.jumped)
        {
            Frame &frame = frames[*thread.jumped];
            if (frame.kind == Type::call && !frame.reached && frame.calls.empty() &&
                thread.instructions - frame.instructions_before <= 5)
                frame.reached = address;
        }
        thread.jumped.reset();
    }
    // The innermost one is over.
    void pop(Thread &thread, End end)
    {
        const size_t number = thread.frames().back();
        thread.frames().pop_back();
        thread.unsettled.push_back(number);
        Frame &frame = frames[number];
        frame.end = end;
        frame.last_before = frame.last;
        frame.instructions_before_end = frame.instructions_after;
        if (frame.first)
            frame.last = thread.last;
        frame.instructions_after = thread.instructions;
    }
    void settle(Thread &thread)
    {
        thread.unsettled.clear();
        thread.has_other_stack = false;
    }
    void finish_all(Thread &thread, End end)
    {
        // Nothing shows where the last instruction went.
        const size_t current = thread.stacks.size() - (thread.has_other_stack ? 2 : 1);
        for (size_t stack = 0; stack < thread.stacks.size(); ++stack)
            for (const size_t frame : thread.stacks[stack].frames)
                frames[frame].end = stack == current ? end : End::left;
        for (const size_t number : thread.unsettled)
        {
            Frame &frame = frames[number];
            frame.end = thread.has_other_stack ? End::left : end;
            if (thread.has_other_stack)
            {
                frame.last = frame.last_before;
                frame.instructions_after = frame.instructions_before_end;
            }
        }
        thread.waiting.clear();
    }
    void leave_out()
    {
        for (auto &[context, thread] : threads_)
        {
            finish_all(thread, End::left_out);
            start_thread(context);
        }
        Output payload;
        payload.varint(5);
        writer_.system_event(
            uint16_t(random_.below(2) ? rxt::EventCode::gap : rxt::EventCode::window),
            std::move(payload));
    }
    void end_thread(Thread &thread)
    {
        finish_all(thread, End::ended);
        Output payload;
        for (const uint64_t value : {thread.context, uint64_t(1), uint64_t(0)})
            payload.varint(value);
        writer_.system_event(rxt::system_code::thread, std::move(payload));
        start_thread(thread.context);
    }
    void interrupt(Thread &thread, uint64_t cause, uint64_t source)
    {
        size_t handlers = 0;
        for (const size_t frame : thread.frames())
            handlers += frames[frame].kind == Type::handler;
        if (handlers > 1)
            return;
        arrive(thread, source);
        Output payload;
        for (const uint64_t value :
             {thread.context, cause, uint64_t(11), uint64_t(0), uint64_t(0), source})
            payload.varint(value);
        payload.text("");
        writer_.system_event(rxt::system_code::exception, std::move(payload));
        settle(thread);
        const size_t number = push(thread, Type::handler, handler);
        Frame &frame = frames[number];
        frame.caller = thread.last;
        frame.return_address = source;
        frame.stack = thread.sp;
        frame.waiting = std::move(thread.waiting);
        thread.waiting.clear();
        thread.pc = handler;
        // On its own stack, or on the same one.
        thread.sp = random_.below(2) ? make_stack(thread).bottom - 0x100 : thread.sp - 0x200;
    }

    // ---- Behaviour ----

    // The stack pointer of a function at its first instruction.
    uint64_t entry_sp(const Frame &frame) const
    {
        return frame.kind == Type::call ? frame.stack - word() : frame.stack;
    }
    void call(Thread &thread)
    {
        // A function that calls others needs the stack on Arm.
        const bool has_arguments = !behaviour_.is_arm && !random_.below(4);
        const uint64_t stack = thread.sp - (behaviour_.is_arm || has_arguments ? 16 : 0);
        if (behaviour_.is_arm || has_arguments || random_.below(2))
            emit_plain(thread, stack - 16 * random_.below(4));
        const bool is_direct = random_.below(2);
        const uint64_t address = at(thread, is_direct ? direct_call : indirect_call);
        const uint64_t target = random_function();
        const std::vector<uint8_t> x86 =
            is_direct ? std::vector<uint8_t>{0xe8, 0, 0, 0, 0} : std::vector<uint8_t>{0xff, 0xd0};
        const uint32_t arm = is_direct ? 0x94000000 : 0xd63f0000;
        const uint64_t sp = thread.sp;
        const uint64_t chance = random_.below(8);
        const bool is_done = chance == 0;
        if (random_.below(30) == 0 && behaviour_.has_signals)
        {
            // It fails and runs again later.
            emit(thread, address, x86, arm, sp, rxt::Outcome::faulted);
            interrupt(thread, 1, address);
            return;
        }
        emit(thread, address, x86, arm, is_done ? sp : sp - word(),
             is_done ? std::optional<rxt::Outcome>(rxt::Outcome::emulated) : std::nullopt);
        const size_t number = push(thread, Type::call, target);
        Frame &frame = frames[number];
        frame.caller = thread.last;
        frame.return_address = address + steps.back().size;
        frame.stack = sp;
        frame.has_arguments = has_arguments;
        if (is_done)
        {
            come_back(thread, sp);
            return;
        }
        thread.pc = target;
        if (chance != 1)
            return;
        // The emulator carries out the function at its first instruction.
        emit(thread, emulated_function, {0x0f, 0x05}, 0xd4000001, sp, rxt::Outcome::emulated);
        come_back(thread, sp);
    }
    // The innermost one returns.
    void come_back(Thread &thread, uint64_t sp)
    {
        const size_t number = thread.frames().back();
        pop(thread, End::returned);
        thread.waiting.push_back(number);
        thread.pc = frames[number].return_address;
        thread.sp = sp;
    }
    void return_from(Thread &thread)
    {
        const size_t number = thread.frames().back();
        const Type kind = frames[number].kind;
        const uint64_t bottom = kind == Type::call ? entry_sp(frames[number]) : thread.sp;
        // Of a root, only what it has used itself is known.
        const uint64_t sp = kind == Type::start && frames[number].first
                                ? std::max(bottom, root_sp_[number])
                                : bottom;
        if (thread.sp != sp || random_.below(2))
            emit_plain(thread, sp);
        const bool has_arguments = frames[number].has_arguments;
        const uint64_t after = sp + word() + (has_arguments ? 16 : 0);
        emit(thread, at(thread, has_arguments ? ret_with_arguments : ret),
             has_arguments ? std::vector<uint8_t>{0xc2, 0x10, 0x00} : std::vector<uint8_t>{0xc3},
             0xd65f03c0, after);
        if (kind == Type::handler)
        {
            // To the code that gives the thread its registers back.
            thread.pc = trampoline;
            emit(thread, trampoline, {0x0f, 0x05}, 0xd4000001, after, rxt::Outcome::emulated);
            Output payload;
            payload.varint(thread.context);
            writer_.system_event(rxt::system_code::resumed, std::move(payload));
            const Frame &frame = frames[number];
            const uint64_t stack = frame.stack;
            thread.pc = frame.return_address;
            pop(thread, End::returned);
            thread.waiting = frames[number].waiting;
            thread.waiting.push_back(number);
            thread.sp = stack;
            thread.is_resumed = true;
            return;
        }
        if (kind == Type::start)
        {
            // To a function whose call is not known.
            pop(thread, End::returned);
            thread.waiting.push_back(number);
            thread.pc = random_function() + landing;
            return;
        }
        come_back(thread, after);
    }
    void leave_functions(Thread &thread)
    {
        const size_t depth = thread.frames().size();
        const size_t fewest = behaviour_.is_arm ? 2 : 1;
        if (depth <= fewest)
            return;
        const size_t count = fewest + size_t(random_.below(depth - fewest));
        const Frame &last = frames[thread.frames()[depth - count]];
        const uint64_t sp = last.stack;
        // On Arm, a function that has used no stack when a signal comes looks as if
        // it were still there.
        const Frame &inner = frames[thread.frames()[depth - count + (count > 1)]];
        if (behaviour_.is_arm && last.kind == Type::call && inner.kind == Type::handler &&
            inner.stack == sp)
            return;
        // Nothing shows the stack of a handler that has not run.
        const Frame &goal = frames[thread.frames()[depth - count - 1]];
        if (goal.kind == Type::handler && !goal.first)
            return;
        const uint64_t target = function_of(goal.function) + landing;
        if (random_.below(2))
        {
            emit_plain(thread, sp - word());
            emit(thread, at(thread, ret), {0xc3}, 0xd65f03c0, sp);
        }
        else
        {
            emit_plain(thread, sp);
            emit(thread, at(thread, indirect_jump), {0xff, 0xe0}, 0xd61f0000, sp);
        }
        for (size_t left = 0; left < count; ++left)
            pop(thread, End::left);
        thread.pc = target;
    }
    void change_stack(Thread &thread)
    {
        const Frame &inner = frames[thread.frames().back()];
        if (inner.kind != Type::call)
            return;
        const bool is_new =
            thread.stacks.size() < 2 || (thread.stacks.size() < 5 && !random_.below(3));
        Stack next;
        if (is_new)
            next = make_stack(thread);
        else
        {
            const size_t number = size_t(random_.below(thread.stacks.size() - 1));
            next = std::move(thread.stacks[number]);
            thread.stacks.erase(thread.stacks.begin() + ptrdiff_t(number));
        }
        const uint64_t before =
            is_new ? next.bottom - 0x1000 : entry_sp(frames[next.frames.back()]);
        emit_plain(thread, before);
        emit(thread, at(thread, ret), {0xc3}, 0xd65f03c0, before + word());
        thread.stacks.push_back(std::move(next));
        thread.has_other_stack = true;
        if (is_new)
            thread.pc = random_function();
        else
            come_back(thread, before + word());
    }

    void act(Thread &thread)
    {
        // Something has to run where execution goes on.
        const uint64_t offset = thread.pc & 0xfff;
        if (thread.frames().empty() || !frames[thread.frames().back()].first || offset != plain ||
            thread.is_resumed)
        {
            thread.is_resumed = false;
            const bool is_root = thread.frames().empty();
            const uint64_t sp = thread.sp;
            emit_plain(thread, sp);
            if (is_root)
                root_sp_[thread.frames().back()] = sp;
            return;
        }
        const size_t depth = thread.frames().size();
        const uint64_t function = function_of(thread.pc);
        const Frame &inner = frames[thread.frames().back()];
        switch (random_.below(16))
        {
        case 0:
        case 1:
        case 2:
        case 3:
        case 4:
            if (depth < 9)
            {
                call(thread);
                return;
            }
            [[fallthrough]];
        case 5:
        case 6:
        case 7:
        case 8:
            return_from(thread);
            return;
        case 9:
            // A jump within the function
            emit(thread, function + indirect_jump, {0xff, 0xe0}, 0xd61f0000, thread.sp);
            thread.pc = function + landing;
            return;
        case 10:
        {
            // A jump to another function, which returns to the same caller.
            if (inner.kind != Type::call)
                return;
            emit_plain(thread, entry_sp(inner));
            emit(thread, function + indirect_jump, {0xff, 0xe0}, 0xd61f0000, thread.sp);
            thread.pc = random_function();
            frames[thread.frames().back()].function = thread.pc;
            return;
        }
        case 11:
        {
            // The code looks where it is.
            if (behaviour_.is_arm)
                return;
            const uint64_t sp = thread.sp;
            emit(thread, function + call_next, {0xe8, 0, 0, 0, 0}, 0, sp - 8);
            const size_t number = push(thread, Type::call, 0);
            frames[number].caller = thread.last;
            frames[number].return_address = function + call_next + 5;
            come_back(thread, sp - 8);
            emit(thread, function + call_next + 5, {0x58}, 0, sp);
            thread.pc = function + plain;
            return;
        }
        case 12:
        case 13:
            if (behaviour_.leaves_calls)
                leave_functions(thread);
            return;
        case 14:
            // A return as a jump
            if (!behaviour_.leaves_calls || behaviour_.is_arm)
                return;
            emit_plain(thread, thread.sp - 24);
            emit(thread, function + ret, {0xc3}, 0, thread.sp + 8);
            thread.pc = function + landing;
            return;
        default:
            if (behaviour_.changes_stacks)
                change_stack(thread);
        }
    }

    rxt::LaneWriter writer_;
    Behaviour behaviour_;
    Random random_;
    uint64_t current_ = first_context;
    std::map<uint64_t, Thread> threads_;
    std::map<size_t, uint64_t> root_sp_;
};

// Compares invocations with those of the model.
class Comparison
{
  public:
    Comparison(const Store &store, const std::vector<std::unique_ptr<LaneModel>> &lanes,
               std::string name, Random &random)
        : store_(store), all_(store), lanes_(lanes), name_(std::move(name)), random_(random)
    {
    }

    void run()
    {
        size_t count = 0;
        for (uint32_t lane = 0; lane < lanes_.size(); ++lane)
        {
            count += lanes_[lane]->frames.size();
            compare_stacks(lane);
        }
        check(all_.size() == count, name_ + ": number of invocations is " +
                                        std::to_string(all_.size()) + ", not " +
                                        std::to_string(count));
        for (uint32_t lane = 0; lane < lanes_.size(); ++lane)
            for (size_t frame = 0; frame < lanes_[lane]->frames.size(); ++frame)
                compare_frame(lane, frame);
        compare_edges();
    }

  private:
    using Key = std::pair<uint32_t, size_t>;

    std::optional<uint64_t> event_of(uint32_t lane, const std::optional<size_t> &step) const
    {
        return step ? store_.event_of(lane, *step) : std::nullopt;
    }
    void connect(uint64_t number, Key key, const std::string &title)
    {
        const auto [frame, is_new] = frames_.try_emplace(number, key);
        const auto [found, is_new_number] = numbers_.try_emplace(key, number);
        check(frame->second == key && found->second == number, title + " has the right callers");
    }

    void compare_stacks(uint32_t lane)
    {
        const LaneModel &model = *lanes_[lane];
        for (size_t step = 0; step < model.steps.size(); ++step)
        {
            const uint64_t event = *store_.event_of(lane, step);
            const std::string title = name_ + ": event " + std::to_string(event);
            const std::vector<size_t> &frames = model.steps[step].frames;
            uint64_t number = all_.at(event);
            size_t depth = frames.size();
            for (; number && depth; --depth)
            {
                const Invocation invocation = all_.get(number);
                check(invocation.depth == depth - 1, title + " has depths");
                connect(number, {lane, frames[depth - 1]}, title);
                number = invocation.parent;
            }
            if (!check(!number && !depth, title + " has " + std::to_string(frames.size()) +
                                              " invocations, not " +
                                              std::to_string(depth_of(event))))
            {
                show_steps(lane, step);
                return;
            }
        }
    }
    // The last ones of a context: what really happened, and what was found.
    void show_steps(uint32_t lane, size_t last) const
    {
        static std::atomic<int> shown_ones{0};
        if (shown_ones++)
            return;
        const LaneModel &model = *lanes_[lane];
        for (size_t step = last > 40 ? last - 40 : 0; step <= last; ++step)
        {
            const Step &shown = model.steps[step];
            if (shown.context != model.steps[last].context)
                continue;
            std::string line = "  " + std::to_string(step) + " at " + hexadecimal(shown.address) +
                               ", stack " + hexadecimal(shown.stack) + ":";
            for (const size_t number : shown.frames)
                line += std::string(" ") + name_of(model.frames[number].kind) + "@" +
                        hexadecimal(model.frames[number].stack);
            line += "; found";
            for (uint64_t number = all_.at(*store_.event_of(lane, step)); number;
                 number = all_.get(number).parent)
                line += " " + std::to_string(number);
            std::fprintf(stderr, "%s\n", line.c_str());
        }
    }
    static std::string hexadecimal(uint64_t value)
    {
        char text[17];
        std::snprintf(text, sizeof text, "%llx", static_cast<unsigned long long>(value));
        return text;
    }
    size_t depth_of(uint64_t event) const
    {
        size_t depth = 0;
        for (uint64_t number = all_.at(event); number; number = all_.get(number).parent)
            ++depth;
        return depth;
    }

    void compare_frame(uint32_t lane, size_t number)
    {
        const LaneModel &model = *lanes_[lane];
        const Frame &frame = model.frames[number];
        // Those without instructions are only found by their call.
        if (frame.kind == Type::call)
        {
            const std::optional<uint64_t> begun = all_.begun_by(*event_of(lane, frame.caller));
            if (!check(begun.has_value(), name_ + ": a call begins something"))
                return;
            connect(*begun, {lane, number}, name_ + ": call " + std::to_string(*begun));
        }
        const auto found = numbers_.find({lane, number});
        if (found == numbers_.end())
            return;
        const Invocation shown = all_.get(found->second);
        const std::string title = name_ + ": invocation " + std::to_string(shown.number);
        check(shown.number == found->second && shown.lane == lane &&
                  shown.context == frame.context && shown.kind == frame.kind,
              title + " tells what it is");
        check(shown.end == frame.end,
              title + " ends as " + name_of(shown.end) + ", not as " + name_of(frame.end));
        check(shown.is_certain(), title + " is certain; " + describe(shown.doubt));
        check(shown.caller == event_of(lane, frame.caller) || frame.kind == Type::start,
              title + " has its caller");
        check(shown.first == event_of(lane, frame.first), title + " has its first instruction");
        if (frame.first)
        {
            check(shown.last == event_of(lane, frame.last), title + " has its last instruction");
            check(shown.target == model.steps[*frame.first].address, title + " has its address");
        }
        check(shown.reached == frame.reached, title + " tells where it jumped");
        check(shown.origin == origin_of(model, frame), title + " tells where its caller began");
        check(shown.is_indirect == (frame.kind == Type::call &&
                                    (model.steps[*frame.caller].address & 0xfff) == indirect_call),
              title + " tells whether its target was computed");
        const std::optional<uint64_t> next = event_of(lane, frame.next);
        check(all_.came_back_at(shown) == next || frame.kind == Type::handler,
              title + " has the place where it came back");
        check(!shown.next || shown.next == next, title + " has no wrong place");
        check(shown.instructions == frame.instructions_after - frame.instructions_before &&
                  shown.own == frame.own,
              title + " has " + std::to_string(shown.instructions) + " and " +
                  std::to_string(shown.own) + " instructions, not " +
                  std::to_string(frame.instructions_after - frame.instructions_before) + " and " +
                  std::to_string(frame.own));
        if (frame.kind == Type::call && frame.end == End::returned && frame.first)
            check(all_.ended_by(*event_of(lane, frame.last)) == shown.number,
                  title + " is found by its return");
        compare_calls(shown, lane, frame, title);
    }
    void compare_calls(const Invocation &shown, uint32_t lane, const Frame &frame,
                       const std::string &title)
    {
        if (!check(shown.calls == frame.calls.size(), title + " has as many calls"))
            return;
        const uint64_t skip = random_.below(frame.calls.size() + 1);
        const size_t limit = size_t(random_.below(frame.calls.size() + 2));
        const std::vector<Invocation> calls = all_.called_by(shown.number, skip, limit);
        const size_t expected = std::min<size_t>(limit, frame.calls.size() - size_t(skip));
        if (!check(calls.size() == expected, title + " lists its calls"))
            return;
        for (size_t at = 0; at < calls.size(); ++at)
        {
            const Key key{lane, frame.calls[size_t(skip) + at]};
            const auto number = numbers_.find(key);
            check(calls[at].parent == shown.number &&
                      (number == numbers_.end() || number->second == calls[at].number),
                  title + " lists its calls in their order");
        }
    }
    static std::optional<uint64_t> origin_of(const LaneModel &model, const Frame &frame)
    {
        if (frame.kind == Type::handler || !frame.parent)
            return std::nullopt;
        const Frame &caller = model.frames[*frame.parent];
        if (caller.kind == Type::start)
            return std::nullopt;
        return caller.reached ? caller.reached : model.steps[*caller.first].address;
    }

    void compare_edges()
    {
        compare_edges(Filter(), all_.edges(), "all calls");
        Filter filter;
        filter.begin = random_.below(store_.events());
        filter.end = filter.begin + 1 + random_.below(store_.events() - filter.begin);
        compare_edges(filter, all_.edges(filter), "the calls of some events");
        filter = Filter();
        filter.lane = uint32_t(random_.below(lanes_.size()));
        filter.context = lanes_[*filter.lane]->steps.front().context;
        compare_edges(filter, all_.edges(filter), "the calls of a thread");
        filter.window = 0;
        compare_edges(filter, all_.edges(filter), "the calls of a window");
    }
    void compare_edges(const Filter &filter, const std::vector<CallEdge> &found, const char *name)
    {
        using Target = std::optional<uint64_t>;
        std::map<std::tuple<uint64_t, Target, Target, Target>, CallEdge> edges;
        for (uint32_t lane = 0; lane < lanes_.size(); ++lane)
            for (const Frame &frame : lanes_[lane]->frames)
            {
                if (frame.kind != Type::call)
                    continue;
                const std::vector<Step> &steps = lanes_[lane]->steps;
                const uint64_t event = *event_of(lane, frame.caller);
                if (event < filter.begin || event >= filter.end ||
                    (filter.lane && lane != *filter.lane) ||
                    (filter.context && frame.context != *filter.context) ||
                    (filter.window && store_.execution(event).window != *filter.window))
                    continue;
                Target target;
                if (frame.first)
                    target = steps[*frame.first].address;
                CallEdge &edge = edges[{steps[*frame.caller].address, target, frame.reached,
                                        origin_of(*lanes_[lane], frame)}];
                edge.first = edge.count++ ? std::min(edge.first, event) : event;
                edge.last = std::max(edge.last, event);
            }
        bool is_same = edges.size() == found.size();
        for (const CallEdge &edge : found)
        {
            const CallEdge &expected = edges[{edge.site, edge.target, edge.reached, edge.origin}];
            is_same &= expected.count == edge.count && expected.first == edge.first &&
                       expected.last == edge.last;
        }
        check(is_same, name_ + ": counts of " + name);
    }

    const Store &store_;
    const Invocations all_;
    const std::vector<std::unique_ptr<LaneModel>> &lanes_;
    const std::string name_;
    Random &random_;
    std::map<uint64_t, Key> frames_;
    std::map<Key, uint64_t> numbers_;
};

void test_random(uint32_t chunk_instructions, Behaviour behaviour, uint64_t seed)
{
    using rxt::Capability;
    rxt::Config config;
    config.architecture.isa = behaviour.is_arm ? rxt::Isa::aarch64 : rxt::Isa::x86_64;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::exceptions, Capability::outcomes,
          Capability::transitions, Capability::lifecycle})
        config.capabilities |= uint64_t(capability);
    if (behaviour.has_stack)
    {
        config.architecture.add(behaviour.is_arm ? "sp" : "rsp", rxt::RegisterClass::scalar, 64);
        config.capabilities |=
            uint64_t(Capability::registers) | uint64_t(Capability::external_registers);
    }
    config.chunk_instructions = chunk_instructions;
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter file(
        [&](Bytes bytes) { memory->insert(memory->end(), bytes.begin(), bytes.end()); }, config);
    std::vector<std::unique_ptr<LaneModel>> lanes;
    for (uint64_t lane = 0; lane < 2; ++lane)
        lanes.push_back(std::make_unique<LaneModel>(file, behaviour, seed * 10 + lane));
    Random random{seed};
    for (int count = 0; count < 2000; ++count)
        lanes[random.below(lanes.size())]->step();
    for (const auto &lane : lanes)
        lane->finish();
    file.finish();
    const Store store(memory, {memory->data(), memory->size()});
    store.verify();
    Comparison(store, lanes,
               behaviour.name() + ", chunks of " + std::to_string(chunk_instructions) + ", seed " +
                   std::to_string(seed),
               random)
        .run();
}

void test_programs(uint64_t first_seed, uint64_t seeds)
{
    std::vector<Behaviour> behaviours;
    for (const bool is_arm : {false, true})
        for (const bool has_signals : {false, true})
            for (const bool has_breaks : {false, true})
            {
                Behaviour behaviour;
                behaviour.is_arm = is_arm;
                behaviour.has_signals = has_signals;
                behaviour.has_breaks = has_breaks;
                behaviour.has_stack = false;
                behaviours.push_back(behaviour);
                behaviour.has_stack = true;
                behaviours.push_back(behaviour);
                behaviour.leaves_calls = true;
                behaviours.push_back(behaviour);
                behaviour.changes_stacks = true;
                behaviours.push_back(behaviour);
            }
    for_each_parallel(behaviours.size(),
                      [&](size_t number)
                      {
                          for (uint64_t seed = first_seed; seed < first_seed + seeds; ++seed)
                              for (const uint32_t chunk : {1, 7, 64, 3000})
                                  test_random(chunk, behaviours[number], seed);
                      });
}
} // namespace

// Other seeds: trace_call_tests [FIRST COUNT]
int main(int argc, char **argv)
{
    if (argc == 3)
        test_programs(std::stoull(argv[1]), std::stoull(argv[2]));
    else
        test_programs(1, 2);
    return failures ? 1 : 0;
}
