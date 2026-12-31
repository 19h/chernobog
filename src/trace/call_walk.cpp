#include "call_walk.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using rxt::Flow;
using Type = Invocation::Kind;
using End = Invocation::End;
using Doubt = Invocation::Doubt;

// The stacks of threads are far apart, but those of a system can be small and
// close to each other.
constexpr uint64_t program_reach = uint64_t(1) << 20, machine_reach = uint64_t(1) << 13;

uint64_t distance(uint64_t one, uint64_t other) { return one > other ? one - other : other - one; }

// Whether a function can have moved the stack pointer of its caller like this. Two
// threads that execute the same code are further apart.
bool is_moved(uint64_t from, uint64_t to) { return distance(from, to) <= 1024; }

bool is_call(Flow flow) { return flow == Flow::call || flow == Flow::indirect_call; }
} // namespace

CallWalk::CallWalk(const CallScanner &scanner)
    : scanner_(scanner), history_(scanner.store().history()), is_machine_(scanner.is_machine()),
      pushes_address_(scanner.pushes_address())
{
}

CallWalk::CallWalk(const CallScanner &scanner, const Saved &saved, const Invocations &all)
    : CallWalk(scanner)
{
    known_ = &saved;
    all_ = &all;
    base_ = saved.base;
    local_.reserve(saved.count);
}

// ---- What there is ----

CallWalk::Context &CallWalk::context_of(uint64_t number)
{
    const bool is_new = seen_.insert(number).second;
    const auto [found, is_missing] = lane_->contexts.try_emplace(number);
    Context &context = found->second;
    context.context = number;
    if (!is_new)
        return context;
    if (!known_)
    {
        if (!is_missing)
            states_.push_back(context);
        return context;
    }
    for (const CallState &state : known_->states)
        if (state.context == number)
        {
            static_cast<CallState &>(context) = state;
            context.since = state.instructions;
            changes_.push_back({0, number, state.top});
        }
    return context;
}

CallWalk::Frame *CallWalk::find_open(uint64_t number)
{
    if (!number)
        return nullptr;
    if (!is_old(number))
    {
        Frame &frame = local_[size_t(number - base_ - 1)];
        return frame.is_open ? &frame : nullptr;
    }
    if (known_)
        return nullptr;
    const auto found = old_.find(number);
    return found == old_.end() ? nullptr : &found->second;
}

CallWalk::Frame &CallWalk::load(uint64_t number)
{
    if (!is_old(number))
        return local_[size_t(number - base_ - 1)];
    const auto [found, is_new] = old_.try_emplace(number);
    if (is_new && known_)
        if (const Invocation *kept = all_->find_kept(number))
            static_cast<Invocation &>(found->second) = *kept;
    return found->second;
}

bool CallWalk::is_near(uint64_t one, uint64_t other) const
{
    return distance(one, other) <= (is_machine_ ? machine_reach : program_reach);
}

// ---- Beginning and end ----

CallWalk::Frame &CallWalk::push(Context &context, Type kind)
{
    const uint64_t parent = context.top;
    uint32_t depth = 0;
    std::optional<uint64_t> origin;
    if (Frame *const top = find_open(parent))
        top->own += context.instructions - context.since;
    if (parent)
    {
        Frame &caller = load(parent);
        depth = caller.depth + 1;
        // The first instruction that is known of a start need not be the first one
        // of its function.
        if (caller.kind != Type::start && kind != Type::handler)
            origin = caller.reached ? caller.reached : caller.target;
        ++caller.calls;
        if (is_old(parent))
            ++calls_[parent];
    }
    Frame &frame = local_.emplace_back();
    frame.number = base_ + local_.size();
    frame.parent = parent;
    frame.depth = depth;
    frame.origin = origin;
    frame.kind = kind;
    frame.lane = lane_number_;
    frame.context = context.context;
    frame.space = context.space;
    frame.instructions_before = context.instructions;
    frame.disturbances = lane_->disturbances;
    set_top(context, frame.number);
    return frame;
}

void CallWalk::set_top(Context &context, uint64_t number)
{
    context.top = number;
    context.since = context.instructions;
    if (known_)
        changes_.push_back({position_, context.context, number});
}

void CallWalk::follow_stub(Context &context, uint64_t address)
{
    // Enough for those that compute an address first.
    constexpr uint64_t most_instructions = 5;
    Frame *const top = find_open(context.top);
    if (top && top->kind == Type::call && top->first && !top->reached && !top->calls &&
        context.instructions - top->instructions_before <= most_instructions)
        top->reached = address;
}

// `last` of the frame is what it is in the end, unless the context tells it now.
void CallWalk::finish(Context &context, Frame &frame, End end)
{
    if (!known_ && frame.kind == Type::call)
        edges_.add(frame);
    const bool was_aside = end == End::left && frame.left_last;
    if (frame.first)
        frame.last = was_aside ? frame.left_last : context.source.event;
    frame.instructions =
        (was_aside ? frame.left_instructions : context.instructions) - frame.instructions_before;
    frame.end = end;
    frame.is_open = false;
    std::vector<uint64_t> *others = &context.starts;
    const auto found =
        frame.return_address ? context.open.find(*frame.return_address) : context.open.end();
    if (found != context.open.end())
        others = &found->second;
    const auto own = std::find(others->rbegin(), others->rend(), frame.number);
    if (own != others->rend())
        others->erase(own.base() - 1);
    if (found != context.open.end() && others->empty())
        context.open.erase(found);
    if (is_old(frame.number) && !known_)
    {
        kept_.push_back(frame);
        old_.erase(frame.number);
    }
}

void CallWalk::set_aside(Context &context, uint64_t last)
{
    for (Frame *frame = find_open(context.top); frame && frame->number != last;
         frame = find_open(frame->parent))
    {
        frame->left_last = context.source.event;
        frame->left_instructions = context.instructions;
    }
}

void CallWalk::finish_all(Context &context, End end)
{
    if (Frame *const top = find_open(context.top))
        top->own += context.instructions - context.since;
    std::vector<uint64_t> current;
    for (Frame *frame = find_open(context.top); frame; frame = find_open(frame->parent))
        current.push_back(frame->number);
    std::vector<uint64_t> aside = context.starts;
    for (const auto &[address, numbers] : context.open)
        aside.insert(aside.end(), numbers.begin(), numbers.end());
    for (const uint64_t number : current)
        finish(context, load(number), end);
    std::sort(aside.begin(), aside.end());
    std::sort(current.begin(), current.end());
    for (const uint64_t number : aside)
        if (!std::binary_search(current.begin(), current.end(), number))
            finish(context, load(number), End::left);
    set_top(context, 0);
    context.source = {};
    context.is_resumed = false;
}

void CallWalk::finish_all(Lane &lane, End end)
{
    for (auto &[number, context] : lane.contexts)
        finish_all(context, end);
    lane.contexts.clear();
}

void CallWalk::finish_lane(uint32_t lane)
{
    const auto found = lanes_.find(lane);
    if (found == lanes_.end())
        return;
    lane_ = &found->second;
    lane_number_ = lane;
    finish_all(*lane_, End::unfinished);
    lanes_.erase(found);
    lane_ = nullptr;
}

// ---- Where execution comes back ----

CallWalk::Frame *CallWalk::find_returned(Context &context, uint64_t address,
                                         const std::optional<uint64_t> &stack, Way way,
                                         CallEnds &ends)
{
    const auto found = context.open.find(address);
    const auto find_newest = [&](const auto &is_wanted) -> Frame *
    {
        if (found == context.open.end())
            return nullptr;
        for (auto number = found->second.rbegin(); number != found->second.rend(); ++number)
            if (Frame *const frame = find_open(*number); frame && is_wanted(*frame))
                return frame;
        return nullptr;
    };
    // Handlers end only when the context gets its state back.
    const auto can_return = [](const Frame &frame) { return frame.kind != Type::handler; };
    const auto is_exact = [&](const Frame &frame) { return stack && frame.stack == stack; };
    Frame *const top = find_open(context.top);

    if (way == Way::resume)
    {
        const auto is_handler = [](const Frame &frame) { return frame.kind != Type::call; };
        Frame *frame =
            find_newest([&](const Frame &other) { return is_handler(other) && is_exact(other); });
        for (Frame *outer = top; !frame && outer; outer = find_open(outer->parent))
            if (is_handler(*outer) && outer->return_address == address)
                frame = outer;
        // It can be one that was set aside.
        if (!frame)
            frame = find_newest(is_handler);
        // A handler can change where the context goes on.
        for (Frame *outer = top; !frame && outer; outer = find_open(outer->parent))
            if (outer->kind == Type::handler)
                frame = outer;
        return frame;
    }

    const bool fits = top && can_return(*top) && top->return_address == address;
    if (fits && is_exact(*top))
        return top;
    if (way == Way::ret && stack)
        if (Frame *const frame = find_newest([&](const Frame &other)
                                             { return can_return(other) && is_exact(other); }))
            return frame;
    if (fits)
    {
        if (stack && top->stack)
        {
            // It still has the address on the stack that it can return to.
            if (way != Way::ret && !is_over(*top, *stack, false))
                return nullptr;
            // A function can leave something on the stack of its caller. No other
            // call can have returned there.
            const bool has_moved =
                way == Way::ret && is_moved(*top->stack, *stack) && found->second.size() == 1;
            if (!has_moved)
                ends.doubt = Doubt::stack;
        }
        else if (way == Way::jump)
            ends.doubt = Doubt::jump;
        else if (way == Way::ret && find_newest(can_return) != top)
            ends.doubt = Doubt::twins;
        return top;
    }
    if (way != Way::ret)
        return nullptr;
    Frame *const frame = find_newest([&](const Frame &other)
                                     { return can_return(other) && (!stack || !other.stack); });
    if (frame && found->second.size() > 1)
        ends.doubt = Doubt::twins;
    return frame;
}

CallWalk::Frame *CallWalk::find_left(Context &context, uint64_t stack, std::vector<uint64_t> &left)
{
    constexpr size_t most_steps = 256;
    Frame *rest = find_open(context.top);
    // They have another stack, and are over if those that called them are.
    std::vector<uint64_t> others;
    bool has_used_stack = false;
    Frame *frame = rest;
    for (size_t step = 0; frame && frame->kind != Type::start && step < most_steps; ++step)
    {
        Frame *const caller = find_open(frame->parent);
        others.push_back(frame->number);
        const std::optional<uint64_t> end = end_stack(*frame);
        if (end && is_near(*end, stack))
        {
            if (!is_over(*frame, stack, has_used_stack))
                break;
            left.insert(left.end(), others.begin(), others.end());
            others.clear();
            rest = caller;
        }
        // A function must save where it returns before it calls another. A handler
        // can also interrupt one that has not used the stack.
        has_used_stack = frame->kind == Type::call ||
                         (caller && caller->stack && frame->stack &&
                          is_near(*frame->stack, *caller->stack) && *frame->stack < *caller->stack);
        frame = caller;
    }
    return rest;
}

CallEnds CallWalk::find_ends(Context &context, uint64_t address,
                             const std::optional<uint64_t> &stack, Way way)
{
    CallEnds ends;
    if (Frame *const frame = find_returned(context, address, stack, way, ends))
    {
        ends.returned = frame->number;
        const bool is_same_stack = stack && frame->stack && is_moved(*frame->stack, *stack);
        if (ends.doubt == Doubt::none && is_machine_ && !is_same_stack &&
            (!frame->is_user || frame->disturbances != lane_->disturbances))
            ends.doubt = Doubt::thread;
        if (stack && frame->stack && context.top != frame->number)
        {
            // What it called is over, too, if it had the same stack.
            Frame *inner = find_open(context.top);
            for (; inner && inner->number > frame->number; inner = find_open(inner->parent))
                if (inner->stack && is_near(*inner->stack, *frame->stack))
                    ends.left.push_back(inner->number);
            if (inner != frame)
                ends.left.clear();
        }
        ends.is_lost = frame->parent && !find_open(frame->parent);
    }
    else if (way == Way::jump || way == Way::emulated)
    {
        if (stack)
            find_left(context, *stack, ends.left);
    }
    else
    {
        // Something returned to a place from which nothing was called.
        Frame *const rest = stack ? find_left(context, *stack, ends.left) : find_open(context.top);
        // Until its first instruction, it has the stack of its caller.
        const std::optional<uint64_t> own_stack =
            !rest || rest->latest_stack ? (rest ? rest->latest_stack : std::nullopt) : rest->stack;
        const bool is_same = stack && own_stack && is_near(*own_stack, *stack);
        if (!rest)
            ends.is_lost = true;
        else if (rest->kind == Type::start)
        {
            // Its first instruction need not be the first one of the function, so
            // that the stack pointer was not higher then.
            const bool is_unknown = !stack || !rest->stack;
            const bool has_returned =
                is_same && (*stack > *rest->stack ||
                            (*stack == *rest->stack && !pushes_address_ && ends.left.empty()));
            if (is_unknown || has_returned)
                ends.returned = rest->number;
            ends.is_lost = is_unknown || !is_same || has_returned;
        }
        else if (!stack)
            ends.is_mixed = true;
        else
            ends.is_lost = !is_same;
    }
    // The first walk has saved it.
    if (known_)
        ends.is_lost = false;
    return ends;
}

// The other walk through a chunk does not know older invocations, so that it
// needs every decision that depends on them.
template <typename Find> CallEnds CallWalk::decide(const Find &find)
{
    const uint32_t number = decision_++;
    if (known_)
    {
        const Decisions &decisions = known_->decisions;
        if (next_decision_ < decisions.size() && decisions[next_decision_].first == number)
            return decisions[next_decision_++].second;
        return find();
    }
    CallEnds ends = find();
    if (ends.is_lost || ends.doubt == Doubt::twins || ends.doubt == Doubt::stack ||
        (ends.returned && is_old(ends.returned)) ||
        std::any_of(ends.left.begin(), ends.left.end(),
                    [this](uint64_t left) { return is_old(left); }))
        decisions_.push_back({number, ends});
    return ends;
}

void CallWalk::apply(Context &context, const CallEnds &ends, const std::optional<uint64_t> &event)
{
    if (ends.left.empty() && !ends.returned && !ends.is_lost)
    {
        if (Frame *const top = ends.is_mixed ? find_open(context.top) : nullptr)
            top->is_mixed = true;
        return;
    }
    if (Frame *const top = find_open(context.top))
        top->own += context.instructions - context.since;
    uint64_t rest = context.top;
    for (const uint64_t number : ends.left)
        rest = load(number).parent;
    if (ends.returned)
        rest = load(ends.returned).parent;
    if (ends.is_lost)
        rest = 0;
    if (context.top != ends.returned)
        set_aside(context, ends.returned ? ends.returned : rest);
    for (const uint64_t number : ends.left)
        finish(context, load(number), End::left);
    if (ends.returned)
    {
        Frame &frame = load(ends.returned);
        frame.next = event;
        frame.doubt = ends.doubt;
        // The context gets back what the handler had interrupted.
        if (frame.kind == Type::handler || frame.kind == Type::system)
            context.source.stack = frame.stack;
        finish(context, frame, End::returned);
    }
    set_top(context, rest);
    // They can have been set aside before.
    for (Frame *frame = find_open(rest); frame && frame->left_last;
         frame = find_open(frame->parent))
        frame->left_last.reset();
}

void CallWalk::come_to(Context &context, uint64_t address, const std::optional<uint64_t> &stack,
                       Way way, const std::optional<uint64_t> &event)
{
    apply(context, decide([&] { return find_ends(context, address, stack, way); }), event);
}

void CallWalk::leave_old(Context &context, uint64_t stack)
{
    const CallEnds ends = decide(
        [&]
        {
            CallEnds found;
            find_left(context, stack, found.left);
            return found;
        });
    apply(context, ends, std::nullopt);
}

void CallWalk::settle(Context &context, uint64_t address, const std::optional<uint64_t> &stack,
                      const std::optional<uint64_t> &event)
{
    const CallSource source = context.source;
    context.source.flow = Flow::sequential;
    if (context.is_resumed)
    {
        context.is_resumed = false;
        come_to(context, address, stack, Way::resume, event);
        // A function that the emulator carries out can have been interrupted.
        const CallEnds ends = decide(
            [&]
            {
                CallEnds found;
                const Frame *const top = find_open(context.top);
                if (top && top->kind == Type::call && !top->first && top->return_address == address)
                    found.returned = top->number;
                return found;
            });
        apply(context, ends, event);
        return;
    }
    if (!source.event || !source.is_completed)
        return;
    switch (source.flow)
    {
    case Flow::call:
    case Flow::indirect_call:
    {
        if (address != source.behind && !source.is_emulated)
            return;
        // The emulator has carried out the function, or the program only wanted to
        // have the address.
        CallEnds ends;
        if (address == source.behind)
            ends.returned = context.top;
        else
            ends.left = {context.top};
        apply(context, ends, event);
        if (address != source.behind)
            come_to(context, address, stack, Way::jump, event);
        return;
    }
    case Flow::ret:
        come_to(context, address,
                stack ? std::optional<uint64_t>(*stack - source.popped) : std::nullopt, Way::ret,
                event);
        return;
    case Flow::system:
        if (address == source.behind)
            return;
        if (!is_machine_)
        {
            come_to(context, address, stack, Way::emulated, event);
            return;
        }
        {
            Frame &frame = push(context, Type::system);
            frame.caller = source.event;
            frame.site = source.address;
            frame.return_address = source.behind;
            frame.stack = source.stack;
            context.open[source.behind].push_back(frame.number);
        }
        return;
    case Flow::indirect_jump:
    case Flow::unknown:
    {
        const uint64_t top = context.top;
        come_to(context, address, stack, Way::jump, event);
        if (source.flow == Flow::indirect_jump && context.top == top)
            follow_stub(context, address);
        return;
    }
    default:
        return;
    }
}

// ---- What happens ----

void CallWalk::arrive(Context &context, const CallMark &mark)
{
    // A process that runs another program gets another address space.
    if (!is_machine_ && context.space && mark.space && context.space != mark.space)
        finish_all(context, End::ended);
    context.space = mark.space;
    const uint64_t event = first_event_ + mark.position;
    const bool is_new_place = context.is_resumed || context.source.flow != Flow::sequential;
    settle(context, mark.address, mark.before, event);
    if (!context.top)
    {
        Frame &frame = push(context, Type::start);
        frame.stack = mark.before;
        context.starts.push_back(frame.number);
    }
    Frame *const top = find_open(context.top);
    if (!top)
        return;
    if (is_new_place || !top->first)
        top->latest_stack = mark.before;
    if (!top->first)
    {
        top->first = event;
        top->first_stack = mark.before;
        top->target = mark.address;
        // A handler can begin before the context has run anything.
        if (!top->space)
            top->space = context.space;
    }
}

void CallWalk::depart(Context &context, const CallMark &mark)
{
    ++context.instructions;
    CallSource &source = context.source;
    source.event = first_event_ + mark.position;
    source.address = mark.address;
    source.behind = mark.address + mark.size;
    source.stack = mark.after;
    source.flow = mark.flow;
    source.popped = mark.popped;
    source.is_completed = mark.is_completed;
    source.is_emulated = mark.is_emulated;
    if (!mark.is_completed || !is_call(mark.flow))
        return;
    if (mark.before)
        leave_old(context, *mark.before);
    if (Frame *const top = find_open(context.top))
        top->latest_stack = mark.before;
    position_ = mark.position + 1;
    Frame &frame = push(context, Type::call);
    frame.caller = source.event;
    frame.site = source.address;
    frame.is_indirect = mark.flow == Flow::indirect_call;
    frame.return_address = source.behind;
    frame.stack = mark.before;
    frame.is_user = mark.is_user;
    context.open[source.behind].push_back(frame.number);
}

void CallWalk::interrupt(const rxt::Event &event)
{
    const auto exception = std::get<rxt::ExceptionEvent>(*rxt::decode_system_event(event));
    Context &context = context_of(exception.context);
    const CallSource source = context.source;
    // The context was going to continue at the source, unless the last instruction
    // was the reason.
    const bool is_own =
        exception.cause == rxt::Cause::call ||
        (exception.cause == rxt::Cause::instruction && exception.source == source.address);
    if (context.is_resumed)
        settle(context, exception.source, std::nullopt, std::nullopt);
    else if (!is_own)
        settle(context, exception.source, source.stack, std::nullopt);
    Frame &frame = push(context, Type::handler);
    frame.caller = source.event;
    if (source.event)
        frame.site = source.address;
    frame.return_address = exception.source;
    frame.stack = context.source.stack;
    context.open[exception.source].push_back(frame.number);
    context.source.flow = Flow::sequential;
    context.source.stack.reset();
}

void CallWalk::handle(const rxt::Event &event)
{
    position_ = event.position;
    if (event.code == rxt::EventCode::gap || event.code == rxt::EventCode::window)
    {
        finish_all(*lane_, End::left_out);
        return;
    }
    const auto code = uint16_t(event.code);
    lane_->disturbances += code == rxt::system_code::privilege ||
                           code == rxt::system_code::translation ||
                           code == rxt::system_code::exception;
    if (!concerns_calls(event))
        return;
    if (code == rxt::system_code::exception)
    {
        interrupt(event);
        return;
    }
    const std::optional<rxt::SystemEvent> decoded = rxt::decode_system_event(event);
    if (const auto *resumed = std::get_if<rxt::ResumeEvent>(&*decoded))
        context_of(resumed->context).is_resumed = true;
    else if (const auto *thread = std::get_if<rxt::ThreadEvent>(&*decoded))
        finish_all(context_of(thread->context), End::ended);
    else if (const auto *cpu = std::get_if<rxt::CpuEvent>(&*decoded))
    {
        if (cpu->change != rxt::CpuChange::saved)
            finish_all(context_of(cpu->context), End::ended);
    }
    else if (const auto *process = std::get_if<rxt::ProcessEndEvent>(&*decoded))
        for (auto &[number, context] : lane_->contexts)
        {
            const AddressSpace::OfProcess *owner =
                context.space ? history_.spaces()[*context.space].process() : nullptr;
            if (!owner || owner->process == process->process)
                finish_all(context_of(number), End::ended);
        }
}

void CallWalk::walk(size_t segment, const CallMarks &marks)
{
    const Store::Segment &place = scanner_.store().segments()[segment];
    lane_number_ = place.lane;
    lane_ = &lanes_[place.lane];
    first_event_ = place.first;
    const std::vector<rxt::Event> &events = marks.section->chunk.events();
    auto event = events.begin();
    auto mark = marks.marks.begin();
    for (const Span &span : marks.section->spans)
    {
        Context *context = nullptr;
        uint32_t done = span.begin;
        for (; mark != marks.marks.end() && mark->position < span.end; ++mark)
        {
            for (; event != events.end() && event->position <= mark->position; ++event)
            {
                handle(*event);
                context = nullptr;
            }
            // These instructions can belong to several threads.
            if (span.context == rxt::unknown_context)
                continue;
            position_ = mark->position;
            if (!context)
                context = &context_of(span.context);
            context->instructions += mark->position - done;
            done = mark->position + 1;
            arrive(*context, *mark);
            depart(*context, *mark);
        }
    }
    for (; event != events.end(); ++event)
        handle(*event);
}

// ---- Results ----

CallWalk::Saved CallWalk::take_saved()
{
    Saved saved;
    saved.base = base_;
    saved.count = uint32_t(local_.size());
    saved.states = std::move(states_);
    saved.decisions = std::move(decisions_);
    saved.calls.assign(calls_.begin(), calls_.end());
    base_ += local_.size();
    for (Frame &frame : local_)
    {
        const bool is_kept = frame.is_open || !frame.parent;
        if (is_kept && frame.calls)
            saved.calls.push_back({frame.number, uint32_t(frame.calls)});
        if (frame.is_open)
            old_.emplace(frame.number, std::move(frame));
        else if (is_kept)
            kept_.push_back(frame);
    }
    std::sort(saved.calls.begin(), saved.calls.end());
    saved.states.shrink_to_fit();
    saved.decisions.shrink_to_fit();
    local_.clear();
    states_.clear();
    decisions_.clear();
    calls_.clear();
    seen_.clear();
    decision_ = 0;
    return saved;
}

std::vector<Invocation> CallWalk::take_invocations() { return {local_.begin(), local_.end()}; }
} // namespace chernobog::trace
