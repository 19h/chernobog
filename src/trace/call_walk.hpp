#pragma once
#include "call_marks.hpp"
#include "invocations.hpp"
#include <unordered_map>
#include <unordered_set>

namespace chernobog::trace
{
// The last instruction of a context, as far as the next one depends on it.
struct CallSource
{
    // Missing at the start and after a break.
    std::optional<uint64_t> event;
    uint64_t address = 0, behind = 0;
    // The stack pointer after it.
    std::optional<uint64_t> stack;
    rxt::Flow flow = rxt::Flow::sequential;
    uint16_t popped = 0;
    bool is_completed = true, is_emulated = false;
};

// What a context was doing at one point.
struct CallState
{
    uint64_t context = 0;
    // The innermost invocation, or zero.
    uint64_t top = 0;
    // That the context has executed since the last break.
    uint64_t instructions = 0;
    CallSource source;
    std::optional<uint32_t> space;
    // It gets back an earlier state with its next instruction.
    bool is_resumed = false;
};

// Which invocations are over when execution comes to an address.
struct CallEnds
{
    // They were left, the innermost one first.
    std::vector<uint64_t> left;
    uint64_t returned = 0;
    Invocation::Doubt doubt = Invocation::Doubt::none;
    // Whether the caller is not known, so that another one begins.
    bool is_lost = false;
    // Whether the innermost one goes on although something has returned.
    bool is_mixed = false;
};

// Follows the calls of all lanes, one chunk after the other. It can also follow
// those of a single chunk again. For that it needs what the first walk has saved
// about the chunk.
class CallWalk
{
  public:
    // Decisions that depend on more than the chunk, by their number in it.
    using Decisions = std::vector<std::pair<uint32_t, CallEnds>>;
    // How many invocations of the chunk have an older one as their caller, or one
    // that goes on after the chunk.
    using Calls = std::vector<std::pair<uint64_t, uint32_t>>;

    // What another walk through the chunk needs.
    struct Saved
    {
        // The number before that of the first invocation.
        uint64_t base = 0;
        uint32_t count = 0;
        // Of all contexts that occur in the chunk and were known before.
        std::vector<CallState> states;
        Decisions decisions;
        Calls calls;
    };
    // From a position on, a context is in another invocation.
    struct Change
    {
        uint32_t position = 0;
        uint64_t context = 0, number = 0;
    };

    // Walks through all chunks.
    explicit CallWalk(const CallScanner &scanner);
    // Walks through one chunk again. `all` must have what the first walk has kept.
    CallWalk(const CallScanner &scanner, const Saved &saved, const Invocations &all);

    // The chunks must come in the order of their events.
    void walk(size_t segment, const CallMarks &marks);

    // For the first walk, after each chunk: what is needed to repeat it.
    Saved take_saved();
    // After the last chunk of a lane.
    void finish_lane(uint32_t lane);
    // Those that must be kept, in any order. All are complete when all lanes are
    // finished.
    std::vector<Invocation> take_kept() { return std::move(kept_); }
    std::vector<CallEdge> take_edges() { return edges_.take(); }
    uint64_t size() const { return base_ + local_.size(); }

    // For another walk: the invocations that began in the chunk. Those that must
    // be kept are not complete.
    std::vector<Invocation> take_invocations();
    std::vector<Change> take_changes() { return std::move(changes_); }

  private:
    struct Frame : Invocation
    {
        bool is_open = true;
        // Whether its caller has the lowest privilege of a machine.
        bool is_user = false;
        // The stack pointer when execution last came to it or called something. It
        // can belong to another stack than that of the caller.
        std::optional<uint64_t> latest_stack;
        // Before its first instruction.
        std::optional<uint64_t> first_stack;
        // What the context and the lane had before.
        uint64_t instructions_before = 0, disturbances = 0;
        // When execution went on elsewhere without a return.
        std::optional<uint64_t> left_last;
        uint64_t left_instructions = 0;
    };
    struct Context : CallState
    {
        // Open ones by the address behind their call, the newest one last.
        std::unordered_map<uint64_t, std::vector<uint64_t>> open;
        std::vector<uint64_t> starts;
        // Instructions when `top` changed.
        uint64_t since = 0;
    };
    struct Lane
    {
        std::unordered_map<uint64_t, Context> contexts;
        // Events of a machine with which it can come to run another thread.
        uint64_t disturbances = 0;
    };
    // How execution comes to an address.
    enum class Way : uint8_t
    {
        jump,
        ret,
        // The emulator has carried out a function.
        emulated,
        // The context gets an earlier state back.
        resume
    };

    Context &context_of(uint64_t number);
    bool is_old(uint64_t number) const { return number <= base_; }
    // Null when there is none or when it is over. Another walk does not know older
    // ones, and `load` gets them.
    Frame *find_open(uint64_t number);
    Frame &load(uint64_t number);
    // Whether two values of the stack pointer can belong to one stack.
    bool is_near(uint64_t one, uint64_t other) const;
    // The stack pointer that shows that an invocation is over. The one that a
    // handler gives back is above that of its first instruction, and it can remove
    // an address itself.
    std::optional<uint64_t> end_stack(const Frame &frame) const
    {
        if (frame.stack || frame.kind != Invocation::Kind::handler || !frame.first_stack)
            return frame.stack;
        return *frame.first_stack + (pushes_address_ ? 9 : 1);
    }
    // Whether the stack pointer shows that an invocation is over. Without an address
    // on the stack, a function can have the same one as its caller.
    bool is_over(const Frame &frame, uint64_t stack, bool has_used_stack) const
    {
        const bool has_less =
            pushes_address_ || has_used_stack || frame.kind != Invocation::Kind::call;
        return has_less ? stack >= *end_stack(frame) : stack > *end_stack(frame);
    }

    void handle(const rxt::Event &event);
    void interrupt(const rxt::Event &event);
    void arrive(Context &context, const CallMark &mark);
    void depart(Context &context, const CallMark &mark);
    // Finds out what the last instruction of the context means when execution comes
    // to an address. The event of the instruction there can be missing.
    void settle(Context &context, uint64_t address, const std::optional<uint64_t> &stack,
                const std::optional<uint64_t> &event);
    void come_to(Context &context, uint64_t address, const std::optional<uint64_t> &stack, Way way,
                 const std::optional<uint64_t> &event);
    CallEnds find_ends(Context &context, uint64_t address, const std::optional<uint64_t> &stack,
                       Way way);
    Frame *find_returned(Context &context, uint64_t address, const std::optional<uint64_t> &stack,
                         Way way, CallEnds &ends);
    // Those that the stack pointer shows to be over. Returns the innermost one that
    // is not.
    Frame *find_left(Context &context, uint64_t stack, std::vector<uint64_t> &left);
    // The same without looking where execution goes on.
    void leave_old(Context &context, uint64_t stack);
    template <typename Find> CallEnds decide(const Find &find);
    void apply(Context &context, const CallEnds &ends, const std::optional<uint64_t> &event);

    Frame &push(Context &context, Invocation::Kind kind);
    void set_top(Context &context, uint64_t number);
    void finish(Context &context, Frame &frame, Invocation::End end);
    // Those from the innermost one on go on elsewhere, up to `last`.
    void set_aside(Context &context, uint64_t last);
    // The context does not go on.
    void finish_all(Context &context, Invocation::End end);
    void finish_all(Lane &lane, Invocation::End end);
    // The innermost one has gone on elsewhere with a jump.
    void follow_stub(Context &context, uint64_t address);

    const CallScanner &scanner_;
    const History &history_;
    const bool is_machine_, pushes_address_;
    // Null in the first walk.
    const Saved *known_ = nullptr;
    const Invocations *all_ = nullptr;
    std::unordered_map<uint32_t, Lane> lanes_;

    // Of the current chunk.
    Lane *lane_ = nullptr;
    uint32_t lane_number_ = 0, position_ = 0;
    uint64_t first_event_ = 0;
    uint64_t base_ = 0;
    std::vector<Frame> local_;
    uint32_t decision_ = 0;
    size_t next_decision_ = 0;
    std::vector<Change> changes_;
    std::vector<CallState> states_;
    std::unordered_set<uint64_t> seen_;
    Decisions decisions_;
    std::unordered_map<uint64_t, uint32_t> calls_;

    // Open ones from earlier chunks.
    std::unordered_map<uint64_t, Frame> old_;
    std::vector<Invocation> kept_;
    CallCounter edges_;
};
} // namespace chernobog::trace
