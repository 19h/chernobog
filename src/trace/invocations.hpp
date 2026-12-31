#pragma once
#include "progress.hpp"
#include "query.hpp"
#include "store.hpp"
#include <tuple>
#include <unordered_map>

namespace chernobog::trace
{
// A function or handler while a thread or a CPU was in it: from the call until
// execution came back behind it.
struct Invocation
{
    enum class Kind : uint8_t
    {
        // The recording does not have the call. The context began there, or came
        // back to it from something that it had called earlier.
        start,
        call,
        // An instruction of a machine has called its system without an exception.
        system,
        // The context was interrupted, by a signal for example.
        handler
    };
    enum class End : uint8_t
    {
        returned,
        // Execution went on elsewhere and never came back, as after `longjmp`.
        left,
        // Execution was left out before it came back.
        left_out,
        // The thread or process ended, or the process ran another program.
        ended,
        // The recording ended.
        unfinished
    };
    // Why the end is not certain.
    enum class Doubt : uint8_t
    {
        none,
        // Execution came back with a jump, or in another way that is not a return.
        jump,
        // It came back to the right address with another stack pointer.
        stack,
        // Another call of the same place had not returned either, and nothing
        // tells them apart.
        twins,
        // The CPU can have run other threads of its system in between.
        thread
    };

    // From 1 on, in the order in which they began in their lane. The same
    // recording always has the same numbers.
    uint64_t number = 0;
    // That of the caller, or zero when it is not known.
    uint64_t parent = 0;
    // Number of callers that are known.
    uint32_t depth = 0;
    Kind kind = Kind::start;
    End end = End::unfinished;
    Doubt doubt = Doubt::none;
    // Something returned to a place in it from which nothing was called. What it
    // seems to have done can thus belong to others.
    bool is_mixed = false;
    // Position in `rxt::Recording::lanes`.
    uint32_t lane = 0;
    uint64_t context = 0;
    // Position in `History::spaces` of the address space in which it began.
    std::optional<uint32_t> space;
    // The instruction that called it, or the last one of the context before a
    // handler. Its address.
    std::optional<uint64_t> caller, site;
    // Whether that instruction computes the target of the call.
    bool is_indirect = false;
    // Where the caller began, or what it had reached with its first jump. Missing
    // when the recording does not have the beginning, and for handlers.
    std::optional<uint64_t> origin;
    // Its first instruction. They are missing when it has none, for example because
    // the emulator carried out a function itself.
    std::optional<uint64_t> first, target;
    // Where a call went on with a jump whose target the program computes, when that
    // was one of its first instructions and before it called anything. An import
    // stub thus shows its function.
    std::optional<uint64_t> reached;
    // The last instruction of the context before it was over.
    std::optional<uint64_t> last;
    // Where execution came back.
    std::optional<uint64_t> next;
    // The address behind the call, and the stack pointer from before it.
    std::optional<uint64_t> return_address, stack;
    // Instructions of the context until it was over, and those outside of what it
    // called.
    uint64_t instructions = 0, own = 0;
    // How many have it as their caller.
    uint64_t calls = 0;

    bool is_certain() const { return doubt == Doubt::none; }
};
const char *name_of(Invocation::Kind kind);
const char *name_of(Invocation::End end);
// For people.
const char *describe(Invocation::Doubt doubt);

// Calls of one address by one instruction.
struct CallEdge
{
    // Position in `History::spaces` for the instruction.
    std::optional<uint32_t> space;
    // As in `Invocation`.
    std::optional<uint64_t> origin;
    uint64_t site = 0;
    std::optional<uint64_t> target, reached;
    bool is_indirect = false;
    uint64_t count = 0;
    // The first and the last of these calls.
    uint64_t first = 0, last = 0;
};
// Counts calls, in any order.
class CallCounter
{
  public:
    void add(const Invocation &call);
    // In ascending order of their members.
    std::vector<CallEdge> take();

  private:
    using Key = std::tuple<std::optional<uint32_t>, std::optional<uint64_t>, uint64_t,
                           std::optional<uint64_t>, std::optional<uint64_t>>;
    struct Hash
    {
        size_t operator()(const Key &key) const;
    };
    std::unordered_map<Key, CallEdge, Hash> edges_;
};

class CallWalk;
struct CallMarks;
class CallScanner;

// All invocations of a recording. They follow from the addresses to which
// execution came back, and from the stack pointer where the recording has it.
// Without it, an invocation that was left in another way than by a return can
// seem to go on, and take the return of another one of the same place.
//
// Only those that go on in other chunks are kept. The others are found again when
// they are wanted. All functions can be called from several threads.
class Invocations
{
  public:
    // Reads every chunk. The store must outlive this. Throws UnavailableError when
    // the recording does not tell which instructions follow each other, Cancelled
    // and FormatError.
    explicit Invocations(const Store &store, Progress *progress = nullptr);
    ~Invocations();
    Invocations(const Invocations &) = delete;
    Invocations &operator=(const Invocations &) = delete;

    uint64_t size() const { return size_; }
    // The number must exist.
    Invocation get(uint64_t number) const;
    // The innermost one in which an event ran. Zero when the recording does not tell
    // its context.
    uint64_t at(uint64_t event) const { return stretch(event).number; }
    // The same with an event to which the context stays in it. This looks only at the
    // chunk of the event.
    struct Stretch
    {
        uint64_t number = 0;
        // Not included.
        uint64_t end = 0;
    };
    Stretch stretch(uint64_t event) const;
    // The one that a call instruction began. Nothing when the event is no completed
    // call.
    std::optional<uint64_t> begun_by(uint64_t event) const;
    // The one that returned with an instruction.
    std::optional<uint64_t> ended_by(uint64_t event) const;
    // Like `next`, but also when a handler ran before the caller could go on.
    std::optional<uint64_t> came_back_at(const Invocation &invocation) const;

    // What an invocation called, in this order.
    std::vector<Invocation> called_by(uint64_t number, uint64_t skip, size_t limit,
                                      Progress *progress = nullptr) const;
    // Those without a known caller. All are wanted when lane or context are
    // missing.
    std::vector<Invocation> without_caller(std::optional<uint32_t> lane,
                                           std::optional<uint64_t> context) const;

    // In ascending order of their members.
    const std::vector<CallEdge> &edges() const { return edges_; }
    // Only for calls of these events, where addresses, images and spaces are not
    // compared. This reads all chunks that can have some.
    std::vector<CallEdge> edges(const Filter &filter, Progress *progress = nullptr) const;
    // Calls `take` for each chunk with the invocations that these events began: a call
    // itself, and otherwise the first instruction. In a filter, the same is ignored as
    // for `edges`. Several threads do this, in any order.
    void visit(const Filter &filter,
               const std::function<void(const std::vector<const Invocation *> &)> &take,
               Progress *progress = nullptr) const;

  private:
    friend class CallWalk;
    struct Segment;
    struct Expansion;

    static constexpr size_t most_expansions = 24;

    std::shared_ptr<const Expansion> expand(size_t segment) const;
    // Without remembering it.
    std::shared_ptr<const Expansion> walk_again(size_t segment) const;
    size_t segment_with(uint64_t number) const;
    // Null when it is not kept.
    const Invocation *find_kept(uint64_t number) const;

    const Store &store_;
    std::unique_ptr<const CallScanner> scanner_;
    uint64_t size_ = 0;
    std::vector<Segment> segments_;
    // In ascending order of their numbers. Those without a caller are here, too.
    std::vector<Invocation> kept_;
    // Positions in `kept_`: those without a caller, and all by their last
    // instruction.
    std::vector<uint32_t> without_caller_, by_last_;
    std::vector<CallEdge> edges_;
    mutable std::mutex mutex_;
    // The one that was used last comes first.
    mutable std::list<std::pair<size_t, std::shared_ptr<const Expansion>>> expansions_;
};
} // namespace chernobog::trace
