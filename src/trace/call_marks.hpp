#pragma once
#include "history.hpp"
#include "store.hpp"

namespace chernobog::trace
{
// An instruction that can begin or end a call, or that comes next after one.
struct CallMark
{
    uint64_t address = 0;
    // The stack pointer before and after the instruction.
    std::optional<uint64_t> before, after;
    uint32_t position = 0;
    // Position in `History::spaces`.
    std::optional<uint32_t> space;
    rxt::Flow flow = rxt::Flow::unknown;
    uint8_t size = 0;
    // What a return removes from the stack besides the address.
    uint16_t popped = 0;
    bool is_completed = true, is_emulated = false;
    // Whether it has the lowest privilege of a machine.
    bool is_user = false;
};

// What a chunk has for finding calls. Between two marks that do not follow each
// other, instructions only went on behind themselves or with direct jumps.
struct CallMarks
{
    std::shared_ptr<const Section> section;
    // In ascending order. Every span has its first and last instruction here, and
    // so have those before and after an event that concerns calls.
    std::vector<CallMark> marks;
};

// Whether an event is about the calls of a context.
bool concerns_calls(const rxt::Event &event);

class CallScanner
{
  public:
    // The store must outlive the scanner. Throws UnavailableError when the
    // recording does not tell which instructions follow each other.
    explicit CallScanner(const Store &store, Progress *progress = nullptr);

    // Can be called from several threads.
    CallMarks scan(size_t segment) const;

    const Store &store() const { return store_; }
    // Whether contexts are the CPUs of a machine. They are otherwise threads.
    bool is_machine() const { return is_machine_; }
    // Whether a call pushes the address behind it on the stack.
    bool pushes_address() const { return pushes_address_; }

  private:
    const Store &store_;
    const History &history_;
    rxt::Isa isa_;
    bool is_machine_, pushes_address_;
    // The cell of the stack pointer, when the recording has registers.
    std::optional<size_t> stack_;
};
} // namespace chernobog::trace
