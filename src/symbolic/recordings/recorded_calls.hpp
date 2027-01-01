#pragma once
#include "recorded_registers.hpp"
#include "trace/mapping.hpp"
#include <unordered_map>

// The calls of functions in a recording.
namespace chernobog::symbolic
{
// What a function did in one call, without the functions that it called.
struct RecordedRun
{
    struct Access
    {
        bool is_write = false;
        uint64_t address = 0;
        uint32_t size = 0;
        // Where its bytes are in `RecordedRun::bytes`, when they were observed.
        std::optional<size_t> bytes;
    };
    struct Change
    {
        uint32_t cell = 0;
        std::optional<uint64_t> value;
    };
    struct Instruction
    {
        uint64_t event = 0;
        // In the database.
        uint64_t address = 0;
        // Where the function that it called begins, while the program ran.
        std::optional<uint64_t> called;
        // The ends of its parts of `accesses` and `changes`. These lead to the registers that
        // the next instruction of the function finds.
        size_t accesses = 0, changes = 0;
    };
    enum class End : uint8_t
    {
        // Execution went on in the caller, or elsewhere.
        left,
        // It went on in code that was not recorded, after a jump or a return.
        unseen,
        // A call did not come back, or it is not certain where it did.
        called,
        // The recording does not tell what the function did next, or it was interrupted.
        interrupted,
        // Somebody else changed memory that the function uses.
        disturbed,
        // It is too long.
        cut
    };

    // How far the running program was away from its place in the database.
    uint64_t distance = 0;
    Cells start;
    std::vector<Instruction> instructions;
    std::vector<Access> accesses;
    std::vector<Change> changes;
    std::vector<uint8_t> bytes;
    End end = End::cut;
    // Where execution went on, after `left`, while the program ran.
    std::optional<uint64_t> next;
};
const char *name_of(RecordedRun::End end);

// What a machine instruction of the code calls.
struct InstructionCalls
{
    uint32_t count = 0;
    // Whether a function is called, and whether anything of it can change memory.
    bool has_function = false, changes_memory = false;
};
// Every instruction of the code, by its address.
std::unordered_map<uint64_t, InstructionCalls> list_instructions(const Code &code);

class RecordedCalls
{
  public:
    // Everything must outlive this. Throws UnavailableError when the recording has no registers
    // or no contents of memory, or when nothing is known about the program, and Cancelled.
    RecordedCalls(const trace::Store &store, const trace::Mapping &mapping,
                  const std::vector<const Code *> &functions, trace::Progress *progress = nullptr);

    // The events with which the calls of a function began, in ascending order. A jump from
    // another function is a call, too.
    const std::vector<uint64_t> &list(size_t function) const { return functions_[function].calls; }
    // The one in which the function executed an event, as far as the recording tells.
    std::optional<uint64_t> find(size_t function, uint64_t event) const;
    // One of them, with at most so many instructions.
    RecordedRun read(size_t function, uint64_t event, size_t most_instructions) const;

    const trace::Store &store() const { return store_; }
    const trace::Mapping &mapping() const { return mapping_; }

  private:
    struct Function
    {
        const Code *code = nullptr;
        std::unordered_map<uint64_t, InstructionCalls> instructions;
        std::vector<uint64_t> calls;
    };
    class Reader;

    void find_calls(trace::Progress *progress);
    void find_jumps(trace::Progress *progress);

    const trace::Store &store_;
    const trace::Mapping &mapping_;
    std::vector<Function> functions_;
    // By the address of the first instruction.
    std::unordered_map<uint64_t, size_t> starts_;
};
} // namespace chernobog::symbolic
