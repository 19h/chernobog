#pragma once
#include "allocation_calls.hpp"

namespace chernobog::trace
{
// Memory while a program had it from a function such as malloc.
struct Allocation
{
    static constexpr uint64_t unknown = AllocatorCall::unknown;

    enum class End : uint8_t
    {
        // The program still had it when the recording ended.
        none,
        released,
        // It got another size, and maybe another place.
        resized,
        // Something else was allocated there. The recording does not show how the
        // memory came back.
        replaced
    };
    // A call of one of the functions.
    struct Call
    {
        // The instruction that called it, or `unknown`.
        uint64_t event = unknown;
        // Position in `Allocations::functions`.
        uint32_t function = 0;
    };

    uint64_t address = 0;
    // Or `unknown`.
    uint64_t size = unknown;
    // The first event that finds it and the last one. The last one is the call that ends
    // it. Both can be `unknown`: when the recording does not have the allocation, and
    // when it has no end.
    uint64_t begin = unknown, last = unknown;
    // The second one is without a meaning unless it was released or resized.
    Call allocated, released;
    // Position in `rxt::Recording::lanes` of the program that had it.
    uint32_t lane = 0;
    // Position in `History::spaces`. Missing for memory that all address spaces have,
    // or when the recording does not tell.
    std::optional<uint32_t> space;
    End end = End::none;
    // Whether its address was already given back at this time. There is no allocation
    // then, or the recording does not show it.
    bool is_repeated = false;
    // Whether a process that was forked has it from its origin, where it was allocated.
    bool is_inherited = false;

    bool contains(uint64_t wanted) const
    {
        return wanted - address < (size == unknown || !size ? 1 : size);
    }
    // For events of its lane, or of all lanes that share the memory.
    bool is_there(uint64_t event) const
    {
        return !is_repeated && (begin == unknown || is_inherited || begin <= event) &&
               (last == unknown || event <= last);
    }
};
const char *name_of(Allocation::End end);

// What an address belonged to.
struct FoundAllocation
{
    Allocation allocation;
    // Whether the program still had it, or it was the last one there.
    bool is_there = false;
};

// All memory that a program got from some functions, and when it gave it back. They
// follow from the arguments and results of the calls.
class Allocations
{
  public:
    static constexpr size_t most_calls = size_t(1) << 21;

    // Throws what `find_allocator_calls` does. The store must outlive this.
    Allocations(const Store &store, std::vector<AllocatorFunction> functions,
                Progress *progress = nullptr);

    // Those that were wanted, and then those that the emulator carried out itself.
    const std::vector<AllocatorFunction> &functions() const { return functions_; }
    size_t wanted_functions() const { return wanted_; }
    std::vector<AllocatorFunction> wanted() const
    {
        return {functions_.begin(), functions_.begin() + ptrdiff_t(wanted_)};
    }
    // How often each was called, apart from calls by others of them.
    const std::vector<uint64_t> &calls() const { return calls_; }

    // In the order of the first event that is known. Memory that a process inherited is
    // here when the process itself gave it back.
    const std::vector<Allocation> &list() const { return list_; }
    // Calls whose address the recording does not tell, so that they are not in the list.
    uint64_t unplaced_calls() const { return unplaced_; }
    // Whether there were more calls than fit into memory.
    bool is_limited() const { return is_limited_; }

    // What an address was when an event ran.
    std::optional<FoundAllocation> find(uint64_t event, uint64_t address,
                                        Progress *progress = nullptr) const;
    // Everything that was there for an event.
    std::vector<Allocation> there(uint64_t event, Progress *progress = nullptr) const;

  private:
    class Linker;

    const Store &store_;
    std::vector<AllocatorFunction> functions_;
    size_t wanted_ = 0;
    std::vector<uint64_t> calls_;
    std::vector<Allocation> list_;
    uint64_t unplaced_ = 0;
    bool is_limited_ = false;
};
} // namespace chernobog::trace
