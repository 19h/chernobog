#pragma once
#include "effects.hpp"
#include "history.hpp"
#include <unordered_map>

// Registers and memory at a point of the execution. They are restored from what
// the instructions around it did, so everything can be unknown.
namespace chernobog::trace
{
// Which state of an event is meant. What the system does between two
// instructions belongs to the state before the second one.
enum class Moment : uint8_t
{
    before,
    after
};

struct RegisterState
{
    // The guest thread or CPU that executes the event.
    uint64_t context = 0;
    // By position in `rxt::Architecture::registers`.
    std::vector<Cells> before, after;
    // Whether the instruction has set a register, even to what it had before.
    std::vector<bool> is_set;
    // Whether the recording tells everything that changes registers. A value
    // is otherwise the last one that it has.
    bool is_certain = false;
};

// What tells the contents of memory.
enum class Evidence : uint8_t
{
    // An instruction has read or written it.
    read,
    write,
    // Something else has written it: the operating system, or a device.
    change,
    // An instruction reads it later, and nothing has changed it until then.
    later_read
};

// Why nothing tells the contents.
enum class Absence : uint8_t
{
    // Nothing in the recording is about this memory.
    unseen,
    // Execution was left out since then, or the recording does not start with
    // the program.
    left_out,
    // It was changed, and nothing tells to what.
    changed
};

// Consecutive bytes about which the same is known.
struct MemoryPart
{
    uint64_t address = 0, size = 0;
    // Empty when they are not known. `absence` then tells why.
    std::vector<uint8_t> bytes;
    Evidence evidence = Evidence::read;
    Absence absence = Absence::unseen;
    // The event that has read, written or changed the memory. For something that
    // happened outside of the instructions, this is the next one of the lane.
    // Missing when there is none.
    std::optional<uint64_t> event;
    // Whether it follows from the recording that the memory had these contents.
    // Something that the recording does not have can otherwise have changed it.
    bool is_certain = false;
};

struct MemoryState
{
    // They follow each other and cover the wanted range.
    std::vector<MemoryPart> parts;
    // What was mapped at the first address, if the recording tells that.
    std::optional<MappedMemory> mapping;
};

// The most bytes of memory that can be restored at once.
constexpr uint64_t max_memory = uint64_t(1) << 20;

// Restores states. All functions can be called from several threads. They throw
// UnavailableError when the recording has no registers or no memory accesses at
// all, FormatError when it is damaged, and Cancelled.
class StateReader
{
  public:
    // The store must outlive the reader.
    explicit StateReader(const Store &store) : store_(store) {}

    RegisterState registers(uint64_t event) const;
    // The memory of the address space in which the event runs. The size is
    // neither zero nor above `max_memory`, and the range does not wrap around.
    MemoryState memory(uint64_t event, Moment moment, uint64_t address, uint64_t size,
                       Progress *progress = nullptr) const;

  private:
    class Search;

    // The parts of memory pages that a chunk uses: the number of the page, and
    // one bit for each of its `parts_per_page` parts.
    using UsedParts = std::vector<std::pair<uint64_t, uint64_t>>;

    std::shared_ptr<const UsedParts> find_parts(size_t segment) const;
    void keep_parts(size_t segment, UsedParts parts) const;

    const Store &store_;
    // They make it unnecessary to restore a chunk again that has nothing to
    // tell. By segment.
    mutable std::mutex mutex_;
    mutable std::unordered_map<size_t, std::shared_ptr<const UsedParts>> parts_;
    mutable size_t kept_parts_ = 0;
};
} // namespace chernobog::trace
