#pragma once
#include "effects.hpp"
#include "history.hpp"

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
    // The recorder has looked at it, for a checkpoint or because the memory was
    // new.
    contents,
    // An instruction reads it later, or the recorder looks at it later, and
    // nothing has changed it until then.
    later_read,
    later_contents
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
    changed,
    // The recording does not tell where the machine has this page.
    no_page,
    // Something else than memory answers at this address of the machine.
    device
};

// Consecutive bytes about which the same is known.
struct MemoryPart
{
    uint64_t address = 0, size = 0;
    // Where a machine has it, if the recording tells that. Its bytes follow each
    // other there, too.
    std::optional<uint64_t> physical;
    // Empty when they are not known. `absence` then tells why.
    std::vector<uint8_t> bytes;
    Evidence evidence = Evidence::read;
    Absence absence = Absence::unseen;
    // The event that tells it, or that has changed the memory. For something
    // outside of the instructions, this is the next one of the lane. Missing when
    // there is none.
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

// Something that used or changed memory.
struct MemoryUse
{
    enum class Kind : uint8_t
    {
        // By an instruction.
        read,
        write,
        // Something else has written it: the operating system, or a device.
        change,
        // Execution was left out, so that there can be more uses.
        gap
    };
    Kind kind = Kind::read;
    // The instruction, or the next one of the lane for something that happened
    // outside of the instructions. Missing when there is none.
    std::optional<uint64_t> event;
    // The whole access, which can be larger than the wanted range. The address is
    // the one that the instruction used, and is missing when a device has written
    // to physical memory. Nothing of this is known when it is about all memory.
    std::optional<uint64_t> address, physical;
    std::optional<uint64_t> size;
    // Empty when they are not known.
    std::vector<uint8_t> bytes;
};

struct MemoryUses
{
    // In the order in which they happened.
    std::vector<MemoryUse> uses;
    // The event at which the list goes on, or before which it does when it was
    // read backwards.
    std::optional<uint64_t> next;
    // Whether the recording has everything that uses the memory, apart from what
    // was left out.
    bool is_complete = false;
};

// Which uses of memory are wanted.
struct MemoryUseOrder
{
    bool has_reads = true, has_writes = true, has_changes = true, has_gaps = true;
    // From this event on, or only before it.
    uint64_t event = 0;
    bool is_backwards = false;
    // Uses at the same event are not separated, so that there can be some more.
    size_t limit = 0;
};

// The most bytes of memory that can be restored at once. A different event can
// tell each of them, so that the answer is much larger.
constexpr uint64_t max_memory = uint64_t(1) << 16;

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
    // The same for physical addresses of a machine. Throws UnavailableError when
    // the recording does not tell about them.
    MemoryState physical_memory(uint64_t event, Moment moment, uint64_t address, uint64_t size,
                                Progress *progress = nullptr) const;
    // What used and changed the memory that the event finds in this range, in the
    // whole lane. In a machine that is the same physical memory, whatever its
    // address was then. Memory of a program is the one of its address space.
    MemoryUses memory_uses(uint64_t event, const AddressRange &range, bool is_physical,
                           const MemoryUseOrder &order, Progress *progress = nullptr) const;
    // Where the page of a virtual address of a machine is for an event. Nothing
    // when the recording does not tell.
    std::optional<rxt::Place> page(uint64_t event, uint64_t address,
                                   Progress *progress = nullptr) const;

  private:
    const Store &store_;
};
} // namespace chernobog::trace
