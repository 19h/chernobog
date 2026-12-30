#pragma once
#include "config.hpp"
#include "form.hpp"

namespace chernobog::trace::rxt
{
// The register cells of a context. A cell that was never recorded is unknown.
struct Registers
{
    std::vector<uint64_t> cells;
    std::vector<uint8_t> known;

    explicit Registers(size_t count = 0) : cells(count), known(count) {}
    std::optional<uint64_t> get(size_t cell) const
    {
        return known[cell] ? std::optional<uint64_t>(cells[cell]) : std::nullopt;
    }
    void set(size_t cell, uint64_t value)
    {
        cells[cell] = value;
        known[cell] = 1;
    }
    static Registers decode(Cursor &cursor, size_t count);
};

// Numbers of contexts, which are guest threads or CPUs, are below this.
constexpr uint64_t context_limit = uint64_t(1) << 63;
// Stands for contexts that the source of a recording did not tell apart, so
// that consecutive instructions need not belong together.
constexpr uint64_t unknown_context = context_limit - 1;

struct ContextRegisters
{
    uint64_t context = 0;
    Registers registers;
};

enum class EventCode : uint16_t
{
    // Another context continues.
    context_switch = 1,
    // Registers changed outside the recorded instructions.
    registers = 2,
    // Memory changed outside the recorded instructions.
    memory = 3,
    // The same, but the new contents were not observed.
    memory_unknown = 4,
    // An access that a form cannot hold.
    transfer_read = 5,
    transfer_write = 6,
    // A read that returned what the chunk already knew.
    transfer_known = 7,
    // Another recording window begins. Memory is unknown again.
    window = 8,
    outcome = 9,
    // Execution was left out. Memory is unknown again.
    gap = 10,
    // An access, or a part of one, whose contents were not observed.
    transfer_unknown_read = 11,
    transfer_unknown_write = 12,
    // Events from this code on do not influence registers and memory.
    first_optional = 64
};

// How an instruction ended when it did not simply retire.
enum class Outcome : uint8_t
{
    faulted = 1,
    // Some of the effects happened before a fault.
    partial = 2,
    // The operating-system layer carried out the instruction.
    emulated = 3,
    // The effects were undone and the instruction runs again.
    rewound = 4
};

// Something that happened before the instruction at its position. Transfers and
// outcomes describe that instruction itself; transfers come after all other
// events of the same position.
struct Event
{
    uint32_t position = 0;
    EventCode code{};
    // Context, address, number of the window, outcome, or instructions of a gap.
    uint64_t value = 0;
    // Of a range whose bytes are not stored.
    uint64_t length = 0;
    // Whether the instructions of a gap are known.
    bool counted = false;
    // Contents of memory, register changes, or the payload of an optional
    // event. They belong to the chunk.
    Bytes bytes;

    bool is_transfer() const
    {
        return code == EventCode::transfer_read || code == EventCode::transfer_write ||
               code == EventCode::transfer_known || code == EventCode::transfer_unknown_read ||
               code == EventCode::transfer_unknown_write;
    }
    bool is_write() const
    {
        return code == EventCode::transfer_write || code == EventCode::transfer_unknown_write;
    }
    // Calls `visit(cell, value)` for each change of an event of registers.
    template <typename Visit> void each_register(Visit visit) const
    {
        for (Cursor cursor(bytes); !cursor.empty();)
        {
            const uint16_t cell = uint16_t(cursor.varint());
            visit(cell, cursor.u64());
        }
    }
};

struct MemoryPage
{
    static constexpr uint8_t read = 1, changed = 2;
    // The address without its low 12 bits.
    uint64_t number = 0;
    uint8_t uses = 0;
};

struct FormCount
{
    uint32_t form = 0;
    uint32_t executions = 0;
};

// The values of a form that a chunk stores.
struct Column
{
    // Among the values of all forms of the chunk, one form after the other.
    uint32_t index = 0;
    uint8_t codec = 0;
    uint32_t values = 0;
    // Encoded bytes before the stream is packed.
    uint32_t length = 0;
    // Executions that are listed because the rule computes another value.
    uint32_t failures = 0;
};

// Consecutive instructions of a lane without their values, which `Replay`
// restores. It refers to the file.
class Chunk
{
  public:
    static Chunk parse(Page page, const Architecture &architecture);

    // First instruction of the chunk in its lane.
    uint64_t base() const { return page_.header().base; }
    uint32_t instructions() const { return instructions_; }
    // Orders chunks of different lanes.
    uint64_t epoch() const { return epoch_; }
    // Recording window at the start.
    uint64_t window() const { return window_; }
    // Memory may have changed that `memory_pages` does not list.
    bool barrier() const { return barrier_; }
    // The forms that occur, in ascending order. Positions in this list are
    // called local forms.
    const std::vector<uint32_t> &forms() const { return forms_; }
    const std::vector<Event> &events() const { return events_; }
    // The contexts that ran, the first of which runs at the start, with their
    // registers where they first ran.
    const std::vector<ContextRegisters> &contexts() const { return contexts_; }
    // The local form of every instruction.
    std::vector<uint32_t> path() const;
    // The forms that occur and how often.
    std::vector<FormCount> form_counts() const;
    std::vector<MemoryPage> memory_pages() const;
    // `forms` are all forms of the lane that precede the chunk.
    std::vector<Column> columns(const std::vector<Form> &forms) const;

  private:
    friend class Replay;
    std::vector<const Form *> local_forms(const std::vector<Form> &forms) const;
    // `without_rule` has a flag for each value of the local forms.
    std::vector<Column> read_columns(const std::vector<uint8_t> &without_rule) const;
    void read_forms(uint64_t first);
    void read_followers();
    void read_contexts(uint64_t count, size_t cells);
    void read_events(uint64_t count, size_t cells);

    Page page_;
    uint32_t instructions_ = 0;
    uint64_t epoch_ = 0, window_ = 0;
    bool barrier_ = false;
    uint32_t first_ = 0;
    std::vector<uint32_t> forms_;
    // Followers of local form `n` are those from `bounds_[n]` to
    // `bounds_[n + 1]`.
    std::vector<uint32_t> followers_, bounds_;
    Stream choices_, event_data_;
    std::vector<Event> events_;
    std::vector<ContextRegisters> contexts_;
};

namespace chunk_stream
{
enum : uint16_t
{
    meta = 1,
    contexts = 2,
    forms = 3,
    followers = 4,
    choices = 5,
    event_positions = 6,
    event_codes = 7,
    event_data = 8,
    columns = 9,
    failures = 10,
    // Addresses, contents read, contents written, and scalar, flag and vector
    // registers.
    values = 11,
    memory_pages = 17
};
constexpr size_t value_streams = 6;
} // namespace chunk_stream
} // namespace chernobog::trace::rxt
