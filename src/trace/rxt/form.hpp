#pragma once
#include "page.hpp"
#include "rule.hpp"

namespace chernobog::trace::rxt
{
// How an instruction can continue.
enum class Flow : uint8_t
{
    unknown,
    sequential,
    jump,
    conditional_jump,
    indirect_jump,
    call,
    indirect_call,
    ret,
    system
};

struct AccessShape
{
    bool write = false;
    // At most 64 bytes.
    uint8_t size = 0;

    // Number of 64-bit values that the access carries.
    unsigned units() const { return (size + 7u) / 8; }
    // Bytes in one of them.
    uint8_t unit_size(unsigned unit) const
    {
        const unsigned left = size - 8 * unit;
        return uint8_t(left < 8 ? left : 8);
    }
};

enum class SlotKind : uint8_t
{
    address,
    data,
    cell
};

// What a value of a form is.
struct Slot
{
    SlotKind kind = SlotKind::address;
    // Of an access and its data.
    uint8_t access = 0, unit = 0;
    // Of a register.
    uint16_t cell = 0;
};

// The mode of an instruction when the source of a recording did not tell it.
constexpr uint8_t unknown_mode = 0xff;

// A static instruction together with the effects of some of its executions.
struct Form
{
    uint64_t address = 0;
    // Execution mode of the architecture, such as Thumb.
    uint8_t mode = 0;
    Flow flow = Flow::unknown;
    std::vector<uint8_t> bytes;
    std::vector<AccessShape> accesses;
    std::vector<uint16_t> cells;
    // One for every slot.
    std::vector<Rule> rules;

    // The values of the form in their order: for each access its address and
    // its data, then the changed cells.
    std::vector<Slot> slots() const;
};

// Appends the forms of a code page for an architecture with `cells` cells.
void decode_forms(const Page &page, size_t cells, std::vector<Form> &out);
// A code page with the forms from number `base` on. Their rules can only be
// `Op::stored` and `Op::memory`.
PageBuilder encode_forms(uint32_t lane, const std::vector<Form> &forms, size_t base);
} // namespace chernobog::trace::rxt
