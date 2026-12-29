#include "form.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
enum : uint16_t
{
    count_stream = 1,
    address_stream = 2,
    shape_stream = 3,
    byte_stream = 4,
    effect_stream = 5,
    operation_stream = 6,
    operand_stream = 7,
    constant_stream = 8
};
constexpr size_t max_instruction = 32;
constexpr size_t max_accesses = 8;
constexpr uint8_t write_flag = 0x80;

void check(const Rule &rule, size_t operands, const Slot &slot, const Form &form)
{
    if (!rule.reads_below(operands))
        fail_invalid("rule that uses a later value");
    const bool reads = slot.kind == SlotKind::data && !form.accesses[slot.access].write;
    if (rule.op == Op::memory && !reads)
        fail_invalid("memory rule outside a read");
}
} // namespace

std::vector<Slot> Form::slots() const
{
    std::vector<Slot> slots;
    for (size_t access = 0; access < accesses.size(); ++access)
    {
        Slot slot;
        slot.access = uint8_t(access);
        slots.push_back(slot);
        slot.kind = SlotKind::data;
        for (unsigned unit = 0; unit < accesses[access].units(); ++unit)
        {
            slot.unit = uint8_t(unit);
            slots.push_back(slot);
        }
    }
    for (const uint16_t cell : cells)
    {
        Slot slot;
        slot.kind = SlotKind::cell;
        slot.cell = cell;
        slots.push_back(slot);
    }
    return slots;
}

void decode_forms(const Page &page, size_t cells, std::vector<Form> &out)
{
    const Stream count_bytes = page.stream(count_stream);
    const Stream address_bytes = page.stream(address_stream);
    const Stream shape_bytes = page.stream(shape_stream);
    const Stream site_bytes = page.stream(byte_stream);
    const Stream effect_bytes = page.stream(effect_stream);
    const Stream operations = page.stream(operation_stream);
    const Stream operands = page.stream(operand_stream);
    const Stream constants = page.stream(constant_stream);

    Cursor count = count_bytes.cursor();
    const uint64_t forms = count.varint();
    count.finish();
    Cursor addresses = address_bytes.cursor();
    // Every form has at least one byte of address.
    if (forms > addresses.remaining())
        fail_truncated();
    Cursor shapes = shape_bytes.cursor();
    Cursor bytes = site_bytes.cursor();
    Cursor effects = effect_bytes.cursor();
    RuleReader rules(operations.bytes(), operands.bytes(), constants.bytes());
    uint64_t expected = 0;
    // Reserving the exact size for each page would move all forms every time.
    for (uint64_t index = 0; index < forms; ++index)
    {
        Form form;
        form.address = expected + uint64_t(addresses.signed_varint());
        const size_t length = shapes.u8();
        if (length > max_instruction)
            fail_invalid("length of an instruction");
        form.mode = shapes.u8();
        const uint8_t flow = shapes.u8();
        if (flow > uint8_t(Flow::system))
            fail_invalid("control-flow class");
        form.flow = Flow(flow);
        const Bytes content = bytes.take(length);
        form.bytes.assign(content.begin(), content.end());
        expected = form.address + length;
        form.accesses.resize(size_t(effects.below(max_accesses + 1, "number of accesses")));
        for (AccessShape &access : form.accesses)
        {
            const uint8_t code = effects.u8();
            access.write = code & write_flag;
            access.size = code & uint8_t(~write_flag);
            if (access.size < 1 || access.size > 64)
                fail_invalid("size of a memory access");
        }
        form.cells.resize(effects.count(1));
        for (uint16_t &cell : form.cells)
            cell = uint16_t(effects.below(cells, "register cell"));
        std::vector<uint16_t> sorted = form.cells;
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end())
            fail_invalid("form that changes a cell twice");
        const std::vector<Slot> slots = form.slots();
        form.rules.reserve(slots.size());
        for (size_t slot = 0; slot < slots.size(); ++slot)
        {
            form.rules.push_back(rules.next());
            check(form.rules.back(), cells + slot, slots[slot], form);
        }
        out.push_back(std::move(form));
    }
    addresses.finish();
    shapes.finish();
    bytes.finish();
    effects.finish();
    rules.finish();
}

PageBuilder encode_forms(uint32_t lane, const std::vector<Form> &forms, size_t base)
{
    Output count, addresses, shapes, bytes, effects, operations;
    count.varint(forms.size() - base);
    uint64_t expected = 0;
    for (size_t number = base; number < forms.size(); ++number)
    {
        const Form &form = forms[number];
        if (form.bytes.size() > max_instruction)
            fail_invalid("length of an instruction");
        addresses.signed_varint(int64_t(form.address - expected));
        expected = form.address + form.bytes.size();
        shapes.u8(uint8_t(form.bytes.size()));
        shapes.u8(form.mode);
        shapes.u8(uint8_t(form.flow));
        bytes.raw({form.bytes.data(), form.bytes.size()});
        effects.varint(form.accesses.size());
        for (const AccessShape &access : form.accesses)
            effects.u8(uint8_t(access.size | (access.write ? write_flag : 0)));
        effects.varint(form.cells.size());
        for (const uint16_t cell : form.cells)
            effects.varint(cell);
        // These two have no operands.
        for (const Rule &rule : form.rules)
            operations.u8(uint8_t(rule.op));
    }
    PageBuilder page(PageKind::code, lane, base);
    page.stream(count_stream, std::move(count));
    page.stream(address_stream, std::move(addresses));
    page.stream(shape_stream, std::move(shapes));
    page.stream(byte_stream, std::move(bytes));
    page.stream(effect_stream, std::move(effects));
    page.stream(operation_stream, std::move(operations));
    return page;
}
} // namespace chernobog::trace::rxt
