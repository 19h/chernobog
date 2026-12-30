#include "form.hpp"
#include "../progress.hpp"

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

// Positions in `forms` in ascending order of the addresses.
std::vector<uint32_t> sort_by_address(const std::vector<Form> &forms)
{
    // Looking up the address for each comparison takes much longer.
    std::vector<std::pair<uint64_t, uint32_t>> places;
    places.reserve(forms.size());
    for (const Form &form : forms)
        places.emplace_back(form.address, uint32_t(places.size()));
    std::sort(places.begin(), places.end());
    std::vector<uint32_t> positions;
    positions.reserve(places.size());
    for (const auto &place : places)
        positions.push_back(place.second);
    return positions;
}

// The last `count` elements of a vector. They can move when it grows.
template <typename T> List<T> last_of(const std::vector<T> &elements, size_t count)
{
    return {elements.data() + (elements.size() - count), count};
}
} // namespace

FormPage FormPage::decode(const Page &page, size_t cells)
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
    FormPage result;
    result.forms.reserve(size_t(forms));
    result.bytes.assign(site_bytes.bytes().begin(), site_bytes.bytes().end());
    // The last form that has changed a cell, counted from one.
    std::vector<uint64_t> changed(cells);
    uint64_t expected = 0;
    for (uint64_t number = 1; number <= forms; ++number)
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
        form.bytes = {nullptr, bytes.take(length).size};
        expected = form.address + length;
        const size_t accesses = size_t(effects.below(max_accesses + 1, "number of accesses"));
        for (size_t access = 0; access < accesses; ++access)
        {
            const uint8_t code = effects.u8();
            AccessShape shape;
            shape.write = code & write_flag;
            shape.size = code & uint8_t(~write_flag);
            if (shape.size < 1 || shape.size > 64)
                fail_invalid("size of a memory access");
            result.accesses.push_back(shape);
        }
        const size_t changes = effects.count(1);
        for (size_t change = 0; change < changes; ++change)
        {
            const auto cell = uint16_t(effects.below(cells, "register cell"));
            if (changed[cell] == number)
                fail_invalid("form that changes a cell twice");
            changed[cell] = number;
            result.cells.push_back(cell);
        }
        form.accesses = last_of(result.accesses, accesses);
        form.cells = last_of(result.cells, changes);
        size_t slots = 0;
        form.each_slot(
            [&](const Slot &slot)
            {
                result.rules.push_back(rules.next());
                check(result.rules.back(), cells + slots++, slot, form);
            });
        form.rules = {nullptr, slots};
        result.forms.push_back(form);
    }
    addresses.finish();
    shapes.finish();
    bytes.finish();
    effects.finish();
    rules.finish();

    // Now nothing moves any more.
    size_t byte = 0, access = 0, cell = 0, rule = 0;
    const auto place = [](auto &list, const auto &elements, size_t &at)
    {
        list = {elements.data() + at, list.size()};
        at += list.size();
    };
    for (Form &form : result.forms)
    {
        place(form.bytes, result.bytes, byte);
        place(form.accesses, result.accesses, access);
        place(form.cells, result.cells, cell);
        place(form.rules, result.rules, rule);
    }
    return result;
}

void AllForms::add(size_t lane, const Forms &origin, std::vector<FormPage> pages)
{
    size_t count = 0;
    for (const FormPage &page : pages)
        count += page.forms.size();
    lanes_[lane] = origin;
    if (!count)
        return;
    auto block = std::make_unique<Forms::Block>();
    block->origin = origin;
    block->pages = std::move(pages);
    lanes_[lane].block_ = block.get();
    lanes_[lane].size_ += count;
    blocks_.push_back(std::move(block));
}

void AllForms::finish()
{
    for_each_parallel(blocks_.size(),
                      [&](size_t number)
                      {
                          Forms::Block &block = *blocks_[number];
                          size_t count = 0;
                          for (const FormPage &page : block.pages)
                              count += page.forms.size();
                          block.forms.reserve(count);
                          for (FormPage &page : block.pages)
                          {
                              block.forms.insert(block.forms.end(), page.forms.begin(),
                                                 page.forms.end());
                              page.forms = {};
                          }
                          block.by_address = sort_by_address(block.forms);
                      });
}

PageBuilder encode_forms(uint32_t lane, const std::vector<NewForm> &forms, size_t base)
{
    Output count, addresses, shapes, bytes, effects, operations;
    count.varint(forms.size() - base);
    uint64_t expected = 0;
    for (size_t number = base; number < forms.size(); ++number)
    {
        const NewForm &form = forms[number];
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
