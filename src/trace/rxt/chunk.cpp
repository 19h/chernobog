#include "chunk.hpp"
#include <algorithm>
#include <unordered_set>

namespace chernobog::trace::rxt
{
namespace
{
constexpr uint64_t max_instructions = uint64_t(1) << 24;
constexpr uint64_t no_form = 0xffffffff;
// Choices from this number on continue in a varint.
constexpr uint8_t long_choice = 0xff;

Event decode_event(uint64_t code, Bytes payload, size_t cells)
{
    Event event;
    event.code = EventCode(code);
    Cursor cursor(payload);
    switch (event.code)
    {
    case EventCode::context_switch:
        event.value = cursor.below(context_limit, "context");
        break;
    case EventCode::registers:
        event.bytes = payload;
        while (!cursor.empty())
        {
            cursor.below(cells, "register cell");
            cursor.u64();
        }
        break;
    case EventCode::memory:
    case EventCode::transfer_read:
    case EventCode::transfer_write:
        event.value = cursor.varint();
        event.bytes = cursor.take(cursor.remaining());
        break;
    case EventCode::memory_unknown:
    case EventCode::transfer_known:
    case EventCode::transfer_unknown_read:
    case EventCode::transfer_unknown_write:
        event.value = cursor.varint();
        event.length = cursor.varint();
        break;
    case EventCode::window:
        event.value = cursor.varint();
        break;
    case EventCode::outcome:
        event.value = cursor.u8();
        if (event.value < uint64_t(Outcome::faulted) || event.value > uint64_t(Outcome::rewound))
            fail_invalid("outcome of an instruction");
        break;
    case EventCode::gap:
        event.counted = !cursor.empty();
        if (event.counted)
            event.value = cursor.varint();
        break;
    default:
        if (code < uint64_t(EventCode::first_optional))
            fail_unsupported("event " + std::to_string(code));
        event.bytes = cursor.take(cursor.remaining());
        break;
    }
    cursor.finish();
    return event;
}
} // namespace

Registers Registers::decode(Cursor &cursor, size_t count)
{
    const Bytes bits = cursor.take(count / 8 + (count % 8 != 0));
    Registers registers(count);
    for (size_t cell = 0; cell < bits.size * 8; ++cell)
    {
        if (!(bits[cell / 8] >> (cell % 8) & 1))
            continue;
        if (cell >= count)
            fail_invalid("state of a register that does not exist");
        registers.set(cell, cursor.u64());
    }
    return registers;
}

Chunk Chunk::parse(Page page, const Architecture &architecture)
{
    if (page.header().kind != uint8_t(PageKind::chunk))
        fail_invalid("page is not a chunk");
    Chunk chunk;
    chunk.page_ = std::move(page);
    const Stream meta = chunk.page_.stream(chunk_stream::meta);
    Cursor fields = meta.cursor();
    chunk.instructions_ = uint32_t(fields.below(max_instructions, "number of instructions"));
    const uint64_t first = fields.varint();
    chunk.epoch_ = fields.varint();
    chunk.window_ = fields.varint();
    const uint64_t contexts = fields.varint();
    const uint64_t events = fields.varint();
    chunk.barrier_ = fields.below(2, "barrier") != 0;
    fields.finish();
    chunk.read_forms(first);
    chunk.read_followers();
    chunk.read_contexts(contexts, architecture.cells);
    chunk.choices_ = chunk.page_.stream(chunk_stream::choices);
    chunk.read_events(events, architecture.cells);
    return chunk;
}

void Chunk::read_forms(uint64_t first)
{
    const Stream stream = page_.stream(chunk_stream::forms);
    Cursor cursor = stream.cursor();
    forms_.resize(cursor.count(1));
    uint64_t next = 0;
    for (uint32_t &form : forms_)
    {
        const uint64_t distance = cursor.varint();
        if (distance >= no_form || next + distance >= no_form)
            fail_invalid("number of a form");
        form = uint32_t(next + distance);
        next = uint64_t(form) + 1;
    }
    cursor.finish();
    if (instructions_ && first >= forms_.size())
        fail_invalid("first form of a chunk");
    first_ = uint32_t(first);
}

void Chunk::read_followers()
{
    const Stream stream = page_.stream(chunk_stream::followers);
    Cursor cursor = stream.cursor();
    const size_t count = forms_.size();
    followers_.reserve(count);
    bounds_.reserve(count + 1);
    bounds_.push_back(0);
    for (size_t from = 0; from < count; ++from)
    {
        size_t many = cursor.count(1);
        // The path ends where the last form has no follower.
        if (!many)
            followers_.push_back(uint32_t(from + 1));
        for (; many; --many)
        {
            // An overflow gives a number that is too large.
            const uint64_t to = from + uint64_t(cursor.signed_varint());
            if (to >= count)
                fail_invalid("follower of a form");
            followers_.push_back(uint32_t(to));
        }
        bounds_.push_back(uint32_t(followers_.size()));
    }
    cursor.finish();
}

void Chunk::read_contexts(uint64_t count, size_t cells)
{
    const Stream stream = page_.stream(chunk_stream::contexts);
    Cursor cursor = stream.cursor();
    std::unordered_set<uint64_t> seen;
    for (; count; --count)
    {
        ContextRegisters entry;
        entry.context = cursor.below(context_limit, "context");
        if (!seen.insert(entry.context).second)
            fail_invalid("context that is listed twice");
        entry.registers = Registers::decode(cursor, cells);
        contexts_.push_back(std::move(entry));
    }
    cursor.finish();
    if (contexts_.empty())
        fail_invalid("chunk without registers");
}

void Chunk::read_events(uint64_t count, size_t cells)
{
    const Stream position_bytes = page_.stream(chunk_stream::event_positions);
    const Stream code_bytes = page_.stream(chunk_stream::event_codes);
    event_data_ = page_.stream(chunk_stream::event_data);
    Cursor positions = position_bytes.cursor();
    Cursor codes = code_bytes.cursor();
    Cursor data = event_data_.cursor();
    uint64_t position = 0;
    for (; count; --count)
    {
        position += positions.below(uint64_t(instructions_) + 1, "position of an event");
        if (position > instructions_)
            fail_invalid("position of an event");
        const uint64_t code = codes.below(1 << 16, "event");
        const size_t length = size_t(codes.below(max_stream + 1, "length of an event"));
        Event event = decode_event(code, data.take(length), cells);
        event.position = uint32_t(position);
        events_.push_back(event);
    }
    positions.finish();
    codes.finish();
    data.finish();
}

std::vector<uint32_t> Chunk::path() const
{
    const Bytes choices = choices_.bytes();
    std::vector<uint32_t> path(instructions_);
    if (path.empty())
    {
        if (choices.size)
            fail_invalid("choices after the end of a chunk");
        return path;
    }
    // One word for each form: its only follower, or that there is a choice.
    constexpr uint32_t choose = uint32_t(1) << 31;
    const size_t count = forms_.size();
    std::vector<uint32_t> next(count);
    for (size_t form = 0; form < count; ++form)
        next[form] = bounds_[form + 1] - bounds_[form] == 1 ? followers_[bounds_[form]] : choose;
    Cursor cursor(choices);
    uint32_t form = first_;
    path[0] = form;
    for (size_t index = 1; index < path.size(); ++index)
    {
        if (form >= count)
            fail_invalid("path beyond the last form");
        const uint32_t from = form;
        form = next[from];
        if (form == choose)
        {
            uint64_t choice = cursor.u8();
            if (choice == long_choice)
                choice += cursor.below(uint64_t(1) << 31, "choice");
            if (choice >= bounds_[from + 1] - bounds_[from])
                fail_invalid("choice without a follower");
            form = followers_[bounds_[from] + size_t(choice)];
        }
        path[index] = form;
    }
    if (!cursor.empty() || form >= count)
        fail_invalid("choices after the end of a chunk");
    return path;
}

std::vector<FormCount> Chunk::form_counts() const
{
    std::vector<FormCount> counts(forms_.size());
    for (size_t form = 0; form < counts.size(); ++form)
        counts[form].form = forms_[form];
    for (const uint32_t form : path())
        ++counts[form].executions;
    return counts;
}

std::vector<MemoryPage> Chunk::memory_pages() const
{
    const Stream stream = page_.stream(chunk_stream::memory_pages);
    std::vector<MemoryPage> pages;
    uint64_t next = 0;
    for (Cursor cursor = stream.cursor(); !cursor.empty();)
    {
        const uint64_t entry = cursor.varint();
        const uint64_t number = next + (entry >> 2);
        if (number >= uint64_t(1) << 52)
            fail_invalid("number of a memory page");
        pages.push_back({number, uint8_t(entry & 3)});
        next = number + 1;
    }
    return pages;
}

std::vector<const Form *> Chunk::local_forms(const std::vector<Form> &forms) const
{
    std::vector<const Form *> local;
    local.reserve(forms_.size());
    for (const uint32_t form : forms_)
    {
        if (form >= forms.size())
            fail_invalid("form that is not defined");
        local.push_back(&forms[form]);
    }
    return local;
}

std::vector<Column> Chunk::columns(const std::vector<Form> &forms) const
{
    std::vector<uint8_t> without_rule;
    for (const Form *form : local_forms(forms))
        for (const Rule &rule : form->rules)
            without_rule.push_back(rule.op == Op::stored);
    return read_columns(without_rule);
}

std::vector<Column> Chunk::read_columns(const std::vector<uint8_t> &without_rule) const
{
    const Stream stream = page_.stream(chunk_stream::columns);
    std::vector<Column> columns;
    uint64_t index = 0;
    for (Cursor cursor = stream.cursor(); !cursor.empty(); ++index)
    {
        index += cursor.below(uint64_t(1) << 31, "column");
        if (index >= without_rule.size())
            fail_invalid("column without a value");
        Column column;
        column.index = uint32_t(index);
        column.codec = cursor.u8();
        column.values = uint32_t(cursor.below(max_instructions, "length of a column"));
        column.length = uint32_t(cursor.below(max_stream + 1, "size of a column"));
        if (!without_rule[size_t(index)])
            column.failures =
                uint32_t(cursor.below(uint64_t(column.values) + 1, "number of failures"));
        columns.push_back(column);
    }
    return columns;
}
} // namespace chernobog::trace::rxt
