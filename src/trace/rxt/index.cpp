#include "index.hpp"
#include "common/simd.h"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
enum : uint16_t
{
    chunk_stream_id = 1,
    form_stream = 2,
    form_count_stream = 3,
    form_chunk_stream = 4,
    page_stream = 5,
    page_read_stream = 6,
    page_change_stream = 7,
    context_stream = 8,
    context_chunk_stream = 9,
    page_span_stream = 10
};
// Encodings of a set. Smaller codes are the length of a list.
enum : uint8_t
{
    longest_list = index_group / 8,
    bitmap,
    run,
    every_chunk
};

// Reads ascending numbers below `limit` that are stored as distances.
std::vector<uint64_t> read_numbers(const Page &page, uint16_t id, uint64_t limit)
{
    const Stream stream = page.stream(id);
    std::vector<uint64_t> numbers;
    uint64_t next = 0;
    for (Cursor cursor = stream.cursor(); !cursor.empty();)
    {
        const uint64_t distance = cursor.varint();
        if (distance >= limit || next + distance >= limit)
            fail_invalid("number in an index");
        numbers.push_back(next + distance);
        next += distance + 1;
    }
    return numbers;
}

template <typename Entry, typename Key>
const Entry *find(const std::vector<Entry> &entries, Key Entry::*member, Key key)
{
    const auto found = std::lower_bound(entries.begin(), entries.end(), key,
                                        [member](const Entry &entry, Key wanted)
                                        { return entry.*member < wanted; });
    return found != entries.end() && (*found).*member == key ? &*found : nullptr;
}

template <typename Map, typename Entry, typename Base, typename Key>
void move_sorted(Map &map, std::vector<Entry> &entries, Key Base::*member)
{
    entries.reserve(map.size());
    for (auto &entry : map)
        entries.push_back(std::move(entry.second));
    map.clear();
    std::sort(entries.begin(), entries.end(), [member](const Entry &first, const Entry &second)
              { return first.*member < second.*member; });
}
} // namespace

size_t ChunkSet::size() const
{
    size_t count = 0;
    for (const uint64_t word : words_)
        count += size_t(simd::popcount64(word));
    return count;
}

size_t ChunkSet::rank(size_t chunk) const
{
    size_t count = 0;
    for (size_t word = 0; word < chunk / 64; ++word)
        count += size_t(simd::popcount64(words_[word]));
    const uint64_t below = (uint64_t(1) << (chunk % 64)) - 1;
    return count + size_t(simd::popcount64(words_[chunk / 64] & below));
}

std::optional<size_t> ChunkSet::next(size_t from) const
{
    if (from >= index_group)
        return std::nullopt;
    size_t word = from / 64;
    uint64_t bits = words_[word] & ~uint64_t(0) << (from % 64);
    while (!bits)
    {
        if (++word == words_.size())
            return std::nullopt;
        bits = words_[word];
    }
    return word * 64 + size_t(simd::ctz64(bits));
}

std::optional<size_t> ChunkSet::previous(size_t end) const
{
    if (!end)
        return std::nullopt;
    const size_t last = std::min(end, index_group) - 1;
    size_t word = last / 64;
    uint64_t bits = words_[word] & ~uint64_t(0) >> (63 - last % 64);
    while (!bits)
    {
        if (!word)
            return std::nullopt;
        bits = words_[--word];
    }
    return word * 64 + 63 - size_t(simd::clz64(bits));
}

ChunkSet ChunkSet::operator|(const ChunkSet &other) const
{
    ChunkSet result = *this;
    for (size_t word = 0; word < words_.size(); ++word)
        result.words_[word] |= other.words_[word];
    return result;
}

ChunkSet ChunkSet::operator&(const ChunkSet &other) const
{
    ChunkSet result = *this;
    for (size_t word = 0; word < words_.size(); ++word)
        result.words_[word] &= other.words_[word];
    return result;
}

ChunkSet ChunkSet::decode(Cursor &cursor, size_t chunks)
{
    ChunkSet set;
    const uint8_t code = cursor.u8();
    if (code <= longest_list)
    {
        for (const uint8_t chunk : cursor.take(code))
            set.insert(chunk);
    }
    else if (code == bitmap)
    {
        const Bytes bytes = cursor.take((chunks + 7) / 8);
        for (size_t index = 0; index < bytes.size; ++index)
            set.words_[index / 8] |= uint64_t(bytes[index]) << (index % 8 * 8);
    }
    else if (code == run)
    {
        const size_t first = cursor.u8();
        const size_t last = first + cursor.u8();
        if (last >= chunks)
            fail_invalid("chunk in an index");
        for (size_t chunk = first; chunk <= last; ++chunk)
            set.insert(chunk);
    }
    else if (code == every_chunk)
    {
        for (size_t chunk = 0; chunk < chunks; ++chunk)
            set.insert(chunk);
    }
    else
        fail_invalid("list of chunks");
    const std::optional<size_t> last = set.previous(index_group);
    if (last && *last >= chunks)
        fail_invalid("chunk in an index");
    return set;
}

void ChunkSet::encode(Output &out, size_t chunks) const
{
    const size_t count = size(), bytes = (chunks + 7) / 8;
    const size_t first = next(0).value_or(0), end = previous(index_group).value_or(0) + 1;
    if (count && count == chunks)
        out.u8(every_chunk);
    else if (count > 1 && end - first == count)
    {
        out.u8(run);
        out.u8(uint8_t(first));
        out.u8(uint8_t(count - 1));
    }
    else if (count < bytes || !count)
    {
        out.u8(uint8_t(count));
        for (std::optional<size_t> chunk = next(0); chunk; chunk = next(*chunk + 1))
            out.u8(uint8_t(*chunk));
    }
    else
    {
        out.u8(bitmap);
        for (size_t index = 0; index < bytes; ++index)
            out.u8(uint8_t(words_[index / 8] >> (index % 8 * 8)));
    }
}

bool Index::ChunkEntry::operator==(const ChunkEntry &other) const
{
    return instructions == other.instructions && epoch == other.epoch && window == other.window &&
           barrier == other.barrier;
}

bool Index::FormEntry::operator==(const FormEntry &other) const
{
    return form == other.form && executions == other.executions && chunks == other.chunks;
}

bool Index::PageEntry::operator==(const PageEntry &other) const
{
    return number == other.number && reads == other.reads && changes == other.changes;
}

bool Index::ContextEntry::operator==(const ContextEntry &other) const
{
    return context == other.context && chunks == other.chunks;
}

bool Index::operator==(const Index &other) const
{
    return first == other.first && chunks == other.chunks && forms == other.forms &&
           pages == other.pages && contexts == other.contexts;
}

const Index::FormEntry *Index::find_form(uint32_t form) const
{
    return find(forms, &FormEntry::form, form);
}

const Index::PageEntry *Index::find_page(uint64_t number) const
{
    return find(pages, &PageEntry::number, number);
}

const Index::ContextEntry *Index::find_context(uint64_t context) const
{
    return find(contexts, &ContextEntry::context, context);
}

size_t Index::page_from(uint64_t number) const
{
    const auto found = std::lower_bound(pages.begin(), pages.end(), number,
                                        [](const PageEntry &entry, uint64_t wanted)
                                        { return entry.number < wanted; });
    return size_t(found - pages.begin());
}

Index Index::decode(const Page &page)
{
    Index index;
    index.first = page.header().base;
    const Stream chunk_bytes = page.stream(chunk_stream_id);
    ChunkEntry entry;
    for (Cursor cursor = chunk_bytes.cursor(); !cursor.empty();)
    {
        entry.instructions = uint32_t(cursor.below(uint64_t(1) << 32, "number of instructions"));
        entry.epoch += uint64_t(cursor.signed_varint());
        entry.window += uint64_t(cursor.signed_varint());
        entry.barrier = cursor.below(2, "barrier") != 0;
        index.chunks.push_back(entry);
    }
    const size_t count = index.chunks.size();
    if (count > index_group)
        fail_invalid("index of too many chunks");

    const Stream executions = page.stream(form_count_stream);
    const Stream form_chunks = page.stream(form_chunk_stream);
    Cursor counts = executions.cursor(), sets = form_chunks.cursor();
    for (const uint64_t form : read_numbers(page, form_stream, uint64_t(1) << 32))
    {
        const uint64_t total = counts.varint();
        index.forms.push_back({uint32_t(form), total, ChunkSet::decode(sets, count)});
    }
    counts.finish();
    sets.finish();

    const Stream read_bytes = page.stream(page_read_stream);
    const Stream change_bytes = page.stream(page_change_stream);
    Cursor reads = read_bytes.cursor(), changes = change_bytes.cursor();
    for (const uint64_t number : read_numbers(page, page_stream, uint64_t(1) << 52))
    {
        const ChunkSet read = ChunkSet::decode(reads, count);
        index.pages.push_back({number, read, ChunkSet::decode(changes, count)});
    }
    reads.finish();
    changes.finish();

    const Stream context_bytes = page.stream(context_chunk_stream);
    Cursor contexts = context_bytes.cursor();
    for (const uint64_t context : read_numbers(page, context_stream, context_limit))
        index.contexts.push_back({context, ChunkSet::decode(contexts, count)});
    contexts.finish();
    return index;
}

SpanLists Index::decode_spans(const Page &page) const
{
    const Stream bytes = page.stream(page_span_stream);
    Cursor cursor = bytes.cursor();
    // The first recorders did not write them.
    if (cursor.empty())
        return {};
    size_t lists = 0;
    for (const PageEntry &entry : pages)
        lists += (entry.reads | entry.changes).size();
    SpanLists result = SpanLists::decode(cursor, lists);
    cursor.finish();
    return result;
}

PageBuilder Index::encode(uint32_t lane) const
{
    PageBuilder page(PageKind::index, lane, first);
    const size_t count = chunks.size();
    Output entries;
    ChunkEntry previous;
    for (const ChunkEntry &entry : chunks)
    {
        entries.varint(entry.instructions);
        entries.signed_varint(int64_t(entry.epoch - previous.epoch));
        entries.signed_varint(int64_t(entry.window - previous.window));
        entries.u8(entry.barrier);
        previous = entry;
    }
    page.stream(chunk_stream_id, std::move(entries));

    Output form_numbers, executions, form_chunks;
    uint64_t next = 0;
    for (const FormEntry &entry : forms)
    {
        form_numbers.varint(entry.form - next);
        next = uint64_t(entry.form) + 1;
        executions.varint(entry.executions);
        entry.chunks.encode(form_chunks, count);
    }
    page.stream(form_stream, std::move(form_numbers));
    page.stream(form_count_stream, std::move(executions));
    page.stream(form_chunk_stream, std::move(form_chunks));

    Output page_numbers, reads, changes;
    next = 0;
    for (const PageEntry &entry : pages)
    {
        page_numbers.varint(entry.number - next);
        next = entry.number + 1;
        entry.reads.encode(reads, count);
        entry.changes.encode(changes, count);
    }
    page.stream(page_stream, std::move(page_numbers));
    page.stream(page_read_stream, std::move(reads));
    page.stream(page_change_stream, std::move(changes));
    Output lists;
    spans.encode(lists);
    page.stream(page_span_stream, std::move(lists));

    Output context_numbers, context_chunks;
    next = 0;
    for (const ContextEntry &entry : contexts)
    {
        context_numbers.varint(entry.context - next);
        next = entry.context + 1;
        entry.chunks.encode(context_chunks, count);
    }
    page.stream(context_stream, std::move(context_numbers));
    page.stream(context_chunk_stream, std::move(context_chunks));
    return page;
}

UsedBytes::UsedBytes(const Index &index, SpanLists spans) : spans_(std::move(spans))
{
    if (!spans_.size())
        return;
    pages_.reserve(index.pages.size());
    size_t first = 0;
    for (const Index::PageEntry &entry : index.pages)
    {
        const ChunkSet chunks = entry.reads | entry.changes;
        pages_.push_back({chunks, first});
        first += chunks.size();
    }
}

ChunkSet UsedBytes::select(size_t page, const ChunkSet &chunks, size_t begin, size_t end) const
{
    if (pages_.empty() || (!begin && end == page_size))
        return chunks;
    ChunkSet selected;
    for (std::optional<size_t> chunk = chunks.next(0); chunk; chunk = chunks.next(*chunk + 1))
        if (get(page, *chunk).meets(begin, end))
            selected.insert(*chunk);
    return selected;
}

ChunkFacts ChunkFacts::read(const Chunk &chunk)
{
    ChunkFacts facts;
    facts.entry = {chunk.instructions(), chunk.epoch(), chunk.window(), chunk.barrier()};
    facts.forms = chunk.form_counts();
    facts.pages = chunk.memory_pages();
    for (const ContextRegisters &context : chunk.contexts())
        facts.contexts.push_back(context.context);
    return facts;
}

void IndexBuilder::add(const ChunkFacts &chunk)
{
    const size_t at = chunks_.size();
    for (const FormCount &count : chunk.forms)
    {
        Index::FormEntry &entry = forms_[count.form];
        entry.form = count.form;
        entry.executions += count.executions;
        entry.chunks.insert(at);
    }
    has_spans_ |= !chunk.spans.empty();
    for (size_t number = 0; number < chunk.pages.size(); ++number)
    {
        const MemoryPage &page = chunk.pages[number];
        PageFacts &entry = pages_[page.number];
        entry.number = page.number;
        if (page.uses & MemoryPage::read)
            entry.reads.insert(at);
        if (page.uses & MemoryPage::changed)
            entry.changes.insert(at);
        if (page.uses)
            entry.spans.push_back(chunk.spans.empty() ? std::vector<ByteSpan>()
                                                      : chunk.spans[number]);
    }
    for (const uint64_t context : chunk.contexts)
    {
        Index::ContextEntry &entry = contexts_[context];
        entry.context = context;
        entry.chunks.insert(at);
    }
    chunks_.push_back(chunk.entry);
}

Index IndexBuilder::finish()
{
    Index index;
    index.first = first_;
    first_ += chunks_.size();
    index.chunks.swap(chunks_);
    move_sorted(forms_, index.forms, &Index::FormEntry::form);
    std::vector<PageFacts> pages;
    move_sorted(pages_, pages, &PageFacts::number);
    index.pages.assign(pages.begin(), pages.end());
    if (has_spans_)
        for (const PageFacts &page : pages)
            for (const std::vector<ByteSpan> &spans : page.spans)
                index.spans.push(spans);
    has_spans_ = false;
    move_sorted(contexts_, index.contexts, &Index::ContextEntry::context);
    return index;
}
} // namespace chernobog::trace::rxt
