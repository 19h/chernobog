#pragma once
#include "chunk.hpp"
#include "spans.hpp"
#include <array>
#include <map>
#include <unordered_map>

namespace chernobog::trace::rxt
{
// Most chunks that an index page describes.
constexpr size_t index_group = 256;

// A set of chunks of one index page. They count from the first of the page.
class ChunkSet
{
  public:
    void insert(size_t chunk) { words_[chunk / 64] |= uint64_t(1) << (chunk % 64); }
    bool contains(size_t chunk) const { return words_[chunk / 64] >> (chunk % 64) & 1; }
    size_t size() const;
    // Number of chunks of the set below `chunk`.
    size_t rank(size_t chunk) const;
    bool empty() const { return words_ == decltype(words_){}; }
    // The first chunk of the set that is not below `from`.
    std::optional<size_t> next(size_t from) const;
    // The last chunk of the set below `end`.
    std::optional<size_t> previous(size_t end) const;
    ChunkSet operator|(const ChunkSet &other) const;
    ChunkSet operator&(const ChunkSet &other) const;
    bool operator==(const ChunkSet &other) const { return words_ == other.words_; }

    static ChunkSet decode(Cursor &cursor, size_t chunks);
    void encode(Output &out, size_t chunks) const;

  private:
    std::array<uint64_t, index_group / 64> words_{};
};

// Where forms, memory pages and contexts occur in consecutive chunks of a lane.
struct Index
{
    struct ChunkEntry
    {
        uint32_t instructions = 0;
        uint64_t epoch = 0;
        uint64_t window = 0;
        bool barrier = false;
        bool operator==(const ChunkEntry &other) const;
    };
    struct FormEntry
    {
        uint32_t form = 0;
        uint64_t executions = 0;
        ChunkSet chunks;
        bool operator==(const FormEntry &other) const;
    };
    struct PageEntry
    {
        uint64_t number = 0;
        ChunkSet reads, changes;
        bool operator==(const PageEntry &other) const;
    };
    struct ContextEntry
    {
        uint64_t context = 0;
        ChunkSet chunks;
        bool operator==(const ContextEntry &other) const;
    };

    // Number of the first chunk in the lane.
    uint64_t first = 0;
    std::vector<ChunkEntry> chunks;
    // All in ascending order.
    std::vector<FormEntry> forms;
    std::vector<PageEntry> pages;
    std::vector<ContextEntry> contexts;
    // Which bytes the chunks use: for each page, one list for each chunk of its
    // sets. Without any list, that is not known. `decode` leaves them out,
    // because few queries need them.
    SpanLists spans;

    // Null when the chunks do not contain it.
    const FormEntry *find_form(uint32_t form) const;
    const PageEntry *find_page(uint64_t number) const;
    const ContextEntry *find_context(uint64_t context) const;
    // Position of the first page whose number is not below `number`.
    size_t page_from(uint64_t number) const;
    // Compares everything but the spans.
    bool operator==(const Index &other) const;

    static Index decode(const Page &page);
    // The spans of the index that was read from the page.
    SpanLists decode_spans(const Page &page) const;
    PageBuilder encode(uint32_t lane) const;
};

// Tells which bytes of memory the chunks of an index can have used.
class UsedBytes
{
  public:
    // Every byte of the pages.
    UsedBytes() = default;
    // `spans` are those of the index.
    UsedBytes(const Index &index, SpanLists spans);

    // The page is given by its position in the index, and one of its sets has
    // the chunk.
    SpanLists::List get(size_t page, size_t chunk) const
    {
        if (pages_.empty())
            return {};
        const Lists &lists = pages_[page];
        return spans_.get(lists.first + lists.chunks.rank(chunk));
    }
    // Leaves those of the chunks that can have used one of the bytes from
    // `begin` to before `end`.
    ChunkSet select(size_t page, const ChunkSet &chunks, size_t begin, size_t end) const;
    // Bytes in memory.
    size_t weight() const { return pages_.capacity() * sizeof(Lists) + spans_.weight(); }

  private:
    struct Lists
    {
        ChunkSet chunks;
        size_t first = 0;
    };
    // Empty when the spans are not known.
    std::vector<Lists> pages_;
    SpanLists spans_;
};

// What an index has to know about a chunk.
struct ChunkFacts
{
    Index::ChunkEntry entry;
    std::vector<FormCount> forms;
    std::vector<MemoryPage> pages;
    // The used bytes of each page. Empty when they are not known.
    std::vector<std::vector<ByteSpan>> spans;
    std::vector<uint64_t> contexts;

    // Leaves out the spans, which a chunk does not list.
    static ChunkFacts read(const Chunk &chunk);
};

// Derives indexes from chunks.
class IndexBuilder
{
  public:
    explicit IndexBuilder(uint64_t first) : first_(first) {}
    size_t size() const { return chunks_.size(); }
    // Chunks come in their order.
    void add(const ChunkFacts &chunk);
    // Returns the index and starts the next one.
    Index finish();

  private:
    struct PageFacts : Index::PageEntry
    {
        std::vector<std::vector<ByteSpan>> spans;
    };

    uint64_t first_;
    std::vector<Index::ChunkEntry> chunks_;
    std::unordered_map<uint32_t, Index::FormEntry> forms_;
    std::unordered_map<uint64_t, PageFacts> pages_;
    // Whether the used bytes of a page are known.
    bool has_spans_ = false;
    std::map<uint64_t, Index::ContextEntry> contexts_;
};
} // namespace chernobog::trace::rxt
