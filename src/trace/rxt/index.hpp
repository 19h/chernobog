#pragma once
#include "chunk.hpp"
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

    // Null when the chunks do not contain it.
    const FormEntry *find_form(uint32_t form) const;
    const PageEntry *find_page(uint64_t number) const;
    const ContextEntry *find_context(uint64_t context) const;
    bool operator==(const Index &other) const;

    static Index decode(const Page &page);
    PageBuilder encode(uint32_t lane) const;
};

// What an index has to know about a chunk.
struct ChunkFacts
{
    Index::ChunkEntry entry;
    std::vector<FormCount> forms;
    std::vector<MemoryPage> pages;
    std::vector<uint64_t> contexts;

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
    uint64_t first_;
    std::vector<Index::ChunkEntry> chunks_;
    std::unordered_map<uint32_t, Index::FormEntry> forms_;
    std::unordered_map<uint64_t, Index::PageEntry> pages_;
    std::map<uint64_t, Index::ContextEntry> contexts_;
};
} // namespace chernobog::trace::rxt
