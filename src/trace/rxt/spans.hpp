#pragma once
#include "trace/output.hpp"
#include <array>
#include <vector>

// Bytes of memory pages.
namespace chernobog::trace::rxt
{
constexpr unsigned page_bits = 12;
constexpr size_t page_size = size_t(1) << page_bits;

// One bit for every byte of a page.
using PageBits = std::array<uint64_t, page_size / 64>;

// Adds the bytes from `begin` to before `end`.
void mark(PageBits &bits, size_t begin, size_t end);

struct ByteSpan
{
    uint16_t begin = 0;
    // After the last byte.
    uint16_t end = 0;
    bool operator==(const ByteSpan &other) const
    {
        return begin == other.begin && end == other.end;
    }
};

// The spans of the set bits. When there are many, those with the shortest
// distances are joined, so that they have other bytes, too.
std::vector<ByteSpan> list_spans(const PageBits &bits);

// Lists of spans. One without any stands for all bytes of a page.
class SpanLists
{
  public:
    struct List
    {
        const ByteSpan *first = nullptr, *last = nullptr;
        const ByteSpan *begin() const { return first; }
        const ByteSpan *end() const { return last; }
        size_t size() const { return size_t(last - first); }
        // Whether they have one of the bytes from `from` to before `to`.
        bool meets(size_t from, size_t to) const;
        // Whether they have all of the bytes.
        bool covers(const PageBits &bits) const;
    };

    size_t size() const { return ends_.size(); }
    List get(size_t list) const
    {
        const size_t begin = list ? ends_[list - 1] : 0;
        return {spans_.data() + begin, spans_.data() + ends_[list]};
    }
    void push(const std::vector<ByteSpan> &spans);
    // Bytes in memory.
    size_t weight() const;

    static SpanLists decode(Cursor &cursor, size_t lists);
    void encode(Output &out) const;

  private:
    std::vector<ByteSpan> spans_;
    // Where each list ends.
    std::vector<uint32_t> ends_;
};
} // namespace chernobog::trace::rxt
