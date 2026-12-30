#include "spans.hpp"
#include "common/simd.h"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
// Most spans that are listed as they are, and that remain of more. Those pages
// are used all over, such as tables.
constexpr size_t most_exact = 64, most_joined = 4;
} // namespace

void mark(PageBits &bits, size_t begin, size_t end)
{
    for (size_t word = begin / 64; 64 * word < end; ++word)
    {
        const size_t base = 64 * word;
        const size_t first = std::max(begin, base), last = std::min(end, base + 64);
        if (first < last)
            bits[word] |= ~uint64_t(0) >> (64 - (last - first)) << (first - base);
    }
}

std::vector<ByteSpan> list_spans(const PageBits &bits)
{
    std::vector<ByteSpan> spans;
    for (size_t index = 0; index < bits.size(); ++index)
        for (uint64_t word = bits[index]; word;)
        {
            const unsigned first = unsigned(simd::ctz64(word));
            const uint64_t unset = ~(word >> first);
            const unsigned length = unset ? unsigned(simd::ctz64(unset)) : 64;
            const uint16_t begin = uint16_t(64 * index + first), end = uint16_t(begin + length);
            if (!spans.empty() && spans.back().end == begin)
                spans.back().end = end;
            else
                spans.push_back({begin, end});
            if (first + length >= 64)
                break;
            word &= ~uint64_t(0) << (first + length);
        }
    if (spans.size() <= most_exact)
        return spans;
    std::vector<int> distances;
    distances.reserve(spans.size());
    for (size_t at = 1; at < spans.size(); ++at)
        distances.push_back(spans[at].begin - spans[at - 1].end);
    // The longest distances remain, which are one less than the spans.
    const auto longest_joined = distances.end() - ptrdiff_t(most_joined);
    std::nth_element(distances.begin(), longest_joined, distances.end());
    std::vector<ByteSpan> joined{spans.front()};
    for (size_t at = 1; at < spans.size(); ++at)
        if (spans[at].begin - joined.back().end <= *longest_joined)
            joined.back().end = spans[at].end;
        else
            joined.push_back(spans[at]);
    return joined;
}

bool SpanLists::List::meets(size_t from, size_t to) const
{
    return first == last || std::any_of(first, last, [&](const ByteSpan &span)
                                        { return span.begin < to && from < span.end; });
}

bool SpanLists::List::covers(const PageBits &bits) const
{
    if (first == last)
        return true;
    PageBits listed{};
    for (const ByteSpan &span : *this)
        mark(listed, span.begin, span.end);
    for (size_t word = 0; word < bits.size(); ++word)
        if (bits[word] & ~listed[word])
            return false;
    return true;
}

void SpanLists::push(const std::vector<ByteSpan> &spans)
{
    spans_.insert(spans_.end(), spans.begin(), spans.end());
    ends_.push_back(uint32_t(spans_.size()));
}

size_t SpanLists::weight() const
{
    return spans_.capacity() * sizeof(ByteSpan) + ends_.capacity() * sizeof(uint32_t);
}

SpanLists SpanLists::decode(Cursor &cursor, size_t lists)
{
    SpanLists result;
    result.ends_.reserve(lists);
    for (size_t list = 0; list < lists; ++list)
    {
        size_t last = 0;
        for (uint64_t count = cursor.below(page_size + 1, "number of spans"); count; --count)
        {
            const size_t begin = last + size_t(cursor.below(page_size, "span of a memory page"));
            last = begin + 1 + size_t(cursor.below(page_size, "span of a memory page"));
            if (last > page_size)
                fail_invalid("span of a memory page");
            result.spans_.push_back({uint16_t(begin), uint16_t(last)});
        }
        result.ends_.push_back(uint32_t(result.spans_.size()));
    }
    return result;
}

void SpanLists::encode(Output &out) const
{
    for (size_t list = 0; list < size(); ++list)
    {
        const List spans = get(list);
        out.varint(spans.size());
        unsigned last = 0;
        for (const ByteSpan &span : spans)
        {
            out.varint(span.begin - last);
            out.varint(unsigned(span.end - span.begin - 1));
            last = span.end;
        }
    }
}
} // namespace chernobog::trace::rxt
