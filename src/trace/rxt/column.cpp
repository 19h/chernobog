#include "column.hpp"
#include "common/simd.h"

namespace chernobog::trace::rxt
{
namespace
{
constexpr size_t max_contexts = 4096;

// Values that all have the same width.
struct Plain
{
    size_t width;
    Bytes bytes;
};

Plain take_plain(Cursor &cursor, size_t count)
{
    const size_t width = cursor.u8();
    if (width < 1 || width > 8)
        fail_invalid("width of a column");
    if (count > cursor.remaining() / width)
        fail_truncated();
    return {width, cursor.take(count * width)};
}

template <size_t width> void append(Bytes bytes, uint64_t *out)
{
    for (const uint8_t *at = bytes.begin(); at != bytes.end(); at += width)
        *out++ = load_little(at, width);
}

void decode_plain(Cursor &cursor, size_t count, std::vector<uint64_t> &out)
{
    const Plain plain = take_plain(cursor, count);
    const size_t start = out.size();
    out.resize(start + count);
    using Append = void (*)(Bytes, uint64_t *);
    constexpr Append of_width[] = {append<1>, append<2>, append<3>, append<4>,
                                   append<5>, append<6>, append<7>, append<8>};
    of_width[plain.width - 1](plain.bytes, out.data() + start);
}

void decode_dictionary(Cursor &cursor, size_t count, std::vector<uint64_t> &out)
{
    const size_t length = cursor.count(1);
    std::vector<uint64_t> entries(length);
    uint64_t previous = 0;
    for (uint64_t &entry : entries)
    {
        entry = previous + cursor.varint();
        if (entry < previous)
            fail_invalid("dictionary of a column");
        previous = entry;
    }
    const size_t width = length > 256 ? 2 : 1;
    if (count > cursor.remaining() / width)
        fail_truncated();
    const Bytes indices = cursor.take(count * width);
    out.reserve(out.size() + count);
    for (size_t at = 0; at < indices.size; at += width)
    {
        const size_t index = size_t(load_little(indices.data + at, width));
        if (index >= length)
            fail_invalid("index into the dictionary of a column");
        out.push_back(entries[index]);
    }
}

// Predicts the next difference from the two before it.
void decode_context(Cursor &cursor, size_t count, std::vector<uint64_t> &out)
{
    const Bytes hits = cursor.take(count / 8 + (count % 8 != 0));
    size_t predicted = 0;
    for (const uint8_t byte : hits)
        predicted += size_t(simd::popcount32(byte));
    if (predicted > count)
        fail_invalid("bits after the end of a column");
    const Plain missed = take_plain(cursor, count - predicted);
    size_t size = 1;
    while (size < count && size < max_contexts)
        size *= 2;
    std::vector<uint64_t> table(size);
    uint64_t last = 0, first = 0, second = 0;
    const uint8_t *next = missed.bytes.begin();
    out.reserve(out.size() + count);
    for (size_t index = 0; index < count; ++index)
    {
        const uint64_t mixed = first * 0x9e3779b97f4a7c15 ^ (second << 29 | second >> 35);
        uint64_t &entry = table[(mixed * 0xd6e8feb86659fd93 >> 32) & (size - 1)];
        if (!(hits[index / 8] >> (index % 8) & 1))
        {
            // A set bit after the last value takes the place of a stored one.
            if (next == missed.bytes.end())
                fail_truncated();
            const uint64_t value = load_little(next, missed.width);
            next += missed.width;
            entry = value >> 1 ^ (0 - (value & 1));
        }
        second = first;
        first = entry;
        last += entry;
        out.push_back(last);
    }
}
} // namespace

void decode_column(uint8_t codec, Bytes bytes, size_t count, std::vector<uint64_t> &out)
{
    Cursor cursor(bytes);
    switch (codec)
    {
    case 0:
        decode_plain(cursor, count, out);
        break;
    case 1:
        decode_dictionary(cursor, count, out);
        break;
    case 2:
        decode_context(cursor, count, out);
        break;
    default:
        fail_unsupported("column codec");
    }
    cursor.finish();
}
} // namespace chernobog::trace::rxt
