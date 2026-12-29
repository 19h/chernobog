#include "page.hpp"
#include "zstd_decoder.h"
#include <algorithm>
#include <limits>

namespace chernobog::trace::rxt
{
namespace
{
constexpr uint8_t file_magic[8] = {0x89, 'R', 'X', 'T', '\r', '\n', 0x1a, '\n'};
constexpr uint16_t major_version = 0, minor_version = 1;
constexpr uint32_t byte_order = 0x01020304;
constexpr uint32_t page_magic = 0x50545852; // "RXTP"
constexpr uint8_t mandatory_flag = 1;
// Bytes of the page header that the digest covers.
constexpr size_t digested_header = 32;
// Bytes of an entry in the table of streams.
constexpr size_t stream_entry = 12;

// Everything after the header of the page at the start of `bytes`.
Bytes payload(Bytes bytes, const PageHeader &header)
{
    if (header.length > bytes.size - page_header_size)
        fail_truncated();
    return bytes.part(page_header_size, size_t(header.length));
}
} // namespace

std::string format_version()
{
    return std::to_string(major_version) + '.' + std::to_string(minor_version);
}

bool has_file_magic(Bytes file)
{
    return file.size >= sizeof file_magic &&
           std::equal(std::begin(file_magic), std::end(file_magic), file.begin());
}

void check_file_header(Bytes file)
{
    Cursor cursor(file);
    if (cursor.take(sizeof file_magic); !has_file_magic(file))
        fail_invalid("not a RAX recording");
    const uint16_t major = cursor.u16(), minor = cursor.u16();
    if (cursor.u32() != byte_order)
        fail_invalid("unknown byte order");
    const uint64_t mandatory = cursor.u64();
    cursor.u64();
    if (major != major_version || minor != minor_version)
        fail_unsupported("format version " + std::to_string(major) + "." + std::to_string(minor));
    if (mandatory)
        fail_unsupported("mandatory features");
}

PageHeader PageHeader::decode(Bytes bytes)
{
    Cursor cursor(bytes);
    if (cursor.u32() != page_magic)
        fail_invalid("page without its marker");
    PageHeader header;
    header.kind = cursor.u8();
    const uint8_t flags = cursor.u8();
    if ((flags & ~mandatory_flag) || cursor.u16())
        fail_invalid("reserved page bits are set");
    header.mandatory = flags & mandatory_flag;
    header.lane = cursor.u32();
    header.streams = cursor.u32();
    header.length = cursor.u64();
    header.base = cursor.u64();
    const Bytes digest = cursor.take(header.digest.size());
    std::copy(digest.begin(), digest.end(), header.digest.begin());
    if (header.length < uint64_t(header.streams) * stream_entry)
        fail_invalid("page shorter than its stream table");
    return header;
}

Page Page::parse(Bytes bytes)
{
    Page page;
    page.header_ = PageHeader::decode(bytes);
    Cursor body(payload(bytes, page.header_));
    Cursor table(body.take(size_t(page.header_.streams) * stream_entry));
    page.streams_.reserve(page.header_.streams);
    while (!table.empty())
    {
        Entry entry;
        entry.id = table.u16();
        const uint8_t packing = table.u8();
        if (packing > 1)
            fail_unsupported("stream packing");
        entry.packed = packing == 1;
        if (table.u8())
            fail_invalid("reserved stream bits are set");
        entry.unpacked = table.u32();
        entry.bytes = body.take(table.u32());
        if (entry.unpacked > max_stream || (!entry.packed && entry.unpacked != entry.bytes.size))
            fail_invalid("stream length");
        for (const Entry &other : page.streams_)
            if (other.id == entry.id)
                fail_invalid("page with two streams of one kind");
        page.streams_.push_back(entry);
    }
    body.finish();
    return page;
}

bool Page::is_intact(Bytes bytes)
{
    const PageHeader header = PageHeader::decode(bytes);
    Sha256 digest;
    digest.update(bytes.part(0, digested_header));
    digest.update(payload(bytes, header));
    return digest.finish() == header.digest;
}

Stream Page::stream(uint16_t id) const
{
    for (const Entry &entry : streams_)
    {
        if (entry.id != id)
            continue;
        if (!entry.packed)
            return Stream(entry.bytes);
        // Not make_unique: the contents need no initial value.
        std::unique_ptr<uint8_t[]> memory(new uint8_t[entry.unpacked]);
        const size_t written = chernobog_trace_unpack(memory.get(), entry.unpacked,
                                                      entry.bytes.data, entry.bytes.size);
        if (written != entry.unpacked)
            fail_invalid("damaged compressed stream");
        return Stream(std::move(memory), entry.unpacked);
    }
    return Stream();
}

std::vector<uint8_t> encode_file_header()
{
    Output header;
    header.raw({file_magic, sizeof file_magic});
    header.sized(major_version, 2);
    header.sized(minor_version, 2);
    header.sized(byte_order, 4);
    header.u64(0);
    header.u64(0);
    return header.take();
}

void PageBuilder::stream(uint16_t id, Output bytes)
{
    if (!bytes.empty())
        streams_.emplace_back(id, std::move(bytes));
}

std::vector<uint8_t> PageBuilder::seal() const
{
    Output body;
    for (const auto &[id, bytes] : streams_)
    {
        if (bytes.size() > max_stream)
            fail_unsupported("stream of this size");
        body.sized(id, 2);
        // Not packed.
        body.sized(0, 2);
        body.sized(bytes.size(), 4);
        body.sized(bytes.size(), 4);
    }
    for (const auto &entry : streams_)
        body.raw(entry.second.view());
    Output page;
    page.sized(page_magic, 4);
    page.u8(uint8_t(kind_));
    page.u8(mandatory_flag);
    page.sized(0, 2);
    page.sized(lane_, 4);
    page.sized(streams_.size(), 4);
    page.u64(body.size());
    page.u64(base_);
    Sha256 hash;
    hash.update(page.view());
    hash.update(body.view());
    const Digest digest = hash.finish();
    page.raw({digest.data(), digest.size()});
    page.raw(body.view());
    return page.take();
}
} // namespace chernobog::trace::rxt
