#include "identity.hpp"
#include <algorithm>
#include <cstring>

namespace chernobog::trace
{
namespace
{
// More than any of these headers has. Damaged ones can claim a lot.
constexpr uint64_t max_entries = 4096;
constexpr uint64_t max_notes = 1 << 20;

class Headers
{
  public:
    explicit Headers(const ImageReader &read) : read_(read) {}

    std::optional<std::vector<uint8_t>> bytes(uint64_t offset, size_t size) const
    {
        std::vector<uint8_t> bytes(size);
        if (offset + size < offset || (size && !read_(offset, bytes.data(), size)))
            return std::nullopt;
        return bytes;
    }
    // A little-endian number with at most eight bytes.
    std::optional<uint64_t> number(uint64_t offset, size_t size) const
    {
        const auto found = bytes(offset, size);
        if (!found)
            return std::nullopt;
        uint64_t value = 0;
        for (size_t at = size; at--;)
            value = value << 8 | (*found)[at];
        return value;
    }
    bool starts_with(uint64_t offset, const char *text, size_t size) const
    {
        const auto found = bytes(offset, size);
        return found && !std::memcmp(found->data(), text, size);
    }

  private:
    const ImageReader &read_;
};

// The build ID in a range of notes, whose parts are aligned from its start.
std::vector<uint8_t> find_build_id(const Headers &headers, uint64_t start, uint64_t size,
                                   uint64_t align)
{
    constexpr uint64_t header = 12, build_id = 3;
    const auto aligned = [align](uint64_t position)
    { return (position + align - 1) / align * align; };
    const uint64_t end = std::min(size, max_notes);
    for (uint64_t at = 0; at < end && end - at >= header;)
    {
        const auto name = headers.number(start + at, 4), length = headers.number(start + at + 4, 4),
                   type = headers.number(start + at + 8, 4);
        if (!name || !length || !type)
            break;
        const uint64_t content = aligned(at + header + *name);
        if (content > end || *length > end - content)
            break;
        if (*type == build_id && *name == 4 && headers.starts_with(start + at + header, "GNU", 4))
            return headers.bytes(start + content, size_t(*length)).value_or(std::vector<uint8_t>());
        at = aligned(content + *length);
    }
    return {};
}

std::vector<uint8_t> read_elf(const Headers &headers)
{
    constexpr uint64_t load = 1, note = 4;
    const bool is_wide = headers.number(4, 1) == uint64_t(2);
    // Only little-endian programs can be recorded.
    if (headers.number(5, 1) != uint64_t(1))
        return {};
    const auto table = headers.number(is_wide ? 32 : 28, is_wide ? 8 : 4);
    const auto entry_size = headers.number(is_wide ? 54 : 42, 2);
    const auto count = headers.number(is_wide ? 56 : 44, 2);
    if (!table || !entry_size || !count)
        return {};
    struct Segment
    {
        uint64_t type, address, size, align;
    };
    std::vector<Segment> segments;
    // The header is the first byte, so the image was linked for the address of
    // the first segment without the part of a page that comes before it.
    std::optional<uint64_t> first;
    for (uint64_t at = 0; at < std::min(*count, max_entries); ++at)
    {
        const uint64_t entry = *table + at * *entry_size;
        const size_t width = is_wide ? 8 : 4;
        const auto type = headers.number(entry, 4), offset = headers.number(entry + width, width),
                   address = headers.number(entry + 2 * width, width),
                   size = headers.number(entry + 4 * width, width),
                   align = headers.number(entry + (is_wide ? 48 : 28), width);
        if (!type || !offset || !address || !size || !align)
            return {};
        segments.push_back({*type, *address, *size, *align});
        if (*type == load && !first)
            first = *address - *offset;
    }
    for (const Segment &segment : segments)
        if (segment.type == note && first && segment.address >= *first)
        {
            std::vector<uint8_t> found = find_build_id(headers, segment.address - *first,
                                                       segment.size, segment.align == 8 ? 8 : 4);
            if (!found.empty())
                return found;
        }
    return {};
}

std::vector<uint8_t> read_mach_o(const Headers &headers, bool is_wide)
{
    constexpr uint64_t uuid = 0x1b;
    const auto count = headers.number(16, 4);
    if (!count)
        return {};
    uint64_t command = is_wide ? 32 : 28;
    for (uint64_t at = 0; at < std::min(*count, max_entries); ++at)
    {
        const auto type = headers.number(command, 4), size = headers.number(command + 4, 4);
        if (!type || !size || *size < 8)
            break;
        if (*type == uuid)
            return headers.bytes(command + 8, 16).value_or(std::vector<uint8_t>());
        command += *size;
    }
    return {};
}

std::optional<std::vector<uint8_t>> read_pe(const Headers &headers)
{
    const auto start = headers.number(60, 4);
    if (!start || !headers.starts_with(*start, "PE\0\0", 4))
        return std::nullopt;
    const uint64_t optional = *start + 24;
    const auto magic = headers.number(optional, 2);
    if (magic != uint64_t(0x10b) && magic != uint64_t(0x20b))
        return std::nullopt;
    const uint64_t directories = optional + (magic == uint64_t(0x20b) ? 108 : 92);
    constexpr uint64_t debug = 6, code_view = 2, entry_size = 28;
    const auto count = headers.number(directories, 4);
    if (count && *count > debug)
    {
        const uint64_t directory = directories + 4 + 8 * debug;
        const auto place = headers.number(directory, 4), size = headers.number(directory + 4, 4);
        for (uint64_t at = 0; place && size && at < std::min(*size / entry_size, max_entries); ++at)
        {
            const uint64_t entry = *place + at * entry_size;
            const auto content = headers.number(entry + 20, 4);
            if (headers.number(entry + 12, 4) != code_view || !content || !*content ||
                !headers.starts_with(*content, "RSDS", 4))
                continue;
            // GUID and age.
            if (auto found = headers.bytes(*content + 4, 20))
                return found;
        }
    }
    // Time stamp and size of the image.
    auto time = headers.bytes(*start + 8, 4);
    const auto size = headers.bytes(optional + 56, 4);
    if (!time || !size)
        return std::vector<uint8_t>();
    time->insert(time->end(), size->begin(), size->end());
    return time;
}
} // namespace

std::optional<FileIdentity> read_identity(const ImageReader &read)
{
    const Headers headers(read);
    if (headers.starts_with(0,
                            "\x7f"
                            "ELF",
                            4))
        return FileIdentity{rxt::ImageFormat::elf, read_elf(headers)};
    const auto magic = headers.number(0, 4);
    if (magic == uint64_t(0xfeedface) || magic == uint64_t(0xfeedfacf))
        return FileIdentity{rxt::ImageFormat::mach_o,
                            read_mach_o(headers, magic == uint64_t(0xfeedfacf))};
    if (headers.starts_with(0, "MZ", 2))
        if (auto identity = read_pe(headers))
            return FileIdentity{rxt::ImageFormat::pe, *identity};
    if (headers.starts_with(0, "dyld_v1", 7))
        return FileIdentity{rxt::ImageFormat::dyld_cache,
                            headers.bytes(0x58, 16).value_or(std::vector<uint8_t>())};
    return std::nullopt;
}
} // namespace chernobog::trace
