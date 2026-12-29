#include "bytes.hpp"

namespace chernobog::trace
{
void fail_truncated()
{
    throw FormatError(FormatError::Kind::truncated, "the recording ends inside a field");
}

void fail_invalid(const char *what)
{
    throw FormatError(FormatError::Kind::invalid, std::string("invalid recording: ") + what);
}

void fail_unsupported(const std::string &what)
{
    throw FormatError(FormatError::Kind::unsupported, "unsupported recording: " + what);
}

uint64_t Cursor::long_varint()
{
    uint64_t value = 0;
    for (unsigned shift = 0; shift < 64; shift += 7)
    {
        const uint8_t byte = u8();
        if (shift == 63 && byte > 1)
            break;
        value |= uint64_t(byte & 0x7f) << shift;
        if (!(byte & 0x80))
            return value;
    }
    fail_invalid("integer does not fit in 64 bits");
}

std::string Cursor::text()
{
    const Bytes bytes = take(count(1));
    if (!is_utf8(bytes))
        fail_invalid("text that is not UTF-8");
    return bytes.text();
}

bool is_utf8(Bytes bytes)
{
    size_t at = 0;
    while (at < bytes.size)
    {
        const uint8_t lead = bytes[at++];
        if (lead < 0x80)
            continue;
        const unsigned follow = lead >= 0xf0 ? 3 : lead >= 0xe0 ? 2 : 1;
        if (lead < 0xc2 || lead > 0xf4 || bytes.size - at < follow)
            return false;
        // The first following byte excludes long forms, surrogates and numbers
        // above 0x10ffff.
        const uint8_t low = lead == 0xe0 ? 0xa0 : lead == 0xf0 ? 0x90 : 0x80;
        const uint8_t high = lead == 0xed ? 0x9f : lead == 0xf4 ? 0x8f : 0xbf;
        if (bytes[at] < low || bytes[at] > high)
            return false;
        for (unsigned index = 1; index < follow; ++index)
            if ((bytes[at + index] & 0xc0) != 0x80)
                return false;
        at += follow;
    }
    return true;
}
} // namespace chernobog::trace
