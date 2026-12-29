#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

namespace chernobog::trace
{
// Why bytes are not a recording that this reader understands.
class FormatError : public std::runtime_error
{
  public:
    enum class Kind
    {
        truncated,
        invalid,
        digest,
        unsupported
    };
    FormatError(Kind kind, const std::string &what) : std::runtime_error(what), kind_(kind) {}
    Kind kind() const noexcept { return kind_; }

  private:
    Kind kind_;
};
[[noreturn]] void fail_truncated();
[[noreturn]] void fail_invalid(const char *what);
[[noreturn]] void fail_unsupported(const std::string &what);

// Bytes that belong to someone else.
struct Bytes
{
    const uint8_t *data = nullptr;
    size_t size = 0;

    Bytes() = default;
    Bytes(const void *source, size_t length)
        : data(static_cast<const uint8_t *>(source)), size(length)
    {
    }
    const uint8_t *begin() const { return data; }
    const uint8_t *end() const { return data + size; }
    uint8_t operator[](size_t index) const { return data[index]; }
    // The caller checks the range.
    Bytes part(size_t offset, size_t length) const { return {data + offset, length}; }
    Bytes from(size_t offset) const { return {data + offset, size - offset}; }
    std::string text() const { return {reinterpret_cast<const char *>(data), size}; }
};

// The low `width` bytes of a little-endian number, at most eight.
inline uint64_t load_little(const uint8_t *source, size_t width)
{
    uint64_t value = 0;
    for (size_t index = 0; index < width; ++index)
        value |= uint64_t(source[index]) << (8 * index);
    return value;
}
inline uint64_t load_little64(const uint8_t *source) { return load_little(source, 8); }
inline void store_little64(uint8_t *target, uint64_t value)
{
    for (size_t index = 0; index < 8; ++index)
        target[index] = uint8_t(value >> (8 * index));
}

bool is_utf8(Bytes bytes);

// A position in untrusted bytes. Every read is checked and throws FormatError.
class Cursor
{
  public:
    explicit Cursor(Bytes bytes) : at_(bytes.begin()), end_(bytes.end()) {}

    bool empty() const { return at_ == end_; }
    size_t remaining() const { return size_t(end_ - at_); }
    Bytes take(size_t length)
    {
        if (length > remaining())
            fail_truncated();
        const Bytes bytes(at_, length);
        at_ += length;
        return bytes;
    }
    // A little-endian number of `width` bytes, at most eight.
    uint64_t sized(size_t width) { return load_little(take(width).data, width); }
    uint8_t u8()
    {
        if (empty())
            fail_truncated();
        return *at_++;
    }
    uint16_t u16() { return uint16_t(sized(2)); }
    uint32_t u32() { return uint32_t(sized(4)); }
    uint64_t u64() { return sized(8); }
    uint64_t varint()
    {
        if (!empty() && *at_ < 0x80)
            return *at_++;
        return long_varint();
    }
    int64_t signed_varint()
    {
        const uint64_t value = varint();
        return int64_t(value >> 1 ^ (0 - (value & 1)));
    }
    // A count whose elements take at least `element` bytes each, so a forged
    // count cannot make the reader allocate more than the input holds.
    size_t count(size_t element)
    {
        const uint64_t count = varint();
        if (count > remaining() / element)
            fail_truncated();
        return size_t(count);
    }
    // A varint that must be below `limit`.
    uint64_t below(uint64_t limit, const char *what)
    {
        const uint64_t value = varint();
        if (value >= limit)
            fail_invalid(what);
        return value;
    }
    std::string text();
    // Fails when bytes are left over.
    void finish() const
    {
        if (!empty())
            fail_invalid("trailing bytes in a stream");
    }

  private:
    uint64_t long_varint();

    const uint8_t *at_;
    const uint8_t *end_;
};
} // namespace chernobog::trace
