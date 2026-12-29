#pragma once
#include "bytes.hpp"
#include <vector>

namespace chernobog::trace
{
// Bytes that are being written, in the encodings that `Cursor` reads.
class Output
{
  public:
    size_t size() const { return bytes_.size(); }
    bool empty() const { return bytes_.empty(); }
    Bytes view() const { return {bytes_.data(), bytes_.size()}; }
    std::vector<uint8_t> take() { return std::move(bytes_); }
    void clear() { bytes_.clear(); }

    // The low `width` bytes of a number, least significant first.
    void sized(uint64_t value, size_t width)
    {
        for (size_t index = 0; index < width; ++index)
            bytes_.push_back(uint8_t(value >> (8 * index)));
    }
    void u8(uint8_t value) { bytes_.push_back(value); }
    void u64(uint64_t value)
    {
        bytes_.resize(bytes_.size() + 8);
        store_little64(bytes_.data() + bytes_.size() - 8, value);
    }
    void varint(uint64_t value)
    {
        for (; value > 0x7f; value >>= 7)
            bytes_.push_back(uint8_t(value | 0x80));
        bytes_.push_back(uint8_t(value));
    }
    void signed_varint(int64_t value)
    {
        varint(uint64_t(value) << 1 ^ (0 - (uint64_t(value) >> 63)));
    }
    void raw(Bytes bytes) { bytes_.insert(bytes_.end(), bytes.begin(), bytes.end()); }
    // A length and the bytes.
    void data(Bytes bytes)
    {
        varint(bytes.size);
        raw(bytes);
    }
    void text(const std::string &text) { data({text.data(), text.size()}); }

  private:
    std::vector<uint8_t> bytes_;
};
} // namespace chernobog::trace
