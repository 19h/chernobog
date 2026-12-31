#pragma once
#include "bytes.hpp"
#include <array>
#include <optional>
#include <vector>

namespace chernobog::trace
{
using Digest = std::array<uint8_t, 32>;

// SHA-256 as in FIPS 180-4.
class Sha256
{
  public:
    void update(Bytes bytes);
    Digest finish();

  private:
    std::array<uint32_t, 8> state_{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::array<uint8_t, 64> block_{};
    size_t filled_ = 0;
    uint64_t length_ = 0;
};

std::string to_hex(Bytes bytes);
// Reads what `to_hex` makes, also with spaces between bytes. Nothing for other text.
std::optional<std::vector<uint8_t>> from_hex(const std::string &text);
} // namespace chernobog::trace
