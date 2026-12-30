#pragma once
#include "rxt/system.hpp"
#include <functional>

namespace chernobog::trace
{
// What the headers of a program tell about it.
struct FileIdentity
{
    rxt::ImageFormat format = rxt::ImageFormat::unknown;
    // The same bytes as in `rxt::Module::identity`. It can be empty.
    std::vector<uint8_t> identity;
};

// Copies bytes of a program as it is in memory. The offset counts from its
// first byte. Returns whether all of them are known.
using ImageReader = std::function<bool(uint64_t offset, uint8_t *bytes, size_t size)>;

// Nothing when the program does not start with the header of a known format.
std::optional<FileIdentity> read_identity(const ImageReader &read);
} // namespace chernobog::trace
