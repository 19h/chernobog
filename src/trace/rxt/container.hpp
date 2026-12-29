#pragma once
#include <cstddef>
#include <cstdint>

// Parts of a file that both its reader and its writer need.
namespace chernobog::trace::rxt
{
constexpr size_t footer_size = 32;
constexpr uint8_t footer_magic[8] = {'R', 'X', 'T', 'D', 'O', 'N', 'E', '\n'};

namespace directory_stream
{
enum : uint16_t
{
    kinds = 1,
    lanes = 2,
    lengths = 3,
    bases = 4,
    identity = 5
};
} // namespace directory_stream

namespace lane_stream
{
enum : uint16_t
{
    fields = 1,
    // Name of a lane, or details about its end.
    text = 2
};
} // namespace lane_stream
} // namespace chernobog::trace::rxt
