#pragma once
#include "trace/bytes.hpp"
#include <vector>

namespace chernobog::trace::rxt
{
// Appends the `count` values of an encoded column to `out`.
void decode_column(uint8_t codec, Bytes bytes, size_t count, std::vector<uint64_t> &out);
} // namespace chernobog::trace::rxt
