#pragma once
#include "query.hpp"
#include <vector>

namespace chernobog::trace
{
// The addresses from which a decompiler made each of its statements. Tells which
// of them are copies: they have no address of their own, and share one with
// another statement that has none either. When such an address was executed,
// nobody knows which of the statements was. An instruction that only connects a
// statement with one that also has others does not make it a copy.
std::vector<bool> find_copies(const std::vector<std::vector<AddressRange>> &statements);
} // namespace chernobog::trace
