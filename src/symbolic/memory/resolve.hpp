#pragma once
#include "symbolic/terms/terms.hpp"

namespace chernobog::symbolic
{
// The same value without stores: a byte that several stores can have written becomes a choice
// between their values, by the distance of the addresses. Only bytes of memory at the start
// are left. This is longer, and easier for Z3.
//
// Loads stay as they are when there would be too many choices.
std::vector<Term> resolve_loads(Terms &terms, const std::vector<Term> &all);
} // namespace chernobog::symbolic
