#pragma once
#include "values.hpp"

// Observed values as people read them.
namespace chernobog::trace
{
std::string hexadecimal(uint64_t number);
// The number that a value of at most eight bytes is when its highest bit is a sign.
int64_t signed_number(const ObservedValue &value);
// Decimal unless it is large, because larger numbers are rarely amounts.
std::string signed_text(int64_t number);

// The name of what the database has at an address, or a number. `address` is
// where the value points to in the database, if it does.
std::string address_text(const ObservedValue &value, const std::optional<uint64_t> &address,
                         DatabaseReader &database);
std::string value_text(const ObservedValue &value, const std::optional<uint64_t> &address,
                       const NumberLook &look, DatabaseReader &database);
} // namespace chernobog::trace
