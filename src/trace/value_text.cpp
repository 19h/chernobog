#include "value_text.hpp"
#include "report_parts.hpp"
#include <cstdio>
#include <cstring>

namespace chernobog::trace
{
namespace
{
std::string float_text(const ObservedValue &value)
{
    double number = 0;
    if (value.bytes.size() == sizeof(float))
    {
        const uint32_t bits = uint32_t(value.number());
        float narrow = 0;
        std::memcpy(&narrow, &bits, sizeof narrow);
        number = double(narrow);
    }
    else
    {
        const uint64_t bits = value.number();
        std::memcpy(&number, &bits, sizeof number);
    }
    char text[40];
    std::snprintf(text, sizeof text, "%.6g", number);
    return text;
}
} // namespace

std::string hexadecimal(uint64_t number) { return *Value::address(number).get_text(); }

int64_t signed_number(const ObservedValue &value)
{
    const size_t size = value.bytes.size();
    const unsigned unused = size && size < 8 ? unsigned(64 - 8 * size) : 0;
    return int64_t(value.number() << unused) >> unused;
}

std::string signed_text(int64_t number)
{
    constexpr int64_t most = int64_t(1) << 32;
    return number > -most && number < most ? std::to_string(number) : hexadecimal(uint64_t(number));
}

std::string address_text(const ObservedValue &value, const std::optional<uint64_t> &address,
                         DatabaseReader &database)
{
    const uint64_t number = address.value_or(value.number());
    const std::string name = address ? database.name(number) : "";
    if (!name.empty())
        return name;
    return !address && value.is_relative ? "elsewhere" : hexadecimal(number);
}

std::string value_text(const ObservedValue &value, const std::optional<uint64_t> &address,
                       const NumberLook &look, DatabaseReader &database)
{
    const size_t size = value.bytes.size();
    if (size > 8 || (look.kind == NumberLook::Kind::floating && size != 4 && size != 8))
        return wide_number({value.bytes.begin(), value.bytes.end()});
    const uint64_t number = value.number();
    switch (look.kind)
    {
    case NumberLook::Kind::floating:
        return float_text(value);
    case NumberLook::Kind::address:
        return number ? address_text(value, address, database) : "0";
    case NumberLook::Kind::character:
        if (number >= ' ' && number <= '~')
            return std::to_string(number) + " '" + char(number) + '\'';
        break;
    default:
        // Its type can be wrong.
        if (address && number >> 32)
            return address_text(value, address, database);
        break;
    }
    return look.is_signed ? signed_text(signed_number(value))
           : number >> 32 ? hexadecimal(number)
                          : std::to_string(number);
}
} // namespace chernobog::trace
