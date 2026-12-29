#pragma once
#include <cstdint>

// Products and quotients of 128 bits, also for compilers without such a type.
namespace chernobog::trace
{
#ifdef __SIZEOF_INT128__
__extension__ typedef unsigned __int128 Native128;
#endif

struct Wide
{
    uint64_t low = 0, high = 0;
};

namespace portable
{
inline Wide multiply(uint64_t x, uint64_t y)
{
    const uint64_t x0 = uint32_t(x), x1 = x >> 32, y0 = uint32_t(y), y1 = y >> 32;
    const uint64_t low = x0 * y0;
    const uint64_t first = x1 * y0 + (low >> 32);
    const uint64_t second = x0 * y1 + uint32_t(first);
    return {second << 32 | uint32_t(low), x1 * y1 + (first >> 32) + (second >> 32)};
}

// `high` must be below `divisor`.
inline Wide divide(uint64_t high, uint64_t low, uint64_t divisor)
{
    uint64_t quotient = 0;
    for (int bit = 63; bit >= 0; --bit)
    {
        const bool carry = high >> 63;
        high = high << 1 | (low >> bit & 1);
        if (carry || high >= divisor)
        {
            high -= divisor;
            quotient |= uint64_t(1) << bit;
        }
    }
    return {quotient, high};
}
} // namespace portable

inline Wide multiply(uint64_t x, uint64_t y)
{
#ifdef __SIZEOF_INT128__
    const Native128 product = Native128(x) * y;
    return {uint64_t(product), uint64_t(product >> 64)};
#else
    return portable::multiply(x, y);
#endif
}

struct Quotient
{
    // The low 64 bits of the quotient.
    uint64_t quotient = 0;
    uint64_t remainder = 0;
};

// Divides `high:low` by a divisor other than zero.
inline Quotient divide(Wide dividend, uint64_t divisor)
{
    const uint64_t high = dividend.high % divisor;
    if (!high)
        return {dividend.low / divisor, dividend.low % divisor};
#ifdef __SIZEOF_INT128__
    const Native128 value = Native128(high) << 64 | dividend.low;
    return {uint64_t(value / divisor), uint64_t(value % divisor)};
#else
    const Wide result = portable::divide(high, dividend.low, divisor);
    return {result.low, result.high};
#endif
}
} // namespace chernobog::trace
