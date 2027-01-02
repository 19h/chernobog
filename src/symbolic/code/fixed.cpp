#include "fixed.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
[[noreturn]] void refuse(const std::string &why)
{
    throw std::invalid_argument("the value cannot be fixed: " + why);
}

// Whether two of them have a byte in common. Each kind of place counts its own bytes, but memory
// of the program is the same whether it can change or not.
bool overlap(const Fixed &a, const Fixed &b)
{
    if (a.kind != b.kind && !(is_in_program(a) && is_in_program(b)))
        return false;
    if (a.kind == Fixed::Kind::place)
        return a.place.overlaps(b.place);
    return a.address - b.address < b.size() || b.address - a.address < a.size();
}

void check_register(const Code &code, const Fixed &fixed)
{
    const Place &place = fixed.place;
    if (place.size != fixed.size())
        refuse("the register has another size");
    if (!code.find_register(place))
        refuse("there is no such register");
    if (place.overlaps({code.stack_pointer, code.address_bits / 8}))
        refuse("all places in the frame depend on the stack pointer");
}

void check_memory(const Code &code, const Fixed &fixed)
{
    const uint64_t last = fixed.address + fixed.size() - 1;
    if (last < fixed.address ||
        (code.address_bits < 64 && last >> code.address_bits != 0 && is_in_program(fixed)))
        refuse("there is no such address");
    if (fixed.kind == Fixed::Kind::slot)
    {
        // What is below belongs to the function, and it has nothing there at the start.
        if (int64_t(fixed.address) < int64_t(code.address_bits / 8))
            refuse("only the caller has something on the stack at the start");
        return;
    }
    for (uint32_t at = 0; at < fixed.size(); ++at)
        if (code.find_constant(fixed.address + at, 1))
            refuse("the program never changes this place");
}
} // namespace

void fix_value(Code &code, const Fixed &fixed)
{
    const uint32_t bits = fixed.value.number.bits();
    if (bits == 0 || bits % 8 != 0)
        refuse("it has no whole bytes");
    if (fixed.value.is_address && bits != code.address_bits)
        refuse("an address has " + std::to_string(code.address_bits) + " bits");
    if (fixed.kind == Fixed::Kind::place)
        check_register(code, fixed);
    else
        check_memory(code, fixed);
    if (std::any_of(code.fixed.begin(), code.fixed.end(),
                    [&](const Fixed &each) { return overlap(each, fixed); }))
        refuse("the place has a value already");
    if (fixed.kind == Fixed::Kind::constant)
    {
        Constant constant;
        constant.address = fixed.address;
        for (uint32_t at = 0; at < fixed.size(); ++at)
            constant.bytes.push_back(uint8_t(extract(fixed.value.number, at * 8, 8).low()));
        if (fixed.value.is_address)
            constant.pointers.emplace(0, fixed.value.number.low());
        code.constants = merge_constants(std::move(code.constants), {constant});
    }
    code.fixed.push_back(fixed);
}
} // namespace chernobog::symbolic
