#include "recorded_registers.hpp"
#include "trace/query.hpp"
#include <algorithm>
#include <cctype>

namespace chernobog::symbolic
{
namespace
{
std::optional<RegisterLink> find_link(const trace::rxt::Architecture &architecture,
                                      const Register &found)
{
    RegisterLink link;
    link.place = found.place;
    link.name = found.name;
    try
    {
        link.part = trace::find_register(architecture, found.name);
        if (link.part.size < found.place.size)
            return std::nullopt;
        link.part.size = uint8_t(found.place.size);
        return link;
    }
    catch (const std::invalid_argument &)
    {
    }
    catch (const trace::UnavailableError &)
    {
        return std::nullopt;
    }
    std::string wanted = found.name;
    std::transform(wanted.begin(), wanted.end(), wanted.begin(),
                   [](unsigned char letter) { return char(std::toupper(letter)); });
    for (const trace::rxt::Register &entry : architecture.registers)
        for (const trace::BitField &field : trace::describe_layout(architecture.isa, entry).fields)
            if (wanted == field.name && field.count == 1)
            {
                link.part = {entry.cell, 0, 8};
                link.bit = field.first;
                return link;
            }
    return std::nullopt;
}
} // namespace

RegisterLinks find_register_links(const trace::rxt::Architecture &architecture, const Code &code)
{
    RegisterLinks links;
    links.covered.resize(architecture.cells);
    for (const Register &found : code.registers)
    {
        if (found.is_temporary)
            continue;
        const std::optional<RegisterLink> link = find_link(architecture, found);
        if (!link)
        {
            links.missing.push_back(found.name);
            continue;
        }
        links.list.push_back(*link);
        if (link->bit)
            links.covered[link->part.cell] |= uint64_t(1) << *link->bit;
        else
            for (unsigned at = link->part.offset;
                 at < unsigned(link->part.offset) + link->part.size; ++at)
                links.covered[link->part.cell + at / 8] |= uint64_t(0xff) << (at % 8 * 8);
    }
    return links;
}

Place find_place(const Code &code, const std::string &name)
{
    using trace::rxt::Isa;
    // As a recording that has the registers of the code.
    trace::rxt::Architecture architecture;
    architecture.isa = code.architecture == "aarch64"   ? Isa::aarch64
                       : code.architecture == "aarch32" ? Isa::aarch32
                       : code.architecture == "riscv64" ? Isa::riscv64
                                                        : Isa::x86_64;
    std::vector<Place> places;
    for (const Register &each : code.registers)
        // The small ones are flags.
        if (!each.is_temporary && !each.name.empty() && each.place.size > 1 &&
            each.place.size <= Number::most_bits / 8)
        {
            architecture.add(each.name, trace::rxt::RegisterClass::scalar,
                             uint16_t(each.place.size * 8));
            places.push_back(each.place);
        }
    try
    {
        const trace::RegisterPart part = trace::find_register(architecture, name);
        for (size_t at = 0; at < places.size(); ++at)
        {
            const trace::rxt::Register &entry = architecture.registers[at];
            if (part.cell < entry.cell || part.cell >= entry.cell + entry.cells())
                continue;
            const Place found{places[at].offset + (part.cell - entry.cell) * 8u + part.offset,
                              part.size};
            if (places[at].contains(found))
                return found;
        }
    }
    catch (const trace::UnavailableError &)
    {
    }
    throw std::invalid_argument("the function has no register \"" + name + "\"");
}

MaybeNumber read_register(const RegisterLink &link, const Cells &cells)
{
    if (link.bit)
    {
        const std::optional<uint64_t> cell = cells[link.part.cell];
        return cell ? MaybeNumber(Number(8, *cell >> *link.bit & 1)) : std::nullopt;
    }
    uint8_t bytes[Number::most_bits / 8];
    for (unsigned at = 0; at < link.part.size; ++at)
    {
        const unsigned byte = link.part.offset + at;
        const std::optional<uint64_t> cell = cells[link.part.cell + byte / 8];
        if (!cell)
            return std::nullopt;
        bytes[at] = uint8_t(*cell >> (byte % 8 * 8));
    }
    return Number::from_bytes(bytes, link.part.size);
}

RegisterFile read_registers(const RegisterLinks &links, const Cells &cells, uint32_t bytes)
{
    RegisterFile registers(bytes);
    for (const RegisterLink &link : links.list)
        if (const MaybeNumber value = read_register(link, cells))
            registers.write(link.place.offset, *value);
    return registers;
}
} // namespace chernobog::symbolic
