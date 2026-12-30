#include "value_place.hpp"
#include "options.hpp"
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
using PlaceKind = ValuePlace::Kind;

[[noreturn]] void refuse(const std::string &text)
{
    throw std::invalid_argument("\"" + text +
                                "\" is neither a register nor something like \"eax:after\", "
                                "\"xmm0[8,4]\", \"read:1\", \"write[rbp-8,4]\" or \"next\"");
}

// A part of a text that ends before `end`, which is dropped. Everything when it
// has no such character.
std::string take_until(std::string &rest, char end)
{
    const size_t at = rest.find(end);
    const std::string part = rest.substr(0, at);
    rest = at == std::string::npos ? "" : rest.substr(at + 1);
    return part;
}

// "rbp-8,4" or "0x404040,4".
NamedMemory parse_memory(const rxt::Architecture &architecture, std::string rest,
                         const std::string &text)
{
    const std::string place = take_until(rest, ',');
    const std::optional<uint64_t> size = parse_number(rest);
    if (!size || !*size || *size > 64)
        refuse(text);
    NamedMemory memory;
    memory.size = uint8_t(*size);
    if (const std::optional<uint64_t> address = parse_number(place))
    {
        memory.address = *address;
        return memory;
    }
    const size_t sign = place.find_first_of("+-");
    const RegisterPart base = find_register(architecture, place.substr(0, sign));
    // An address needs all of a register.
    if (base.offset || base.size < 4 || base.size > 8)
        refuse(text);
    memory.base = base.cell;
    if (sign == std::string::npos)
        return memory;
    const std::optional<uint64_t> distance = parse_number(place.substr(sign + 1));
    if (!distance)
        refuse(text);
    memory.address = place[sign] == '-' ? uint64_t(0) - *distance : *distance;
    return memory;
}

std::optional<PlaceKind> parse_access(const std::string &name)
{
    if (name == "read")
        return PlaceKind::read;
    if (name == "write")
        return PlaceKind::write;
    if (name == "read-address")
        return PlaceKind::read_address;
    if (name == "write-address")
        return PlaceKind::write_address;
    return std::nullopt;
}
} // namespace

ValuePlace parse_place(const rxt::Architecture &architecture, const std::string &text)
{
    ValuePlace place;
    if (text == "next")
    {
        place.kind = PlaceKind::next;
        return place;
    }
    const size_t bracket = text.find('[');
    const std::optional<PlaceKind> access =
        bracket != std::string::npos ? parse_access(text.substr(0, bracket)) : std::nullopt;
    if (access)
    {
        if (text.back() != ']' || (access != PlaceKind::read && access != PlaceKind::write))
            refuse(text);
        place.kind = *access;
        place.memory =
            parse_memory(architecture, text.substr(bracket + 1, text.size() - bracket - 2), text);
        return place;
    }
    std::string rest = text;
    const std::string name = take_until(rest, ':');
    const bool has_more = name.size() != text.size();
    if (const std::optional<PlaceKind> kind = parse_access(name))
    {
        place.kind = *kind;
        const std::optional<uint64_t> number = parse_number(rest);
        if (has_more && (!number || *number > 0xffffffff))
            refuse(text);
        if (has_more)
            place.number = uint32_t(*number);
        return place;
    }
    if (has_more && rest == "after")
        place.kind = PlaceKind::after;
    else if (has_more && rest == "returned")
        place.kind = PlaceKind::returned;
    else if (has_more && rest != "before")
        refuse(text);
    place.part = find_register(architecture, name);
    return place;
}

std::string find_obstacle(const rxt::Config &config, const ValuePlace &place)
{
    using rxt::Capability;
    const auto require = [&](Capability capability, const char *obstacle)
    { return std::string(config.has(capability) ? "" : obstacle); };
    // The architecture also has registers that were not recorded.
    const auto require_register = [&](uint16_t cell)
    {
        switch (config.architecture.classes().at(cell))
        {
        case rxt::RegisterClass::flags:
            return require(Capability::flags, "the recording does not have the flags");
        case rxt::RegisterClass::vector:
            return require(Capability::vectors, "the recording has no vector registers");
        default:
            return require(Capability::registers, "the recording has no registers");
        }
    };
    constexpr const char *no_order =
        "the recording does not tell which instructions follow each other";
    std::string obstacle;
    switch (place.kind)
    {
    case PlaceKind::before:
    case PlaceKind::after:
        return require_register(place.part.cell);
    case PlaceKind::returned:
        obstacle = require_register(place.part.cell);
        return obstacle.empty() ? require(Capability::transitions, no_order) : obstacle;
    case PlaceKind::next:
        return require(Capability::transitions, no_order);
    case PlaceKind::read:
    case PlaceKind::read_address:
        obstacle = require(Capability::reads, "the recording does not have what is read");
        break;
    default:
        obstacle = require(Capability::writes, "the recording does not have what is written");
    }
    return obstacle.empty() && place.memory && place.memory->base
               ? require_register(*place.memory->base)
               : obstacle;
}

void check_places(const rxt::Config &config, const std::vector<ValuePlace> &places)
{
    std::string obstacle;
    for (const ValuePlace &place : places)
    {
        obstacle = find_obstacle(config, place);
        if (obstacle.empty())
            return;
    }
    if (!obstacle.empty())
        throw UnavailableError(obstacle);
}
} // namespace chernobog::trace
