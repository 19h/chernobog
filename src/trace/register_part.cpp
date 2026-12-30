#include "register_part.hpp"
#include "options.hpp"
#include "query.hpp"
#include <algorithm>
#include <map>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Another name for bytes that begin in a register of a recording.
struct Alias
{
    std::string name;
    uint8_t offset = 0, size = 8;
};
using Aliases = std::map<std::string, Alias>;

std::string numbered(const char *prefix, unsigned number, const char *suffix = "")
{
    return prefix + std::to_string(number) + suffix;
}

Aliases name_x86()
{
    Aliases names;
    for (const std::string name : {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"})
    {
        const std::string whole = "r" + name;
        names[whole] = {whole, 0, 8};
        names["e" + name] = {whole, 0, 4};
        names[name] = {whole, 0, 2};
        if (name[1] == 'x')
        {
            names[name.substr(0, 1) + "l"] = {whole, 0, 1};
            names[name.substr(0, 1) + "h"] = {whole, 1, 1};
        }
        else
            names[name + "l"] = {whole, 0, 1};
    }
    for (unsigned number = 8; number < 16; ++number)
    {
        const std::string whole = numbered("r", number);
        names[whole] = {whole, 0, 8};
        names[whole + "d"] = {whole, 0, 4};
        names[whole + "w"] = {whole, 0, 2};
        names[whole + "b"] = names[whole + "l"] = {whole, 0, 1};
    }
    for (unsigned number = 0; number < 16; ++number)
    {
        names[numbered("xmm", number)] = {numbered("ymm", number), 0, 16};
        names[numbered("ymm", number)] = {numbered("ymm", number), 0, 32};
    }
    for (const char *const name : {"rflags", "fs_base", "gs_base"})
        names[name] = {name, 0, 8};
    names["eflags"] = {"rflags", 0, 4};
    names["flags"] = {"rflags", 0, 2};
    return names;
}

Aliases name_aarch64()
{
    Aliases names;
    for (unsigned number = 0; number < 31; ++number)
    {
        names[numbered("x", number)] = {numbered("x", number), 0, 8};
        names[numbered("w", number)] = {numbered("x", number), 0, 4};
    }
    for (const char *const name : {"sp", "pstate", "tpidr_el0"})
        names[name] = {name, 0, 8};
    names["wsp"] = {"sp", 0, 4};
    names["fp"] = {"x29", 0, 8};
    names["lr"] = {"x30", 0, 8};
    for (unsigned number = 0; number < 32; ++number)
        for (const auto &[prefix, size] :
             {std::pair("v", 16), std::pair("q", 16), std::pair("d", 8), std::pair("s", 4),
              std::pair("h", 2), std::pair("b", 1)})
            names[numbered(prefix, number)] = {numbered("v", number), 0, uint8_t(size)};
    return names;
}

Aliases name_aarch32()
{
    Aliases names;
    for (unsigned number = 0; number < 15; ++number)
        names[numbered("r", number)] = {numbered("r", number), 0, 4};
    names["cpsr"] = {"cpsr", 0, 4};
    const char *const usual[] = {"sb", "sl", "fp", "ip", "sp", "lr"};
    for (unsigned number = 0; number < std::size(usual); ++number)
        names[usual[number]] = {numbered("r", 9 + number), 0, 4};
    for (unsigned number = 0; number < 32; ++number)
    {
        names[numbered("d", number)] = {numbered("d", number), 0, 8};
        names[numbered("s", number)] = {numbered("d", number / 2), uint8_t(number % 2 * 4), 4};
    }
    // The cells of both halves follow each other.
    for (unsigned number = 0; number < 16; ++number)
        names[numbered("q", number)] = {numbered("d", 2 * number), 0, 16};
    return names;
}

Aliases name_riscv()
{
    Aliases names;
    const char *const integers[] = {"zero", "ra", "sp",  "gp",  "tp", "t0", "t1", "t2",
                                    "s0",   "s1", "a0",  "a1",  "a2", "a3", "a4", "a5",
                                    "a6",   "a7", "s2",  "s3",  "s4", "s5", "s6", "s7",
                                    "s8",   "s9", "s10", "s11", "t3", "t4", "t5", "t6"};
    // The first one is always zero and in no recording.
    for (unsigned number = 1; number < 32; ++number)
        for (const std::string &name : {numbered("x", number), std::string(integers[number])})
            names[name] = {numbered("x", number), 0, 8};
    names["fcsr"] = {"fcsr", 0, 4};
    names["fp"] = {"x8", 0, 8};
    const auto name_floats = [&](const char *prefix, unsigned first, unsigned count, unsigned start)
    {
        for (unsigned number = 0; number < count; ++number)
            names[numbered(prefix, first + number)] = {numbered("f", start + number), 0, 8};
    };
    name_floats("ft", 0, 8, 0);
    name_floats("fs", 0, 2, 8);
    name_floats("fa", 0, 8, 10);
    name_floats("fs", 2, 10, 18);
    name_floats("ft", 8, 4, 28);
    name_floats("f", 0, 32, 0);
    return names;
}

const Aliases &aliases_of(rxt::Isa isa)
{
    static const Aliases x86 = name_x86(), aarch64 = name_aarch64(), aarch32 = name_aarch32(),
                         riscv = name_riscv(), none;
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return x86;
    case rxt::Isa::aarch64:
        return aarch64;
    case rxt::Isa::aarch32:
    case rxt::Isa::cortex_m:
        return aarch32;
    case rxt::Isa::riscv64:
        return riscv;
    default:
        return none;
    }
}

// Names of whole registers that disassemblers prefer to those of the recording.
bool is_usual(rxt::Isa isa, const std::string &name)
{
    if (isa == rxt::Isa::riscv64)
        // The others are numbers behind "x" and "f".
        return name != "fp" && (name[0] != 'f' || name[1] < '0' || name[1] > '9');
    return name == "lr" || (name == "sp" && isa != rxt::Isa::x86_64);
}

std::vector<BitField> list_fields(rxt::Isa isa, const std::string &name)
{
    if (isa == rxt::Isa::x86_64 && name == "rflags")
        return {{"ID", "CPUID can be used", 21},
                {"VIP", "virtual interrupt pending", 20},
                {"VIF", "virtual interrupts", 19},
                {"AC", "alignment check", 18},
                {"VM", "virtual 8086 mode", 17},
                {"NT", "nested task", 14},
                {"IOPL", "privilege for ports", 12, 2},
                {"OF", "overflow", 11},
                {"DF", "strings go down", 10},
                {"IF", "interrupts", 9},
                {"TF", "single steps", 8},
                {"SF", "negative", 7},
                {"ZF", "zero", 6},
                {"AF", "carry of the low 4 bits", 4},
                {"PF", "even parity", 2},
                {"CF", "carry", 0}};
    if (isa == rxt::Isa::aarch64 && name == "pstate")
        return {{"N", "negative", 31},
                {"Z", "zero", 30},
                {"C", "carry", 29},
                {"V", "overflow", 28},
                {"TCO", "tags are not checked", 25},
                {"DIT", "timing without data", 24},
                {"UAO", "user access override", 23},
                {"PAN", "no access to user memory", 22},
                {"SS", "single steps", 21},
                {"IL", "illegal state", 20},
                {"SSBS", "speculative store bypass", 12},
                {"BTYPE", "kind of the last branch", 10, 2},
                {"D", "debug exceptions are masked", 9},
                {"A", "SErrors are masked", 8},
                {"I", "IRQs are masked", 7},
                {"F", "FIQs are masked", 6},
                {"EL", "exception level", 2, 2},
                {"SP", "stack pointer of the exception level", 0}};
    if (isa == rxt::Isa::aarch32 && name == "cpsr")
        return {{"N", "negative", 31},
                {"Z", "zero", 30},
                {"C", "carry", 29},
                {"V", "overflow", 28},
                {"Q", "saturation", 27},
                {"J", "Java bytecode", 24},
                {"GE", "greater or equal, for each byte", 16, 4},
                {"E", "big-endian data", 9},
                {"A", "asynchronous aborts are masked", 8},
                {"I", "IRQs are masked", 7},
                {"F", "FIQs are masked", 6},
                {"T", "Thumb", 5},
                {"M", "mode", 0, 5}};
    if (isa == rxt::Isa::riscv64 && name == "fcsr")
        return {{"FRM", "rounding mode", 5, 3}, {"NV", "invalid operation", 4},
                {"DZ", "division by zero", 3},  {"OF", "overflow", 2},
                {"UF", "underflow", 1},         {"NX", "inexact", 0}};
    return {};
}

std::string in_small_letters(std::string name)
{
    for (char &character : name)
        if (character >= 'A' && character <= 'Z')
            character = char(character - 'A' + 'a');
    return name;
}

const rxt::Register *find_entry(const rxt::Architecture &architecture, const std::string &name)
{
    const auto found = std::find_if(architecture.registers.begin(), architecture.registers.end(),
                                    [&](const rxt::Register &entry) { return entry.name == name; });
    return found == architecture.registers.end() ? nullptr : &*found;
}

// For a name with a bracket.
RegisterPart find_slice(const rxt::Architecture &architecture, const std::string &name,
                        size_t bracket)
{
    const size_t comma = name.find(',', bracket);
    std::optional<uint64_t> offset, size;
    if (comma != std::string::npos && name.back() == ']')
    {
        offset = parse_number(name.substr(bracket + 1, comma - bracket - 1));
        size = parse_number(name.substr(comma + 1, name.size() - comma - 2));
    }
    if (!offset || !size)
        throw std::invalid_argument("\"" + name + "\" must be like \"xmm0[8,4]\"");
    const RegisterPart whole = find_register(architecture, name.substr(0, bracket));
    if (!*size || *size > whole.size || *offset > whole.size - *size)
        throw std::invalid_argument("\"" + name + "\" is not inside of the register, which has " +
                                    std::to_string(whole.size) + " bytes");
    const size_t start = whole.offset + size_t(*offset);
    return {uint16_t(whole.cell + start / 8), uint8_t(start % 8), uint8_t(*size)};
}
} // namespace

RegisterPart find_register(const rxt::Architecture &architecture, const std::string &name)
{
    const size_t bracket = name.find('[');
    if (bracket != std::string::npos)
        return find_slice(architecture, name, bracket);
    const std::string wanted = in_small_letters(name);
    if (const rxt::Register *entry = find_entry(architecture, wanted))
        return {entry->cell, 0, uint8_t(std::min((entry->bits + 7) / 8, 64))};
    const Aliases &aliases = aliases_of(architecture.isa);
    const auto alias = aliases.find(wanted);
    if (alias == aliases.end())
        throw std::invalid_argument("there is no register \"" + name + "\"");
    if (const rxt::Register *entry = find_entry(architecture, alias->second.name))
    {
        const RegisterPart part{entry->cell, alias->second.offset, alias->second.size};
        if (part.end_cell() <= architecture.cells)
            return part;
    }
    throw UnavailableError("the recording does not have the register \"" + name + "\"");
}

RegisterLayout describe_layout(rxt::Isa isa, const rxt::Register &entry)
{
    RegisterLayout layout;
    layout.fields = list_fields(isa, entry.name);
    const size_t size = (entry.bits + 7u) / 8;
    for (const auto &[name, alias] : aliases_of(isa))
    {
        if (alias.name != entry.name || name == entry.name || alias.size > size)
            continue;
        if (alias.size == size)
        {
            if (is_usual(isa, name) && layout.usual_name.empty())
                layout.usual_name = name;
            continue;
        }
        const NamedPart next{name, alias.offset, alias.size};
        const bool is_known =
            std::any_of(layout.parts.begin(), layout.parts.end(), [&next](const NamedPart &part)
                        { return part.offset == next.offset && part.size == next.size; });
        // The bits of a register with fields are not numbers.
        if (!is_known && layout.fields.empty())
            layout.parts.push_back(next);
    }
    std::stable_sort(layout.parts.begin(), layout.parts.end(),
                     [](const NamedPart &first, const NamedPart &second)
                     {
                         return std::make_pair(-int(first.size), first.offset) <
                                std::make_pair(-int(second.size), second.offset);
                     });
    return layout;
}

std::string name_first_bytes(rxt::Isa isa, const std::string &name, size_t size)
{
    const std::string wanted = in_small_letters(name);
    const Aliases &aliases = aliases_of(isa);
    const auto alias = aliases.find(wanted);
    if (alias == aliases.end() || !size || alias->second.size < size)
        return "";
    return alias->second.size == size ? wanted : wanted + "[0," + std::to_string(size) + ']';
}
} // namespace chernobog::trace
