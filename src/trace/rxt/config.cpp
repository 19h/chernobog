#include "config.hpp"
#include <algorithm>

namespace chernobog::trace::rxt
{
namespace
{
enum : uint16_t
{
    architecture_stream = 1,
    capture_stream = 2,
    properties_stream = 3
};
// The cells of an architecture stay below this number.
constexpr size_t max_cells = 1 << 14;
} // namespace

FlagLayout Architecture::flag_layout() const
{
    if (!flags)
        return FlagLayout::none;
    return isa == Isa::x86_64 ? FlagLayout::x86 : FlagLayout::arm;
}

std::vector<RegisterClass> Architecture::classes() const
{
    std::vector<RegisterClass> classes;
    classes.reserve(cells);
    for (const Register &entry : registers)
        classes.insert(classes.end(), entry.cells(), entry.kind);
    return classes;
}

Architecture Architecture::decode(Bytes bytes)
{
    Cursor cursor(bytes);
    Architecture architecture;
    const uint8_t isa = cursor.u8();
    if (isa < uint8_t(Isa::x86_64) || isa > uint8_t(Isa::ebpf))
        fail_unsupported("architecture");
    architecture.isa = Isa(isa);
    const uint64_t flags = cursor.below(1 << 15, "cell of the flags");
    const size_t count = cursor.count(3);
    architecture.registers.reserve(count);
    for (size_t index = 0; index < count; ++index)
    {
        Register entry;
        entry.name = cursor.text();
        const uint8_t kind = cursor.u8();
        if (kind > uint8_t(RegisterClass::vector))
            fail_invalid("register class");
        entry.kind = RegisterClass(kind);
        entry.bits = uint16_t(cursor.below(4097, "register width"));
        if (!entry.bits)
            fail_invalid("register width");
        entry.cell = uint16_t(architecture.cells);
        architecture.cells += entry.cells();
        if (architecture.cells >= max_cells)
            fail_invalid("too many registers");
        architecture.registers.push_back(std::move(entry));
    }
    cursor.finish();
    if (flags > architecture.cells)
        fail_invalid("cell of the flags");
    if (flags)
        architecture.flags = uint16_t(flags - 1);
    return architecture;
}

Config Config::decode(const Page &page)
{
    Config config;
    const Stream capture = page.stream(capture_stream);
    Cursor fields = capture.cursor();
    const uint8_t profile = fields.u8();
    if (profile < uint8_t(Profile::coverage) || profile > uint8_t(Profile::full))
        fail_invalid("recording profile");
    config.profile = Profile(profile);
    config.capabilities = fields.varint();
    config.chunk_instructions = uint32_t(fields.below(uint64_t(1) << 32, "size of a chunk"));
    fields.finish();
    const Stream properties = page.stream(properties_stream);
    for (Cursor cursor = properties.cursor(); !cursor.empty();)
    {
        std::string name = cursor.text();
        config.properties.emplace_back(std::move(name), cursor.text());
    }
    config.architecture = Architecture::decode(page.stream(architecture_stream).bytes());
    return config;
}
} // namespace chernobog::trace::rxt
