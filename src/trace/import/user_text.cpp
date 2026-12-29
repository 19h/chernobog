#include "importer.hpp"

// A line is written before its instruction runs:
//
//   INS 0x0000000001002150  x86_64   48 31 ed
//
// The name of the instruction set is followed by the bytes, which are missing
// when they could not be read. When threads run in parallel, "[tid=N] " comes
// first, and lines have the order of execution only within a thread. Otherwise
// nothing says which thread ran.
namespace chernobog::trace::importing
{
namespace
{
struct InstructionSet
{
    const char *name;
    rxt::Isa isa;
    uint8_t mode;
};
constexpr InstructionSet instruction_sets[] = {
    {"x86_64", rxt::Isa::x86_64, 64},
    {"i386", rxt::Isa::x86_64, 32},
    {"aarch64", rxt::Isa::aarch64, 0},
    {"riscv64", rxt::Isa::riscv64, 0},
    // The modes of this one are not told apart.
    {"arm", rxt::Isa::aarch32, rxt::unknown_mode},
};
constexpr uint8_t thumb_mode = 1;

struct Line
{
    std::optional<uint64_t> thread;
    uint64_t address = 0;
    const InstructionSet *set = nullptr;
    uint8_t mode = 0;
    std::vector<uint8_t> bytes;
};

bool read_line(Bytes text, Line &line)
{
    Scanner scanner(text);
    if (!read_tag(scanner, "tid", line.thread) || !scanner.literal("INS ") ||
        !scanner.prefixed_hex(line.address) || !scanner.literal(" "))
        return false;
    scanner.skip_spaces();
    const Bytes name = scanner.word();
    line.set = nullptr;
    for (const InstructionSet &set : instruction_sets)
        if (name.size == std::strlen(set.name) && !std::memcmp(name.data, set.name, name.size))
            line.set = &set;
    if (!line.set)
        return false;
    scanner.skip_spaces();
    if (!scanner.bytes(line.bytes))
        return false;
    scanner.skip_spaces();
    if (!scanner.empty())
        return false;
    line.mode = line.set->mode;
    // A32 instructions have four bytes and are aligned to four.
    if (line.set->isa == rxt::Isa::aarch32 && (line.bytes.size() == 2 || line.address & 2))
        line.mode = thumb_mode;
    return true;
}
} // namespace

bool is_user_text(Bytes text)
{
    Line line;
    return read_line(text, line);
}

ImportReport import_user_text(Bytes file, const Properties &properties, const Sink &sink,
                              Progress *progress)
{
    // The first instruction decides the instruction set of the recording.
    Line line;
    {
        Lines lines(file);
        Bytes text;
        do
            if (!lines.next(text) || !lines.is_complete())
                fail_invalid("trace without instructions");
        while (!read_line(text, line));
    }
    rxt::Config config;
    const rxt::Isa isa = config.architecture.isa = line.set->isa;
    config.profile = rxt::Profile::instructions;
    config.capabilities = uint64_t(rxt::Capability::instruction_bytes);
    Importer importer(SourceFormat::user_text, std::move(config), "thread", properties, sink,
                      progress);
    Lines lines(file);
    for (Bytes text; lines.next(text);)
    {
        if (!(lines.number() & 0xffff))
            importer.advance(lines.position());
        if (!lines.is_complete())
        {
            importer.omit("lines without an end", lines.number());
            importer.leave_out_everywhere();
        }
        else if (!read_line(text, line))
        {
            importer.omit("lines that are not understood", lines.number());
            importer.leave_out_everywhere();
        }
        else if (line.set->isa != isa)
        {
            importer.omit("instructions of another instruction set", lines.number());
            importer.source(line.thread).leave_out(1);
        }
        else
        {
            rxt::LaneWriter &writer = importer.source(line.thread).writer();
            writer.instruction(
                writer.site(line.address, line.mode, {line.bytes.data(), line.bytes.size()}));
        }
    }
    importer.advance(lines.position());
    return importer.finish();
}
} // namespace chernobog::trace::importing
