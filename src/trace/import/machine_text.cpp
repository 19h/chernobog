#include "importer.hpp"

// A line is written after its instruction ran. It has the bytes and the new
// values of some registers, where they changed:
//
//   INS 0x0000000001000000   48 31 c0             | rax = 0x0, rflags = 0x46
//
// A line for each changed vector register follows:
//
//   \tXMM0 := 0123456789abcdef_0123456789abcdef
//
// Changes of the registers r8 to r15 are not logged. The flags are those that
// the emulator had stored, which can be older than the instruction. Some
// instructions are not logged at all, so nothing says that a line continues
// the one before it, or that no register changed in between. When CPUs run in
// parallel, "[vcpu=N] " comes first.
//
// The format also has lines for memory:
//
//   Read 0x12 = *(UINT8*)0x7ffff000
//   Write *(UINT32*)0x7ffff000 = 0x00000012
namespace chernobog::trace::importing
{
namespace
{
constexpr const char *scalar_names[] = {"rax", "rcx", "rdx", "rbx",   "rsp",
                                        "rbp", "rsi", "rdi", "rflags"};
constexpr uint16_t scalars = uint16_t(std::size(scalar_names));
constexpr uint16_t vectors = 16;

rxt::Architecture logged_registers()
{
    rxt::Architecture architecture;
    architecture.isa = rxt::Isa::x86_64;
    for (const char *name : scalar_names)
    {
        const bool flags = !std::strcmp(name, "rflags");
        architecture.add(name, flags ? rxt::RegisterClass::flags : rxt::RegisterClass::scalar, 64);
    }
    for (uint16_t index = 0; index < vectors; ++index)
        architecture.add("xmm" + std::to_string(index), rxt::RegisterClass::vector, 128);
    return architecture;
}

struct Change
{
    uint16_t cell;
    uint64_t value;
};

struct Line
{
    enum class Kind
    {
        instruction,
        vector,
        memory
    };
    Kind kind = Kind::instruction;
    std::optional<uint64_t> cpu;
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    std::vector<Change> changes;
    // Of memory.
    uint64_t value = 0;
    unsigned size = 0;
};

bool read_changes(Scanner &scanner, std::vector<Change> &changes)
{
    while (!scanner.empty())
    {
        const Bytes name = scanner.word();
        uint16_t cell = 0;
        while (cell < scalars && (std::strlen(scalar_names[cell]) != name.size ||
                                  std::memcmp(scalar_names[cell], name.data, name.size)))
            ++cell;
        uint64_t value = 0;
        if (cell == scalars || !scanner.literal(" = ") || !scanner.prefixed_hex(value))
            return false;
        changes.push_back({cell, value});
        if (!scanner.empty() && !scanner.literal(", "))
            return false;
    }
    return true;
}

bool read_instruction(Scanner &scanner, Line &line)
{
    if (!scanner.literal("INS ") || !scanner.prefixed_hex(line.address) || !scanner.literal("   "))
        return false;
    if (!scanner.bytes(line.bytes))
        return false;
    scanner.skip_spaces();
    if (!scanner.literal("|"))
        return false;
    scanner.skip_spaces();
    return read_changes(scanner, line.changes);
}

bool read_vector(Scanner &scanner, Line &line)
{
    uint64_t index = 0, high = 0, low = 0;
    if (!scanner.literal("\tXMM") || !scanner.decimal(index) || index >= vectors ||
        !scanner.literal(" := ") || !scanner.hex(high) || !scanner.literal("_") ||
        !scanner.hex(low))
        return false;
    const uint16_t cell = uint16_t(scalars + 2 * index);
    line.changes.push_back({cell, low});
    line.changes.push_back({uint16_t(cell + 1), high});
    return scanner.empty();
}

// "(UINT8*)0x7ffff000" after the asterisk.
bool read_place(Scanner &scanner, Line &line)
{
    uint64_t bits = 0;
    if (!scanner.literal("(UINT") || !scanner.decimal(bits) || !scanner.literal("*)") ||
        !scanner.prefixed_hex(line.address))
        return false;
    line.size = unsigned(bits / 8);
    return bits == 8 || bits == 16 || bits == 32 || bits == 64;
}

bool read_memory(Scanner &scanner, Line &line)
{
    if (scanner.rest()[0] == 'R')
    {
        if (!scanner.literal("Read ") || !scanner.prefixed_hex(line.value) ||
            !scanner.literal(" = *") || !read_place(scanner, line))
            return false;
    }
    else if (!scanner.literal("Write *") || !read_place(scanner, line) || !scanner.literal(" = ") ||
             !scanner.prefixed_hex(line.value))
        return false;
    return scanner.empty() && line.address + line.size > line.address;
}

bool read_line(Bytes text, Line &line)
{
    line.changes.clear();
    Scanner scanner(text);
    if (!read_tag(scanner, "vcpu", line.cpu) || scanner.empty())
        return false;
    switch (scanner.rest()[0])
    {
    case 'I':
        line.kind = Line::Kind::instruction;
        return read_instruction(scanner, line);
    case '\t':
        line.kind = Line::Kind::vector;
        return read_vector(scanner, line);
    case 'R':
    case 'W':
        line.kind = Line::Kind::memory;
        return read_memory(scanner, line);
    default:
        return false;
    }
}

// Writes each instruction when all lines about it were read.
class MachineImport
{
  public:
    MachineImport(rxt::Config config, const Properties &properties, const Sink &sink,
                  Progress *progress)
        : importer_(SourceFormat::machine_text, std::move(config), "CPU", properties, sink,
                    progress)
    {
    }

    void add(Line &line, uint64_t number)
    {
        const uint64_t cpu = line.cpu.value_or(rxt::unknown_context);
        std::optional<Line> &waiting = waiting_[cpu];
        if (line.kind == Line::Kind::vector)
        {
            if (waiting)
                waiting->changes.insert(waiting->changes.end(), line.changes.begin(),
                                        line.changes.end());
            else
                importer_.omit("changes without an instruction", number);
            return;
        }
        write(waiting);
        if (line.kind == Line::Kind::instruction)
        {
            waiting = std::move(line);
            return;
        }
        // The line does not say which instruction made the access. The
        // contents are right after both kinds.
        uint8_t bytes[8];
        store_little64(bytes, line.value);
        importer_.source(line.cpu).writer().memory(line.address, {bytes, line.size});
    }
    void lose_line(const char *what, uint64_t number)
    {
        importer_.omit(what, number);
        write_all();
        importer_.leave_out_everywhere();
        // The line may have had changes of registers.
        for (const auto &entry : waiting_)
        {
            const bool is_known = entry.first != rxt::unknown_context;
            importer_.source(is_known ? std::optional<uint64_t>(entry.first) : std::nullopt)
                .forget_registers();
        }
    }
    void advance(uint64_t position) { importer_.advance(position); }
    ImportReport finish()
    {
        write_all();
        return importer_.finish();
    }

  private:
    void write(std::optional<Line> &line)
    {
        if (!line)
            return;
        rxt::LaneWriter &writer = importer_.source(line->cpu).writer();
        const uint32_t site =
            writer.site(line->address, rxt::unknown_mode, {line->bytes.data(), line->bytes.size()});
        for (const Change &change : line->changes)
            writer.change(change.cell, change.value);
        writer.instruction(site);
        line.reset();
    }
    void write_all()
    {
        for (auto &entry : waiting_)
            write(entry.second);
    }

    Importer importer_;
    // By CPU. Its last instruction may still get changes of vector registers.
    std::map<uint64_t, std::optional<Line>> waiting_;
};
} // namespace

bool is_machine_text(Bytes text)
{
    Line line;
    return read_line(text, line) && line.kind == Line::Kind::instruction;
}

ImportReport import_machine_text(Bytes file, const Properties &properties, const Sink &sink,
                                 Progress *progress)
{
    rxt::Config config;
    config.architecture = logged_registers();
    config.profile = rxt::Profile::standard;
    config.capabilities = uint64_t(rxt::Capability::instruction_bytes) |
                          uint64_t(rxt::Capability::registers) | uint64_t(rxt::Capability::vectors);
    MachineImport import(std::move(config), properties, sink, progress);
    Lines lines(file);
    Line line;
    for (Bytes text; lines.next(text);)
    {
        if (!(lines.number() & 0xffff))
            import.advance(lines.position());
        if (!lines.is_complete())
            import.lose_line("lines without an end", lines.number());
        else if (!read_line(text, line))
            import.lose_line("lines that are not understood", lines.number());
        else
            import.add(line, lines.number());
    }
    import.advance(lines.position());
    return import.finish();
}
} // namespace chernobog::trace::importing
