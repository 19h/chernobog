// How recordings are connected with the program of a database: its identity,
// the address spaces in which it ran, and the translation of addresses.
#include "trace/coverage.hpp"
#include "trace/file.hpp"
#include "trace/identity.hpp"
#include "trace/mapping.hpp"
#include "trace/report.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>

using namespace chernobog::trace;

namespace
{
int failures = 0;

void check(bool condition, const std::string &description)
{
    if (condition)
        return;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
}

// ---- Headers ----

// A program in memory.
struct Program
{
    std::vector<uint8_t> memory = std::vector<uint8_t>(0x4000);

    Program &put(size_t at, size_t size, uint64_t value)
    {
        for (; size--; value >>= 8)
            memory[at++] = uint8_t(value);
        return *this;
    }
    Program &text(size_t at, const char *text, size_t size)
    {
        std::memcpy(&memory[at], text, size);
        return *this;
    }
    Program &fill(size_t at, size_t size, uint8_t value)
    {
        std::fill_n(memory.begin() + ptrdiff_t(at), size, value);
        return *this;
    }
    std::optional<FileIdentity> identity(size_t limit = 0x4000) const
    {
        return read_identity(
            [&](uint64_t offset, uint8_t *bytes, size_t size)
            {
                if (offset > limit || size > limit - offset)
                    return false;
                std::memcpy(bytes, &memory[size_t(offset)], size);
                return true;
            });
    }
};

// A program at 0x400000 with a note that has eight-byte alignment before the
// build ID, as compilers for x86 make it.
Program make_elf(bool is_wide)
{
    Program program;
    const size_t width = is_wide ? 8 : 4, entry = is_wide ? 56 : 32;
    program.text(0,
                 "\x7f"
                 "ELF",
                 4);
    program.put(4, 1, is_wide ? 2 : 1).put(5, 1, 1);
    program.put(is_wide ? 32 : 28, width, 0x100);
    program.put(is_wide ? 54 : 42, 2, entry).put(is_wide ? 56 : 44, 2, 3);
    const auto segment = [&](size_t number, uint64_t type, uint64_t offset, uint64_t address,
                             uint64_t size, uint64_t align)
    {
        const size_t at = 0x100 + number * entry;
        program.put(at, 4, type).put(at + width, width, offset);
        program.put(at + 2 * width, width, address).put(at + 4 * width, width, size);
        program.put(at + (is_wide ? 48 : 28), width, align);
    };
    segment(0, 1, 0, 0x400000, 0x2000, 0x1000);
    segment(1, 4, 0x300, 0x400300, 0x20, 8);
    segment(2, 4, 0x320, 0x400320, 0x44, 4);
    // A property, which is no build ID.
    program.put(0x300, 4, 4).put(0x304, 4, 9).put(0x308, 4, 5).text(0x30c, "GNU", 4);
    // Another note, whose length is not a multiple of four, and the build ID.
    program.put(0x320, 4, 4).put(0x324, 4, 6).put(0x328, 4, 1).text(0x32c, "GNU", 4);
    program.put(0x338, 4, 4).put(0x33c, 4, 20).put(0x340, 4, 3).text(0x344, "GNU", 4);
    program.fill(0x348, 20, 0xab);
    return program;
}

Program make_pe(bool is_wide)
{
    Program program;
    program.text(0, "MZ", 2).put(60, 4, 0x80).text(0x80, "PE\0\0", 4).put(0x88, 4, 0x12345678);
    const size_t optional = 0x98, directories = optional + (is_wide ? 108 : 92);
    program.put(optional, 2, is_wide ? 0x20b : 0x10b).put(optional + 56, 4, 0x3000);
    program.put(directories, 4, 16);
    program.put(directories + 4 + 48, 4, 0x1100).put(directories + 4 + 52, 4, 56);
    // The first entry is of another type.
    program.put(0x1100 + 12, 4, 13).put(0x1100 + 20, 4, 0x1200);
    program.put(0x1100 + 28 + 12, 4, 2).put(0x1100 + 28 + 20, 4, 0x1300);
    program.text(0x1300, "RSDS", 4).fill(0x1304, 16, 5).put(0x1314, 4, 2);
    return program;
}

Program make_mach_o(bool is_wide)
{
    Program program;
    program.put(0, 4, is_wide ? 0xfeedfacf : 0xfeedface).put(16, 4, 2);
    const size_t command = is_wide ? 32 : 28;
    program.put(command, 4, 0x19).put(command + 4, 4, 72);
    program.put(command + 72, 4, 0x1b).put(command + 76, 4, 24).fill(command + 80, 16, 9);
    return program;
}

void test_identity()
{
    const auto is = [](const std::optional<FileIdentity> &found, rxt::ImageFormat format,
                       const std::vector<uint8_t> &identity)
    { return found && found->format == format && found->identity == identity; };
    for (const bool is_wide : {false, true})
    {
        const std::string name = is_wide ? "64 bits: " : "32 bits: ";
        const Program elf = make_elf(is_wide), pe = make_pe(is_wide), mach = make_mach_o(is_wide);
        check(is(elf.identity(), rxt::ImageFormat::elf, std::vector<uint8_t>(20, 0xab)),
              name + "build ID");
        std::vector<uint8_t> debug(16, 5);
        debug.insert(debug.end(), {2, 0, 0, 0});
        check(is(pe.identity(), rxt::ImageFormat::pe, debug), name + "GUID and age");
        check(is(mach.identity(), rxt::ImageFormat::mach_o, std::vector<uint8_t>(16, 9)),
              name + "UUID");

        Program no_note = elf;
        no_note.put(0x340, 4, 4);
        check(is(no_note.identity(), rxt::ImageFormat::elf, {}), name + "no build ID");
        Program no_debug = pe;
        no_debug.text(0x1300, "NB10", 4);
        const std::vector<uint8_t> stamp = {0x78, 0x56, 0x34, 0x12, 0, 0x30, 0, 0};
        check(is(no_debug.identity(), rxt::ImageFormat::pe, stamp), name + "time and size");

        // Every damaged header and every missing byte is survived.
        for (const Program &program : {elf, pe, mach})
        {
            for (size_t limit = 0; limit < 0x1400; ++limit)
                program.identity(limit);
            for (size_t at = 0; at < 0x400; ++at)
                for (const uint8_t value : {0x00, 0x7f, 0xff})
                {
                    Program damaged = program;
                    damaged.memory[at] = value;
                    damaged.identity();
                }
        }
    }
    Program cache;
    cache.text(0, "dyld_v1  arm64e", 15).fill(0x58, 16, 3);
    check(is(cache.identity(), rxt::ImageFormat::dyld_cache, std::vector<uint8_t>(16, 3)),
          "UUID of a shared cache");
    check(!Program().identity(), "no known header");
    Program dos;
    dos.text(0, "MZ", 2).put(60, 4, 0x80);
    check(!dos.identity(), "a program for DOS");
}

// ---- Mappings ----

struct Recording
{
    std::shared_ptr<const MappedFile> file;
    Store store;

    explicit Recording(const std::string &path)
        : file(MappedFile::open(path)), store(file, file->bytes())
    {
    }
};

Digest digest_of(uint8_t value)
{
    Digest digest;
    digest.fill(value);
    return digest;
}

// The program with which `programs.rxt` begins, in a database.
DatabaseImage first_program()
{
    DatabaseImage image;
    image.format = rxt::ImageFormat::elf;
    image.name = "first";
    image.digest = digest_of(0x11);
    image.isas = {rxt::Isa::x86_64};
    image.size = 0x4000;
    return image;
}

template <class Action> bool is_refused(Action &&action)
{
    try
    {
        action();
    }
    catch (const std::invalid_argument &)
    {
        return true;
    }
    return false;
}

// Compares the translation in both directions for every event: `offsets` has
// what is expected of the events, by their number.
void test_translation(const Store &store, const Mapping &mapping,
                      const std::map<uint64_t, uint64_t> &offsets, const std::string &name)
{
    const uint64_t base = mapping.database().base;
    SettingReader settings(store);
    std::map<uint64_t, uint64_t> found, covered, expected;
    for (uint64_t event = 0; event < store.events(); ++event)
        if (const auto address =
                mapping.find_address(store.execution(event), settings.setting(event)))
            found[event] = *address - base;
    check(found == offsets, name + ": address of each event");
    for (const auto &entry : offsets)
        ++expected[entry.second];
    if (const std::optional<Filter> filter = mapping.filter())
        for (const CoveredAddress &entry : find_coverage(store, *filter))
            covered[mapping.address_of(entry.address) - base] = entry.executions;
    check(covered == expected, name + ": coverage");
    for (const auto &entry : expected)
        for (const uint64_t size : {1, 2, 0x20})
        {
            std::vector<uint64_t> events;
            for (const auto &event : offsets)
                if (event.second >= entry.first && event.second - entry.first < size)
                    events.push_back(event.first);
            const auto filter = mapping.filter(base + entry.first, base + entry.first + size - 1);
            check(filter && Query(store, *filter).list(0, store.events()) == events,
                  name + ": events at an address");
        }
    check(!mapping.filter(base + mapping.database().size, ~uint64_t(0)),
          name + ": nothing after the end");
    if (base)
        check(!mapping.filter(0, base - 1), name + ": nothing before the start");
}

void test_programs(const std::string &folder)
{
    const Recording recording(folder + "/programs.rxt");
    const Store &store = recording.store;
    // A process and the one that it forked ran the program.
    const std::map<uint64_t, uint64_t> parent = {
        {0, 0x1000},  {1, 0x1001},  {4, 0x1001},  {5, 0x1003},  {6, 0x1001},  {9, 0x1001},
        {10, 0x1003}, {11, 0x1003}, {12, 0x1001}, {16, 0x1001}, {17, 0x1006}, {18, 0x1003},
        {19, 0x1001}, {20, 0x1006}, {21, 0x1003}, {22, 0x1001}};
    const std::map<uint64_t, uint64_t> child = {{13, 0x1003}, {15, 0x1004}};
    std::map<uint64_t, uint64_t> both = parent;
    both.insert(child.begin(), child.end());

    const Mapping open(store, first_program());
    check(open.state() == MappingState::ambiguous && !open.is_usable() &&
              open.match() == Match::digest && open.images() == std::vector<uint32_t>{0, 4} &&
              open.selected().empty() && !open.problem().empty(),
          "two processes with the program are ambiguous");
    check(open.candidates().size() == 2 && open.candidates()[0].space == 0u &&
              open.candidates()[0].instructions == parent.size() &&
              open.candidates()[1].space == 2u && open.candidates()[1].instructions == child.size(),
          "the processes with the program");
    test_translation(store, open, {}, "ambiguous");
    check(!open.filter() && !open.filter(0x1000, 0x1000), "an ambiguous mapping selects nothing");

    // The database can have the program at any address.
    for (const uint64_t base : {uint64_t(0), uint64_t(0x400000), uint64_t(0xffffffffffff0000)})
    {
        DatabaseImage database = first_program();
        database.base = base;
        MappingChoice choice;
        choice.spaces = {0};
        test_translation(store, Mapping(store, database, choice), parent, "the parent");
        choice.spaces = {2};
        test_translation(store, Mapping(store, database, choice), child, "the child");
        choice.spaces = {0, 2};
        test_translation(store, Mapping(store, database, choice), both, "both by their numbers");
        choice.spaces.clear();
        choice.wants_all = true;
        const Mapping all(store, database, choice);
        check(all.state() == MappingState::verified && all.is_usable() && all.problem().empty(),
              "all processes together are verified");
        test_translation(store, all, both, "both");
    }

    // The build ID also fits a file that was changed, and code that moved.
    DatabaseImage library;
    library.format = rxt::ImageFormat::elf;
    library.name = "library";
    library.digest = digest_of(0x99);
    library.identity = {0xaa, 0xbb};
    library.isas = {rxt::Isa::x86_64};
    library.base = 0x10000;
    library.size = 0x3000;
    MappingChoice choice;
    choice.spaces = {0};
    const Mapping moved(store, library, choice);
    check(moved.state() == MappingState::verified && moved.match() == Match::identity &&
              moved.images() == std::vector<uint32_t>{1, 2, 5} &&
              moved.candidates()[0].images == std::vector<uint32_t>{1, 2},
          "a library that was loaded twice");
    test_translation(store, moved, {{2, 0x500}, {3, 0x501}, {7, 0x500}, {8, 0x501}}, "library");

    // Only one process ran the second program.
    DatabaseImage second = first_program();
    second.digest = digest_of(0x22);
    second.base = 0x400000;
    second.size = 0x2000;
    const Mapping only(store, second);
    check(only.state() == MappingState::verified && only.candidates().size() == 1 &&
              only.selected() == std::vector<size_t>{0},
          "a program of one process needs no choice");
    test_translation(store, only, {{23, 0x1000}, {24, 0x1001}}, "second program");

    // The name alone proves nothing, but the user can decide.
    DatabaseImage renamed = first_program();
    renamed.digest.reset();
    const Mapping suggested(store, renamed);
    check(suggested.state() == MappingState::unmapped && suggested.match() == Match::name &&
              suggested.images() == std::vector<uint32_t>{0, 4} && suggested.candidates().empty() &&
              suggested.problem().find("nothing shows") != std::string::npos,
          "a file with the same name");
    renamed.digest = digest_of(0x77);
    check(Mapping(store, renamed).problem().find("another file") != std::string::npos,
          "another file with the same name");
    choice = {};
    choice.images = {0};
    const Mapping manual(store, renamed, choice);
    check(manual.state() == MappingState::manual && manual.match() == Match::name,
          "a module that the user has chosen");
    test_translation(store, manual, parent, "chosen module");
    choice.images = {0, 4};
    check(Mapping(store, renamed, choice).state() == MappingState::ambiguous,
          "chosen modules of two processes");
    choice.images = {3};
    check(Mapping(store, second, choice).state() == MappingState::verified,
          "a choice that the recording proves");

    // An address of the user belongs to every process that has it.
    choice = {};
    choice.base = 0x558123400000;
    check(Mapping(store, renamed, choice).state() == MappingState::ambiguous,
          "an address of two processes");
    choice.spaces = {2};
    const Mapping placed(store, renamed, choice);
    check(placed.state() == MappingState::manual && placed.match() == Match::none,
          "a chosen address");
    test_translation(store, placed, child, "chosen address of the child");
    choice.spaces.clear();
    choice.wants_all = true;
    test_translation(store, Mapping(store, renamed, choice), both, "chosen address of both");
    choice = {};
    choice.base = 0x123000;
    test_translation(store, Mapping(store, renamed, choice), {}, "an address that never ran");

    // What does not fit.
    renamed = first_program();
    renamed.isas = {rxt::Isa::aarch64};
    check(Mapping(store, renamed).state() == MappingState::unmapped &&
              Mapping(store, renamed).problem().find("processor") != std::string::npos,
          "a program for another processor");
    renamed = first_program();
    renamed.format = rxt::ImageFormat::pe;
    check(Mapping(store, renamed).match() == Match::none, "a program of another format");
    renamed = first_program();
    renamed.size = 0;
    check(Mapping(store, renamed).state() == MappingState::unmapped, "an empty database");
    const auto refuses = [&](MappingChoice wrong)
    { return is_refused([&] { Mapping(store, first_program(), wrong); }); };
    check(refuses({{6}, {}, {}, false}), "a module that does not exist");
    check(refuses({{}, {}, {3}, false}), "an address space that does not exist");
    check(refuses({{}, {}, {1}, false}), "an address space without the program");
    check(refuses({{0}, 0x1000, {}, false}), "a module and an address");

    Mapping stale(store, second);
    stale.set_stale();
    check(!stale.is_usable() && !stale.filter() && !stale.problem().empty(), "a stale mapping");
    test_translation(store, stale, {}, "stale");
}

void test_machine(const std::string &folder)
{
    const Recording recording(folder + "/machine.rxt");
    const Store &store = recording.store;
    DatabaseImage kernel;
    kernel.format = rxt::ImageFormat::elf;
    kernel.name = "vmlinux";
    kernel.digest = digest_of(0x33);
    kernel.isas = {rxt::Isa::aarch64};
    kernel.base = 0xffff800080000000;
    kernel.size = 0x200000;
    // Every address space has the same kernel.
    const std::map<uint64_t, uint64_t> events = {{1, 0x1000},  {3, 0x1004}, {6, 0x2400},
                                                 {7, 0x1004},  {9, 0x2400}, {10, 0x1004},
                                                 {12, 0x2480}, {13, 0x1000}};
    const Mapping mapping(store, kernel);
    check(mapping.state() == MappingState::verified && mapping.candidates().size() == 1 &&
              !mapping.candidates()[0].space && mapping.candidates()[0].instructions == 8,
          "a kernel needs no choice");
    test_translation(store, mapping, events, "kernel");
    MappingChoice choice;
    kernel.digest.reset();
    choice.base = kernel.base;
    const Mapping placed(store, kernel, choice);
    check(placed.state() == MappingState::manual && placed.candidates().size() == 1,
          "a kernel at a chosen address");
    test_translation(store, placed, events, "kernel at a chosen address");

    // Two programs had the same address, one after the other.
    DatabaseImage program = kernel;
    program.name = "program";
    program.base = 0x10000;
    program.size = 0x1000;
    choice.base = 0x401000;
    const Mapping open(store, program, choice);
    check(open.state() == MappingState::ambiguous && open.candidates().size() == 2 &&
              open.candidates()[0].space == 2u && open.candidates()[1].space == 3u,
          "two programs at the same address are ambiguous");
    choice.spaces = {2};
    test_translation(store, Mapping(store, program, choice), {{4, 0}, {5, 4}}, "one program");
    choice.spaces = {3};
    test_translation(store, Mapping(store, program, choice), {{8, 0}, {11, 0}},
                     "the other program");
    choice = {};
    choice.base = 0x40200000;
    test_translation(store, Mapping(store, program, choice), {{0, 0}, {2, 0}, {14, 0}},
                     "code without translation");
}

void test_code()
{
    using Code = std::vector<uint8_t>;
    const Code recorded = {0xa1, 0x00, 0x10, 0x40, 0x00};
    check(compare_code(recorded, recorded) == CodeMatch::same, "the same code");
    check(compare_code(recorded, {0xa1, 0x00, 0x10, 0x40, 0x00, 0x90}) == CodeMatch::same,
          "more bytes in the database");
    const Code moved = {0xa1, 0x00, 0x10, 0x01, 0x10};
    check(compare_code(recorded, moved) == CodeMatch::different, "different code");
    check(compare_code(recorded, moved, {false, true, true, true, true}) == CodeMatch::relocated,
          "code with an address");
    check(compare_code(recorded, moved, {false, true, true, true}) == CodeMatch::different,
          "a change next to an address");
    check(compare_code(recorded, {0x90}) == CodeMatch::different, "the begin of other code");
    check(compare_code(recorded, {0xa1, 0x00}) == CodeMatch::unknown &&
              compare_code({}, moved) == CodeMatch::unknown,
          "missing code");
}

// The result for scripts is made of names that do not change.
void test_report(const std::string &folder)
{
    const Recording recording(folder + "/programs.rxt");
    MappingChoice choice;
    choice.spaces = {2};
    const Mapping mapping(recording.store, first_program(), choice);
    const std::string digest(64, '1');
    check(
        describe_mapping(recording.store, mapping).json() ==
            "{\"state\":\"verified\",\"match\":\"digest\",\"problem\":null,\"address\":null,"
            "\"modules\":[0,4],\"spaces\":[{\"space\":0,\"process\":100,\"root\":null,"
            "\"modules\":[0],\"instructions\":16,\"selected\":false},{\"space\":2,"
            "\"process\":102,\"root\":null,\"modules\":[4],\"instructions\":2,"
            "\"selected\":true}],\"database\":{\"name\":\"first\",\"format\":\"elf\","
            "\"architectures\":[\"x86-64\"],\"base\":\"0x0\",\"size\":\"0x4000\",\"identity\":null,\"digest\":\"" +
                digest + "\"}}",
        "the description of a mapping");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FOLDER\n", argv[0]);
        return 2;
    }
    const std::string folder = argv[1];
    test_identity();
    test_programs(folder);
    test_machine(folder);
    test_code();
    test_report(folder);
    return failures ? 1 : 0;
}
