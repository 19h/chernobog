// Observed values: how places are written, and that counting and listing the
// values of random programs gives the same as looking at one event after the
// other.
#include "trace/calls.hpp"
#include "trace/effects.hpp"
#include "trace/file.hpp"
#include "trace/history.hpp"
#include "trace/rxt/writer.hpp"
#include "trace/state.hpp"
#include "trace/value_report.hpp"

#include <algorithm>
#include <cstdio>
#include <map>

using namespace chernobog::trace;

namespace
{
using Place = ValuePlace::Kind;
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t mixed = (state ^ state >> 30) * 0xbf58476d1ce4e5b9;
        mixed = (mixed ^ mixed >> 27) * 0x94d049bb133111eb;
        return mixed ^ mixed >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
};

template <typename Error, typename Work> bool throws(const Work &work)
{
    try
    {
        work();
    }
    catch (const Error &)
    {
        return true;
    }
    return false;
}

// Names

rxt::Architecture architecture_of(rxt::Isa isa)
{
    rxt::Architecture architecture;
    architecture.isa = isa;
    const auto add = [&](const std::string &prefix, unsigned count, uint16_t bits)
    {
        for (unsigned number = 0; number < count; ++number)
            architecture.add(prefix + std::to_string(number),
                             bits > 64 ? rxt::RegisterClass::vector : rxt::RegisterClass::scalar,
                             bits);
    };
    if (isa == rxt::Isa::x86_64)
    {
        for (const char *const name : {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"})
            architecture.add(name, rxt::RegisterClass::scalar, 64);
        architecture.add("r8", rxt::RegisterClass::scalar, 64);
        add("ymm", 2, 256);
    }
    else if (isa == rxt::Isa::aarch64)
    {
        add("x", 31, 64);
        add("v", 2, 128);
    }
    else if (isa == rxt::Isa::riscv64)
        add("x", 32, 64);
    else
    {
        add("r", 15, 32);
        add("d", 4, 64);
    }
    return architecture;
}

void test_registers()
{
    struct Example
    {
        rxt::Isa isa;
        const char *name, *whole;
        unsigned offset, size;
    };
    // The offset is that from the first byte of the whole register.
    const Example examples[] = {
        {rxt::Isa::x86_64, "rax", "rax", 0, 8},      {rxt::Isa::x86_64, "eax", "rax", 0, 4},
        {rxt::Isa::x86_64, "AH", "rax", 1, 1},       {rxt::Isa::x86_64, "bpl", "rbp", 0, 1},
        {rxt::Isa::x86_64, "r8w", "r8", 0, 2},       {rxt::Isa::x86_64, "xmm1", "ymm1", 0, 16},
        {rxt::Isa::x86_64, "ymm1", "ymm1", 0, 32},   {rxt::Isa::aarch64, "w3", "x3", 0, 4},
        {rxt::Isa::aarch64, "lr", "x30", 0, 8},      {rxt::Isa::aarch64, "q1", "v1", 0, 16},
        {rxt::Isa::aarch64, "s1", "v1", 0, 4},       {rxt::Isa::riscv64, "a0", "x10", 0, 8},
        {rxt::Isa::riscv64, "t6", "x31", 0, 8},      {rxt::Isa::riscv64, "s2", "x18", 0, 8},
        {rxt::Isa::aarch32, "lr", "r14", 0, 4},      {rxt::Isa::aarch32, "s3", "d1", 4, 4},
        {rxt::Isa::aarch32, "q1", "d2", 0, 16},      {rxt::Isa::x86_64, "xmm1[0,8]", "ymm1", 0, 8},
        {rxt::Isa::x86_64, "eax[2,2]", "rax", 2, 2},
    };
    for (const Example &example : examples)
    {
        const rxt::Architecture architecture = architecture_of(example.isa);
        const RegisterPart part = find_register(architecture, example.name);
        const RegisterPart whole = find_register(architecture, example.whole);
        check(part.cell == whole.cell && !whole.offset && part.offset == example.offset &&
                  part.size == example.size,
              std::string("the register ") + example.name);
    }
    const rxt::Architecture x86 = architecture_of(rxt::Isa::x86_64);
    check(throws<std::invalid_argument>([&] { find_register(x86, "w0"); }),
          "a register of another instruction set");
    check(throws<UnavailableError>([&] { find_register(x86, "r9d"); }),
          "a register that is not recorded");
    const rxt::Architecture arm = architecture_of(rxt::Isa::aarch32);
    check(throws<UnavailableError>([&] { find_register(arm, "q2"); }),
          "a register whose parts are not recorded");
    const RegisterPart upper = find_register(x86, "xmm1[0x9,4]");
    check(upper.cell == find_register(x86, "xmm1").cell + 1 && upper.offset == 1 && upper.size == 4,
          "bytes in the middle of a register");
    using rxt::Isa;
    check(name_first_bytes(Isa::x86_64, "xmm1", 8) == "xmm1[0,8]" &&
              name_first_bytes(Isa::x86_64, "ESI", 4) == "esi" &&
              name_first_bytes(Isa::riscv64, "a0", 4) == "a0[0,4]" &&
              name_first_bytes(Isa::aarch32, "SP", 4) == "sp" &&
              name_first_bytes(Isa::x86_64, "al", 4).empty() &&
              name_first_bytes(Isa::aarch64, "xmm1", 8).empty(),
          "names of the first bytes");
    struct Layout
    {
        Isa isa;
        const char *name;
        uint16_t bits;
        // The usual name, the parts and the first field.
        const char *text;
    };
    const Layout layouts[] = {
        {Isa::x86_64, "rcx", 64, " ecx+0,4 cx+0,2 cl+0,1 ch+1,1"},
        {Isa::x86_64, "r9", 64, " r9d+0,4 r9w+0,2 r9b+0,1"},
        {Isa::x86_64, "ymm3", 256, " xmm3+0,16"},
        {Isa::x86_64, "rflags", 64, " ID"},
        {Isa::x86_64, "fs_base", 64, ""},
        {Isa::aarch64, "x30", 64, "lr w30+0,4"},
        {Isa::aarch64, "x8", 64, " w8+0,4"},
        {Isa::aarch64, "sp", 64, " wsp+0,4"},
        {Isa::aarch64, "v2", 128, " d2+0,8 s2+0,4 h2+0,2 b2+0,1"},
        {Isa::aarch64, "pstate", 64, " N"},
        {Isa::riscv64, "x8", 64, "s0"},
        {Isa::riscv64, "f10", 64, "fa0"},
        {Isa::riscv64, "fcsr", 32, " FRM"},
        {Isa::aarch32, "r13", 32, "sp"},
        {Isa::aarch32, "r11", 32, ""},
        {Isa::aarch32, "d1", 64, " s2+0,4 s3+4,4"},
        {Isa::aarch32, "d16", 64, ""},
        {Isa::aarch32, "cpsr", 32, " N"},
    };
    for (const Layout &example : layouts)
    {
        rxt::Register entry;
        entry.name = example.name;
        entry.bits = example.bits;
        const RegisterLayout layout = describe_layout(example.isa, entry);
        std::string text = layout.usual_name;
        for (const NamedPart &part : layout.parts)
            text += ' ' + part.name + '+' + std::to_string(part.offset) + ',' +
                    std::to_string(part.size);
        unsigned end = example.bits;
        for (const BitField &field : layout.fields)
        {
            check(field.count && field.first + field.count <= end, "fields do not overlap");
            end = field.first;
        }
        if (!layout.fields.empty())
            text += std::string(" ") + layout.fields.front().name;
        check(text == example.text,
              std::string("the layout of ") + example.name + " is \"" + text + '"');
    }
}

void test_places()
{
    const rxt::Architecture x86 = architecture_of(rxt::Isa::x86_64);
    const auto parse = [&](const std::string &text) { return parse_place(x86, text); };
    const uint16_t rbp = find_register(x86, "rbp").cell;
    check(parse("eax").kind == Place::before && parse("eax").part.size == 4 &&
              parse("eax:before").kind == Place::before && parse("al:after").kind == Place::after &&
              parse("al:after").part.size == 1 && parse("rax:returned").kind == Place::returned &&
              parse("xmm0[8,4]:after").kind == Place::after &&
              parse("xmm0[8,4]:after").part.size == 4 && parse("eax[0,1]").part.size == 1,
          "places in registers");
    check(parse("read").kind == Place::read && !parse("read").number &&
              parse("write:2").kind == Place::write && parse("write:2").number == 2u &&
              parse("read-address").kind == Place::read_address &&
              parse("write-address:0").kind == Place::write_address &&
              parse("write-address:0").number == 0u && parse("next").kind == Place::next,
          "places that an instruction uses");
    const auto is_memory = [&](const std::string &text, Place kind, std::optional<uint16_t> base,
                               uint64_t address, unsigned size)
    {
        const ValuePlace place = parse(text);
        return place.kind == kind && place.memory && place.memory->base == base &&
               place.memory->address == address && place.memory->size == size && !place.number;
    };
    check(is_memory("read[rbp-0x8,4]", Place::read, rbp, uint64_t(-8), 4) &&
              is_memory("write[rbp+16,64]", Place::write, rbp, 16, 64) &&
              is_memory("write[rbp,1]", Place::write, rbp, 0, 1) &&
              is_memory("read[0x404040,8]", Place::read, std::nullopt, 0x404040, 8),
          "places in named memory");
    for (const char *const text : {"",
                                   "eaxx",
                                   "rax:later",
                                   "rax:",
                                   "read:",
                                   "read:x",
                                   "read:0x100000000",
                                   "read[rbp-8]",
                                   "read[rbp-8,0]",
                                   "read[rbp-8,65]",
                                   "read[rbp-8,4",
                                   "read[rbp-,4]",
                                   "read[bpl,4]",
                                   "read[ymm0,4]",
                                   "read-address[rbp,4]",
                                   "next:1",
                                   "read[,4]",
                                   "[rbp,4]",
                                   "eax[0,5]",
                                   "eax[4,1]",
                                   "eax[0,0]",
                                   "eax[1]",
                                   "eax[0,2",
                                   "eax[0,2]:later",
                                   "eax[0,2][0,1]",
                                   "xmm0[0xffffffffffffffff,2]"})
        check(throws<std::invalid_argument>([&] { parse(text); }),
              std::string("refuses the place \"") + text + "\"");
    check(throws<UnavailableError>([&] { parse("r9:after"); }), "a place that is not recorded");

    // The architecture has these registers, but the recording lacks something.
    rxt::Config config;
    config.architecture = x86;
    config.capabilities = uint64_t(rxt::Capability::vectors) | uint64_t(rxt::Capability::writes);
    for (const char *const text : {"xmm0", "write", "write-address", "write[0x1000,4]"})
        check(find_obstacle(config, parse(text)).empty(),
              std::string("the recording has the place ") + text);
    for (const char *const text : {"eax", "eax:after", "eax:returned", "xmm0:returned", "read",
                                   "read-address", "write[rbp,4]", "next"})
        check(!find_obstacle(config, parse(text)).empty(),
              std::string("the recording does not have the place ") + text);
    check(throws<UnavailableError>([&] { check_places(config, {parse("next"), parse("eax")}); }),
          "nothing is recorded");
    check_places(config, {parse("next"), parse("xmm0")});
}

// Programs

constexpr uint64_t image_bases[] = {0x10000, 0x7f0000};
constexpr uint64_t outside = 0x400000;

// Instructions that can be at each of the offsets.
const std::vector<std::vector<uint8_t>> &codes_at(uint64_t offset)
{
    static const std::map<uint64_t, std::vector<std::vector<uint8_t>>> codes{
        {0, {{0x90}, {0x91}}},
        {1, {{0xe8, 0, 0, 0, 0}, {0xe8, 1, 0, 0, 0}}},
        {6, {{0xff, 0xd0}, {0xff, 0xd1}}},
        {8, {{0x74, 0xfc}, {0x75, 0xfc}}},
        {10, {{0xff, 0xe0}, {0xff, 0xe1}}},
        // This one does not change.
        {12, {{0x0f, 0x05}}},
        {14, {{0xc3}, {0x90}}},
        {15, {{0x90}, {0x91}}}};
    return codes.at(offset);
}
constexpr uint64_t offsets[] = {0, 1, 6, 8, 10, 12, 14, 15};

// Runs instructions in a random order. All values are small, so that some of
// them occur often.
class Program
{
  public:
    Program(rxt::RecordingWriter &file, uint32_t number, uint64_t seed)
        : writer_(file, "", 1), random_{seed}
    {
        payload_ = {100 + number, number};
        tell(rxt::system_code::process);
        load(0, image_bases[number % 2]);
    }
    void step()
    {
        if (!random_.below(6))
            happen();
        if (!random_.below(12))
            tell_outcome();
        for (uint64_t count = random_.below(12) ? random_.below(3) : 9; count; --count)
            access();
        for (uint64_t count = random_.below(4); count; --count)
        {
            const uint16_t cell = uint16_t(random_.below(4));
            const uint64_t value = cell ? value_of() : 0x5000 + 8 * random_.below(3);
            writer_.change(cell, cell == 1 ? uint32_t(value) : value);
            if (!cell)
                base_ = value;
        }
        const uint64_t base = random_.below(8) ? base_of_image_ : outside;
        // Mostly calls and returns.
        const uint64_t offset = offsets[random_.below(std::size(offsets))];
        const auto &codes = codes_at(offset);
        const std::vector<uint8_t> &code = codes[random_.below(6) ? 0 : codes.size() - 1];
        writer_.instruction(writer_.site(base + offset, offset == 15 ? uint8_t(32) : uint8_t(64),
                                         {code.data(), code.size()}));
    }
    void finish() { writer_.finish(rxt::EndReason::completed, ""); }

  private:
    uint64_t value_of()
    {
        const uint64_t small = random_.below(5);
        return random_.below(4) ? small : uint64_t(0) - small;
    }
    void tell(uint16_t code)
    {
        Output payload;
        for (const uint64_t number : payload_)
            payload.varint(number);
        writer_.system_event(code, std::move(payload));
    }
    void tell_outcome()
    {
        payload_ = {1 + random_.below(4)};
        tell(uint16_t(rxt::EventCode::outcome));
    }
    void load(uint64_t number, uint64_t base)
    {
        Output module;
        for (const uint64_t field : {number, base, uint64_t(0x1000), uint64_t(0), uint64_t(1),
                                     uint64_t(rxt::ImageFormat::elf)})
            module.varint(field);
        module.data({});
        module.data({});
        module.text("/bin/program");
        writer_.system_event(rxt::system_code::loaded, std::move(module));
        base_of_image_ = base;
        image_ = number;
    }
    // Something other than an instruction.
    void happen()
    {
        switch (random_.below(8))
        {
        case 0:
            writer_.switch_to(1 + random_.below(3));
            return;
        case 1:
            writer_.gap(random_.below(2) ? std::optional<uint64_t>(5) : std::nullopt);
            return;
        case 2:
            writer_.forget_registers();
            return;
        case 3:
            writer_.memory_unknown(0x5000, 0x20);
            return;
        case 4:
        {
            const uint8_t bytes[] = {1, 2, 3, 4};
            writer_.memory(0x5000 + random_.below(16), {bytes, 4});
            return;
        }
        case 5:
            // The image moves.
            payload_ = {image_};
            tell(rxt::system_code::unloaded);
            load(image_ + 1, image_bases[random_.below(2)]);
            return;
        case 6:
            payload_ = {1 + random_.below(3), 1, 5, 0, 9};
            tell(rxt::system_code::returned);
            return;
        default:
            payload_ = {uint64_t(1 + random_.below(3))};
            tell(rxt::system_code::resumed);
        }
    }
    void access()
    {
        const bool is_write = random_.below(2), is_near = random_.below(5);
        const uint64_t address = (is_near ? base_ : 0x9000) + random_.below(8);
        const unsigned size = unsigned(1 + random_.below(8));
        if (random_.below(12))
        {
            const uint64_t value = value_of();
            writer_.access(is_write, address, size,
                           size < 8 ? value & ((uint64_t(1) << 8 * size) - 1) : value);
        }
        else
            writer_.unknown_access(is_write, address, random_.below(3) ? size : 100);
    }

    // Otherwise a vector of programs copies them on systems whose maps can throw when
    // they are moved, which does not compile.
    static_assert(!std::is_copy_constructible_v<rxt::LaneWriter>, "writers only move");

    rxt::LaneWriter writer_;
    Random random_;
    std::vector<uint64_t> payload_;
    uint64_t base_ = 0x5000, base_of_image_ = 0, image_ = 0;
};

// Looks at one event.
class Observer
{
  public:
    Observer(const Store &store, const Filter &filter)
        : store_(store), effects_(store), settings_(store), images_(filter.images)
    {
    }

    void go_to(uint64_t event)
    {
        execution_ = store_.execution(event);
        if (store_.recording().config().has(rxt::Capability::registers))
            registers_ = store_.states().registers(event);
        accesses_ = effects_.read(event).accesses;
        base_ = 0;
        size_ = ~uint64_t(0);
        if (images_.empty())
            return;
        const Setting setting = settings_.setting(event);
        const std::optional<uint32_t> image = settings_.image(execution_, setting);
        const rxt::Module &module = store_.history().images()[*image].module;
        base_ = module.base;
        size_ = module.size;
    }
    uint64_t address() const { return execution_.form->address - base_; }

    // Has no value when the state is not `known`.
    std::pair<ValueState, ObservedValue> observe(const Probe &probe) const
    {
        if (probe.code && compare_code(*execution_.form, *probe.code) == CodeMatch::different)
            return {ValueState::different, {}};
        if (!find_obstacle(store_.recording().config(), probe.place).empty())
            return {ValueState::unknown, {}};
        const ValuePlace &place = probe.place;
        switch (place.kind)
        {
        case Place::before:
            return read(registers_.before, place.part);
        case Place::after:
            return is_completed(execution_) ? read(registers_.after, place.part)
                                            : std::pair(ValueState::absent, ObservedValue());
        case Place::returned:
        {
            const Arrival arrival = find_arrival(store_, execution_);
            if (arrival == Arrival::returned)
                return read(registers_.before, place.part);
            return {arrival == Arrival::other ? ValueState::absent : ValueState::unknown, {}};
        }
        case Place::next:
        {
            const auto next = find_continuation(store_, execution_);
            if (!next)
                return {ValueState::unknown, {}};
            const bool is_relative = next->address - base_ < size_;
            return {
                ValueState::known,
                {bytes_of(is_relative ? next->address - base_ : next->address, 8), is_relative}};
        }
        default:
            return place.memory ? read_named(place) : read_access(place);
        }
    }

  private:
    static std::vector<uint8_t> bytes_of(uint64_t number, unsigned size)
    {
        std::vector<uint8_t> bytes;
        for (unsigned at = 0; at < size; ++at)
            bytes.push_back(uint8_t(number >> 8 * at));
        return bytes;
    }
    std::pair<ValueState, ObservedValue> read(const std::vector<Cells> &registers,
                                              const RegisterPart &part) const
    {
        std::vector<uint8_t> bytes;
        std::vector<bool> known;
        for (const Cells &cells : registers)
            for (const std::optional<uint64_t> &cell : cells)
                for (const uint8_t byte : bytes_of(cell.value_or(0), 8))
                {
                    bytes.push_back(byte);
                    known.push_back(cell.has_value());
                }
        const auto first = 8 * part.cell + part.offset;
        if (std::find(known.begin() + 8 * part.cell, known.begin() + 8 * part.end_cell(), false) !=
            known.begin() + 8 * part.end_cell())
            return {ValueState::unknown, {}};
        return {ValueState::known,
                {{bytes.begin() + first, bytes.begin() + first + part.size}, false}};
    }
    std::pair<ValueState, ObservedValue> read_access(const ValuePlace &place) const
    {
        const bool is_write = place.kind == Place::write || place.kind == Place::write_address;
        std::vector<const MemoryAccess *> fitting;
        for (const MemoryAccess &access : accesses_)
            if (access.write == is_write)
                fitting.push_back(&access);
        const size_t number = place.number.value_or(0);
        if (number >= fitting.size())
            return {ValueState::absent, {}};
        if (!place.number && fitting.size() > 1)
            return {ValueState::unknown, {}};
        const MemoryAccess &access = *fitting[number];
        if (place.kind == Place::read_address || place.kind == Place::write_address)
            return {ValueState::known, {bytes_of(access.address, is_narrow() ? 4 : 8), false}};
        if (!access.bytes)
            return {ValueState::unknown, {}};
        return {ValueState::known, {*access.bytes, false}};
    }
    std::pair<ValueState, ObservedValue> read_named(const ValuePlace &place) const
    {
        uint64_t address = base_ + place.memory->address;
        if (place.memory->base)
        {
            const std::optional<uint64_t> base = registers_.before[*place.memory->base][0];
            if (!base)
                return {ValueState::unknown, {}};
            address = *base + place.memory->address;
        }
        if (is_narrow())
            address = uint32_t(address);
        // What the accesses tell about each byte.
        std::vector<std::optional<uint8_t>> bytes(place.memory->size);
        std::vector<bool> used(place.memory->size);
        for (const MemoryAccess &access : accesses_)
            for (uint64_t at = 0; at < access.size; ++at)
            {
                const uint64_t byte = access.address + at - address;
                if (access.write != (place.kind == Place::write) || byte >= bytes.size() ||
                    (used[size_t(byte)] && !access.write))
                    continue;
                used[size_t(byte)] = true;
                bytes[size_t(byte)] = access.bytes
                                          ? std::optional<uint8_t>((*access.bytes)[size_t(at)])
                                          : std::nullopt;
            }
        if (std::find(used.begin(), used.end(), true) == used.end())
            return {ValueState::absent, {}};
        ObservedValue value;
        for (const std::optional<uint8_t> &byte : bytes)
        {
            if (!byte)
                return {ValueState::unknown, {}};
            value.bytes.push_back(*byte);
        }
        return {ValueState::known, value};
    }
    bool is_narrow() const { return execution_.form->mode == 32; }

    const Store &store_;
    EffectReader effects_;
    SettingReader settings_;
    const std::vector<uint32_t> images_;
    Execution execution_;
    RegisterState registers_;
    std::vector<MemoryAccess> accesses_;
    uint64_t base_ = 0, size_ = 0;
};

std::string show(const ValueStatistics &statistics)
{
    return describe_values(statistics, true, 0, 1000).value().json();
}

// Counts what the observer has found.
struct Counts
{
    ValueStatistics all;
    std::vector<ValueCount> values;
    bool is_wide = false;

    void add(ValueState state, const ObservedValue &value, uint64_t event)
    {
        ++(state == ValueState::known     ? all.known
           : state == ValueState::unknown ? all.unknown
           : state == ValueState::absent  ? all.absent
                                          : all.different);
        if (state != ValueState::known)
            return;
        all.first = all.first ? all.first : event;
        all.last = event;
        const uint8_t size = uint8_t(value.bytes.size());
        is_wide |= size > 8;
        if (size <= 8)
        {
            const bool is_negative = value.bytes.back() & 0x80;
            const uint64_t number = value.number();
            const int64_t with_sign =
                int64_t(is_negative && size < 8 ? number | ~uint64_t(0) << 8 * size : number);
            if (!all.range)
                all.range = {number, number, with_sign, with_sign, size};
            all.range = {std::min(all.range->lowest, number), std::max(all.range->highest, number),
                         std::min(all.range->lowest_signed, with_sign),
                         std::max(all.range->highest_signed, with_sign),
                         std::max(all.range->size, size)};
        }
        // Numbers are the same with leading zeros, but longer values are bytes.
        const auto is_same = [&](const ValueCount &entry)
        {
            return size > 8 || entry.value.bytes.size() > 8
                       ? entry.value == value
                       : entry.value.number() == value.number() &&
                             entry.value.is_relative == value.is_relative;
        };
        const auto found = std::find_if(values.begin(), values.end(), is_same);
        if (found == values.end())
        {
            values.push_back({value, 1, event});
            return;
        }
        ++found->count;
        if (found->value.bytes.size() < size)
            found->value.bytes = value.bytes;
    }
    ValueStatistics finish(size_t most_values)
    {
        if (is_wide)
            all.range.reset();
        if (values.size() <= most_values)
            all.values = values;
        return all;
    }
};

bool are_equal(const ValueStatistics &one, const ValueStatistics &other)
{
    const auto are_same = [](const ValueCount &entry, const ValueCount &wanted)
    {
        return entry.value == wanted.value && entry.count == wanted.count &&
               entry.first == wanted.first;
    };
    const auto facts = [](const ValueStatistics &all)
    {
        const ValueStatistics::Range range = all.range.value_or(ValueStatistics::Range());
        return std::make_tuple(all.known, all.unknown, all.absent, all.different, all.first,
                               all.last, bool(all.range), range.lowest, range.highest,
                               range.lowest_signed, range.highest_signed, range.size,
                               bool(all.values));
    };
    return facts(one) == facts(other) &&
           (!one.values ||
            std::is_permutation(one.values->begin(), one.values->end(), other.values->begin(),
                                other.values->end(), are_same));
}

// How often each kind of place was in each state, where the last ones are for
// named memory and for addresses outside of the image.
size_t seen[10][4];

void note(const ValuePlace &place, ValueState state, const ObservedValue &value)
{
    ++seen[size_t(place.kind)][size_t(state)];
    if (place.memory)
        ++seen[8][size_t(state)];
    if (place.kind == Place::next && state == ValueState::known && !value.is_relative)
        ++seen[9][0];
}

ValuePlace random_place(Random &random)
{
    ValuePlace place;
    place.kind = Place(random.below(8));
    switch (place.kind)
    {
    case Place::before:
    case Place::after:
    case Place::returned:
    {
        const RegisterPart parts[] = {{0, 0, 8}, {1, 0, 4}, {1, 1, 1}, {2, 0, 16}, {2, 4, 8}};
        place.part = parts[random.below(std::size(parts))];
        return place;
    }
    case Place::next:
        return place;
    default:
        if (random.below(2))
            place.number = uint32_t(random.below(3));
        else if (random.below(2) && (place.kind == Place::read || place.kind == Place::write))
        {
            NamedMemory &memory = place.memory.emplace();
            if (random.below(4))
                memory.base = uint16_t(0);
            memory.address = memory.base ? random.below(6) : 0x9000 + random.below(6);
            memory.size = uint8_t(random.below(10) ? 1 + random.below(4) : 20);
        }
        return place;
    }
}

void compare(const Store &store, const Filter &filter, const std::vector<Probe> &probes,
             size_t groups, Random &random, const std::string &name)
{
    // What each event of a wanted instruction has.
    Observer observer(store, filter);
    std::vector<Counts> counts(groups);
    std::vector<std::vector<ValueAt>> values;
    for (const uint64_t event : Query(store, filter).list(0, size_t(store.events())))
    {
        observer.go_to(event);
        std::vector<ValueAt> own;
        for (uint32_t number = 0; number < probes.size(); ++number)
        {
            if (probes[number].address != observer.address())
                continue;
            const auto [state, value] = observer.observe(probes[number]);
            note(probes[number].place, state, value);
            counts[probes[number].group].add(state, value, event);
            own.push_back({event, number, state, value});
        }
        if (!own.empty())
            values.push_back(std::move(own));
    }
    for (const size_t most_values : {usual_values, size_t(4)})
    {
        const std::vector<ValueStatistics> found =
            count_values(store, filter, probes, groups, most_values);
        for (size_t group = 0; group < groups; ++group)
        {
            Counts expected = counts[group];
            const ValueStatistics wanted = expected.finish(most_values);
            if (!check(are_equal(found[group], wanted),
                       name + ": values are counted: " + show(found[group]) + " instead of " +
                           show(wanted)))
                return;
        }
    }
    const auto is_part = [&](const ValueList &list, size_t begin, size_t end)
    {
        size_t at = 0;
        for (; begin < end; ++begin)
            for (const ValueAt &wanted : values[begin])
            {
                if (at == list.values.size())
                    return false;
                const ValueAt &value = list.values[at++];
                if (value.event != wanted.event || value.probe != wanted.probe ||
                    value.state != wanted.state || !(value.value == wanted.value))
                    return false;
            }
        return at == list.values.size();
    };
    for (int round = 0; round < 8; ++round)
    {
        const uint64_t event = random.below(store.events() + 1);
        const size_t limit = size_t(1 + random.below(20));
        const size_t at = size_t(std::partition_point(values.begin(), values.end(),
                                                      [&](const std::vector<ValueAt> &own)
                                                      { return own.front().event < event; }) -
                                 values.begin());
        const ValueList after = list_values(store, filter, probes, event, limit);
        const size_t end = std::min(at + limit, values.size());
        check(is_part(after, at, end) &&
                  after.next == (end < values.size()
                                     ? std::optional<uint64_t>(values[end].front().event)
                                     : std::nullopt),
              name + ": values are listed");
        const ValueList before = list_values_before(store, filter, probes, event, limit);
        const size_t begin = at - std::min(at, limit);
        check(is_part(before, begin, at) &&
                  before.next ==
                      (begin ? std::optional<uint64_t>(values[begin].front().event) : std::nullopt),
              name + ": values are listed backwards");
    }
}

void test_random(uint32_t chunk_instructions, uint64_t seed)
{
    const std::string name = "random program " + std::to_string(seed) + " with chunks of " +
                             std::to_string(chunk_instructions);
    const auto bytes = std::make_shared<std::vector<uint8_t>>();
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::vectors,
          Capability::reads, Capability::writes, Capability::external_writes, Capability::modules,
          Capability::outcomes, Capability::transitions, Capability::external_registers})
        config.capabilities |= uint64_t(capability);
    // Some recordings lack something.
    if (seed % 3 == 0)
        config.capabilities &= ~uint64_t(Capability::writes);
    if (seed % 4 == 0)
        config.capabilities &= ~uint64_t(Capability::transitions);
    config.chunk_instructions = chunk_instructions;
    config.architecture.add("a", rxt::RegisterClass::scalar, 64);
    config.architecture.add("b", rxt::RegisterClass::scalar, 32);
    config.architecture.add("v", rxt::RegisterClass::vector, 128);
    rxt::RecordingWriter file([&](Bytes part)
                              { bytes->insert(bytes->end(), part.begin(), part.end()); }, config);
    std::vector<Program> programs;
    programs.reserve(2);
    for (uint32_t lane = 0; lane < 2; ++lane)
        programs.emplace_back(file, lane, seed * 10 + lane);
    Random random{seed};
    for (int count = 0; count < 3000; ++count)
        programs[random.below(3) ? 0 : 1].step();
    for (Program &program : programs)
        program.finish();
    file.finish();

    const Store store(bytes, {bytes->data(), bytes->size()});
    store.verify();
    const size_t images = store.history().images().size();
    for (int round = 0; round < 6; ++round)
    {
        // With images, their moves do not separate the instructions.
        const bool has_images = round % 3 != 0;
        Filter filter;
        for (uint32_t image = 0; has_images && image < images; ++image)
            if (round % 3 == 1 || random.below(2))
                filter.images.push_back(image);
        if (round >= 3)
            filter.context = 1 + random.below(3);
        std::vector<Probe> probes;
        const size_t groups = size_t(1 + random.below(3));
        for (uint64_t count = 1 + random.below(6); count; --count)
        {
            Probe &probe = probes.emplace_back();
            const uint64_t offset = offsets[random.below(std::size(offsets))];
            probe.address = filter.images.empty() ? image_bases[random.below(2)] + offset : offset;
            probe.place = random_place(random);
            probe.group = uint32_t(random.below(groups));
            if (random.below(2))
            {
                DatabaseCode &code = probe.code.emplace();
                code.bytes = codes_at(offset).front();
                code.bytes.resize(16);
                code.is_known.assign(16, true);
                code.is_fixed.assign(16, false);
            }
        }
        compare(store, filter, probes, groups, random, name + " in round " + std::to_string(round));
    }
}

// What RAX has recorded, with the encodings that only it uses.
void test_fixture(const std::string &folder, const std::string &file)
{
    const auto mapped = MappedFile::open(folder + "/" + file);
    const Store store(mapped, mapped->bytes());
    const rxt::Config &config = store.recording().config();
    Random random{store.events()};
    std::vector<Probe> probes;
    for (int count = 0; count < 40; ++count)
    {
        Probe &probe = probes.emplace_back();
        probe.address = store.execution(random.below(store.events())).form->address;
        probe.group = uint32_t(count % 5);
        const std::vector<rxt::Register> &registers = config.architecture.registers;
        do
            probe.place = random_place(random);
        while (probe.place.memory);
        if (probe.place.kind <= Place::returned)
        {
            if (registers.empty())
                probe.place = {Place::next};
            else
                probe.place.part = find_register(config.architecture,
                                                 registers[random.below(registers.size())].name);
        }
    }
    compare(store, {}, probes, 5, random, file);
}

void test_report()
{
    ValueStatistics statistics;
    statistics.known = 3;
    statistics.absent = 1;
    statistics.first = 5;
    statistics.last = 90;
    statistics.range = {1, 0xffffffff, -1, 1, 4};
    statistics.values = {{{{1, 0, 0, 0}, false}, 2, 5}, {{{0xff, 0xff, 0xff, 0xff}, false}, 1, 7}};
    check(describe_values(statistics, false, 0, 1).value().json() ==
              "{\"schema\":1,\"known\":3,\"unknown\":0,\"absent\":1,\"different\":0,\"distinct\":2,"
              "\"size\":4,\"lowest\":\"0x1\",\"highest\":\"0xffffffff\",\"lowest_signed\":"
              "\"0xffffffff\",\"highest_signed\":\"0x1\",\"first\":5,\"last\":90,\"rows\":[{"
              "\"value\":\"0x1\",\"offset\":null,\"count\":2,\"percent\":66.666,\"first\":5}],"
              "\"next\":1}",
          "a report about counts: " + describe_values(statistics, false, 0, 1).value().json());
    check(describe_values(statistics, false, 1, 9).table.rows.size() == 1 &&
              describe_values(statistics, false, 2, 9).table.rows.empty() &&
              describe_values(statistics, false, ~uint64_t(0), 9).table.rows.empty(),
          "a report that begins later");
    ValueList list;
    std::vector<uint8_t> wide(16);
    wide[15] = 0x12;
    list.values = {{3, 0, ValueState::known, {{0x34, 0x12}, true}},
                   {3, 1, ValueState::absent, {}},
                   {9, 0, ValueState::known, {wide, false}}};
    list.next = 12;
    check(describe_values(list, true).value().json() ==
              "{\"schema\":1,\"rows\":[{\"event\":3,\"place\":0,\"state\":\"known\",\"value\":null,"
              "\"offset\":\"0x1234\"},{\"event\":3,\"place\":1,\"state\":\"absent\",\"value\":null,"
              "\"offset\":null},{\"event\":9,\"place\":0,\"state\":\"known\",\"value\":"
              "\"0x12000000000000000000000000000000\",\"offset\":null}],\"next\":12}",
          "a report about a history: " + describe_values(list, true).value().json());
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FOLDER\n", argv[0]);
        return 2;
    }
    test_registers();
    test_places();
    test_report();
    for (uint64_t seed = 1; seed <= 8; ++seed)
        for (const uint32_t chunk : {1, 7, 100, 5000})
            test_random(chunk, seed);
    for (size_t kind = 0; kind < std::size(seen); ++kind)
        for (size_t state = 0; state < std::size(seen[kind]); ++state)
        {
            const bool is_possible =
                kind == 9 ? !state
                          : state != size_t(ValueState::absent) ||
                                (Place(kind) != Place::before && Place(kind) != Place::next);
            check(is_possible ? seen[kind][state] > 200 : !seen[kind][state],
                  "place " + std::to_string(kind) + " was in state " + std::to_string(state) + " " +
                      std::to_string(seen[kind][state]) + " times");
        }
    for (const char *const file : {"x86_64.rxt", "aarch64.rxt", "riscv64.rxt", "memory.rxt",
                                   "contexts.rxt", "machine.rxt", "checkpoints.rxt"})
        test_fixture(argv[1], file);
    return failures ? 1 : 0;
}
