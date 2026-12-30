#include "trace/effects.hpp"
#include "trace/import.hpp"
#include "trace/query.hpp"
#include "trace/report.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <map>
#include <set>
#include <system_error>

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

using Memory = std::vector<uint8_t>;

std::shared_ptr<const Store> open(const std::shared_ptr<Memory> &memory)
{
    return std::make_shared<const Store>(memory, Bytes(memory->data(), memory->size()));
}

// What a lane is told to write.
struct ExpectedAccess
{
    bool write, known;
    uint64_t address, size, value;
};
struct ExpectedInstruction
{
    uint64_t context = 0, address = 0;
    uint8_t mode = 0;
    std::vector<uint8_t> bytes;
    bool after_gap = false;
    std::map<uint16_t, uint64_t> changes;
    std::vector<ExpectedAccess> accesses;
    // Registers after the instruction.
    std::vector<std::optional<uint64_t>> registers;
};

constexpr uint16_t test_cells = 6;

rxt::Config test_config(uint32_t chunk_instructions)
{
    rxt::Config config;
    config.architecture.add("a", rxt::RegisterClass::scalar, 64);
    config.architecture.add("b", rxt::RegisterClass::scalar, 32);
    config.architecture.add("f", rxt::RegisterClass::flags, 64);
    config.architecture.add("v", rxt::RegisterClass::vector, 160);
    config.capabilities = uint64_t(rxt::Capability::registers) | uint64_t(rxt::Capability::flags) |
                          uint64_t(rxt::Capability::vectors) | uint64_t(rxt::Capability::reads) |
                          uint64_t(rxt::Capability::writes) |
                          uint64_t(rxt::Capability::instruction_bytes);
    config.chunk_instructions = chunk_instructions;
    config.properties = {{"name", "value"}, {"empty", ""}};
    return config;
}

// Makes a lane and keeps what it should contain.
class LaneModel
{
  public:
    LaneModel(rxt::RecordingWriter &file, const std::string &name, uint64_t context, uint64_t seed)
        : writer_(file, name, context), random_{seed}, context_(context)
    {
        registers_[context].resize(test_cells);
    }
    void step()
    {
        const uint64_t kind = random_.below(200);
        if (kind == 0)
        {
            writer_.gap(random_.below(2) ? std::optional<uint64_t>(random_.below(1000))
                                         : std::nullopt);
            gap_ = true;
        }
        else if (kind == 1)
        {
            writer_.forget_registers();
            registers_[context_].assign(test_cells, std::nullopt);
        }
        else if (kind < 5)
        {
            const std::vector<uint8_t> bytes(1 + random_.below(40), uint8_t(random_.next()));
            writer_.memory(address(), {bytes.data(), bytes.size()});
        }
        else if (kind < 7)
            writer_.memory_unknown(address(), 1 + random_.below(kind == 5 ? 100 : 5000000));
        else if (kind < 11)
        {
            context_ = 20 + random_.below(3);
            registers_[context_].resize(test_cells);
            writer_.switch_to(context_);
        }
        instruction();
    }
    void finish() { writer_.finish(rxt::EndReason::unknown, "a detail"); }
    const std::vector<ExpectedInstruction> &instructions() const { return expected_; }

  private:
    // Few places, so that reads often find what was written.
    uint64_t address()
    {
        const uint64_t base = random_.below(8) ? 0x7ff0 : 0xffffffffffb00000;
        return base + random_.below(64) + 4096 * random_.below(3);
    }
    void instruction()
    {
        ExpectedInstruction entry;
        const uint64_t place = random_.below(random_.below(50) ? 20 : 2000);
        entry.context = context_;
        entry.address = 0x1000 + 4 * place;
        entry.mode = uint8_t(place % 7 ? 64 : random_.below(3));
        // Some code changes.
        entry.bytes.assign(place % 5, uint8_t(place % 11 ? place : random_.below(3)));
        entry.after_gap = gap_;
        gap_ = false;
        const uint32_t site =
            writer_.site(entry.address, entry.mode, {entry.bytes.data(), entry.bytes.size()});
        const uint64_t accesses = random_.below(3) ? 0 : random_.below(random_.below(9) ? 4 : 14);
        for (uint64_t count = 0; count < accesses; ++count)
        {
            ExpectedAccess access{};
            access.write = random_.below(2);
            access.known = random_.below(10);
            access.address = address();
            access.size = access.known ? 1 + random_.below(8) : 1 + random_.below(3000);
            access.value = random_.below(4) ? random_.below(3) : random_.next();
            if (access.known)
            {
                writer_.access(access.write, access.address, unsigned(access.size), access.value);
                access.value &= ~uint64_t(0) >> (64 - 8 * access.size);
            }
            else
                writer_.unknown_access(access.write, access.address, access.size);
            entry.accesses.push_back(access);
        }
        for (uint16_t cell = 0; cell < test_cells; ++cell)
            if (!random_.below(place % 2 ? 100 : 5))
            {
                const uint64_t value = random_.below(2) ? random_.below(100) : random_.next();
                writer_.change(cell, value);
                entry.changes[cell] = value;
                registers_[context_][cell] = value;
            }
        entry.registers = registers_[context_];
        writer_.instruction(site);
        expected_.push_back(std::move(entry));
    }

    rxt::LaneWriter writer_;
    Random random_;
    bool gap_ = false;
    uint64_t context_;
    // Of each context
    std::map<uint64_t, std::vector<std::optional<uint64_t>>> registers_;
    std::vector<ExpectedInstruction> expected_;
};

bool same_access(const MemoryAccess &found, const ExpectedAccess &expected)
{
    if (found.write != expected.write || found.address != expected.address ||
        found.size != expected.size || found.bytes.has_value() != expected.known)
        return false;
    for (size_t byte = 0; expected.known && byte < expected.size; ++byte)
        if ((*found.bytes)[byte] != uint8_t(expected.value >> (8 * byte)))
            return false;
    return true;
}

std::set<size_t> changed_registers(const ExpectedInstruction &entry,
                                   const rxt::Architecture &architecture)
{
    std::set<size_t> changed;
    for (const auto &change : entry.changes)
        for (size_t number = 0; number < architecture.registers.size(); ++number)
        {
            const rxt::Register &candidate = architecture.registers[number];
            if (change.first >= candidate.cell && change.first < candidate.cell + candidate.cells())
                changed.insert(number);
        }
    return changed;
}

bool matches(const Filter &filter, const ExpectedInstruction &entry,
             const rxt::Architecture &architecture)
{
    const std::set<size_t> changed = changed_registers(entry, architecture);
    const bool changes = std::any_of(filter.registers.begin(), filter.registers.end(),
                                     [&](size_t number) { return changed.count(number) != 0; });
    const auto is_wanted = [&](const ExpectedAccess &access)
    {
        // No access of the test wraps around the end of the address space.
        for (const AccessRange &range : filter.accesses)
            if ((access.write ? range.writes : range.reads) &&
                access.address <= range.addresses.last &&
                access.address + (access.size - 1) >= range.addresses.first)
                return true;
        return false;
    };
    return (filter.registers.empty() || changes) &&
           (filter.accesses.empty() ||
            std::any_of(entry.accesses.begin(), entry.accesses.end(), is_wanted));
}

void compare_filters(const Store &store, const std::vector<ExpectedInstruction> &expected,
                     Random &random, const std::string &name)
{
    const rxt::Architecture &architecture = store.recording().config().architecture;
    Filter filter;
    filter.lane = 0;
    const std::vector<uint64_t> events = Query(store, filter).list(0, ~size_t(0) >> 1);
    if (events.size() != expected.size())
        return check(false, name + " has another number of instructions");
    for (int round = 0; round < 40; ++round)
    {
        filter.registers.clear();
        filter.accesses.clear();
        if (random.below(2))
            filter.registers.push_back(size_t(random.below(architecture.registers.size())));
        for (uint64_t count = random.below(3); count; --count)
        {
            AccessRange range;
            range.addresses.first =
                random.below(10) ? 0x7ff0 + random.below(9000) : 0xffffffffffb00000;
            range.addresses.last = range.addresses.first + random.below(random.below(2) ? 8 : 5000);
            range.reads = random.below(3);
            range.writes = !range.reads || random.below(2);
            filter.accesses.push_back(range);
        }
        std::vector<uint64_t> wanted;
        for (size_t at = 0; at < expected.size(); ++at)
            if (matches(filter, expected[at], architecture))
                wanted.push_back(events[at]);
        const Query query(store, filter);
        check(query.list(0, expected.size()) == wanted && query.count() == wanted.size(),
              name + ": instructions with certain effects");
    }
}

void compare(const Store &store, uint32_t lane, const std::vector<ExpectedInstruction> &expected,
             const std::string &name)
{
    const rxt::Architecture &architecture = store.recording().config().architecture;
    Filter filter;
    filter.lane = lane;
    const std::vector<uint64_t> events = Query(store, filter).list(0, ~size_t(0) >> 1);
    if (events.size() != expected.size())
        return check(false, name + " has another number of instructions");
    EffectReader reader(store);
    size_t wrong = 0;
    for (size_t at = 0; at < expected.size(); ++at)
    {
        const ExpectedInstruction &entry = expected[at];
        const Execution execution = store.execution(events[at]);
        bool same = execution.instruction == at && execution.context == entry.context &&
                    execution.form->address == entry.address &&
                    execution.form->mode == entry.mode && execution.form->bytes == entry.bytes &&
                    execution.after_gap == entry.after_gap;
        const Effects effects = reader.read(events[at]);
        same = same && std::equal(effects.accesses.begin(), effects.accesses.end(),
                                  entry.accesses.begin(), entry.accesses.end(), same_access);
        const std::set<size_t> changed = changed_registers(entry, architecture);
        same = same && changed.size() == effects.registers.size();
        for (const RegisterChange &change : effects.registers)
        {
            same = same && changed.count(change.number);
            const rxt::Register &entry_register = architecture.registers[change.number];
            for (size_t cell = 0; cell < change.cells.size(); ++cell)
                same = same && change.cells[cell] == entry.registers[entry_register.cell + cell];
        }
        wrong += !same;
    }
    check(!wrong, name + ": " + std::to_string(wrong) + " instructions differ");
}

void test_writer(uint64_t seed, uint32_t chunk_instructions, size_t instructions)
{
    const std::string name = "written recording " + std::to_string(seed);
    const auto memory = std::make_shared<Memory>();
    rxt::RecordingWriter file([&](Bytes bytes)
                              { memory->insert(memory->end(), bytes.begin(), bytes.end()); },
                              test_config(chunk_instructions));
    std::deque<LaneModel> lanes;
    lanes.emplace_back(file, "first", 7, seed);
    lanes.emplace_back(file, "", rxt::unknown_context, seed + 1);
    Random random{seed + 2};
    for (size_t count = 0; count < instructions; ++count)
        lanes[random.below(3) ? 0 : 1].step();
    // The last lane stays empty.
    lanes.emplace_back(file, "empty", 9, seed + 3);
    for (LaneModel &lane : lanes)
        lane.finish();
    file.finish();

    const std::shared_ptr<const Store> store = open(memory);
    const rxt::Recording &recording = store->recording();
    check(recording.verify(nullptr), name + " verifies");
    check(recording.directory().finished && !recording.is_complete(), name + " ends openly");
    check(store->events() == instructions, name + " has all instructions");
    check(recording.config().properties.size() == 2 && recording.config().architecture.flags == 2,
          name + " has its configuration");
    for (uint32_t lane = 0; lane < lanes.size(); ++lane)
        compare(*store, lane, lanes[lane].instructions(), name + " lane " + std::to_string(lane));
    compare_filters(*store, lanes[0].instructions(), random, name);
    check(recording.lanes()[0].name == "first" && recording.lanes()[0].end->detail == "a detail",
          name + " has its texts");
    std::map<uint64_t, uint64_t> in_contexts, expected;
    for (const ContextSummary &context : summarize(*store).contexts)
        if (!context.lane)
            in_contexts[context.context] = context.instructions;
    for (const ExpectedInstruction &entry : lanes[0].instructions())
        ++expected[entry.context];
    check(in_contexts == expected && expected.size() > 1, name + " counts its contexts");

    // Without the directory, the pages in front of it still tell everything.
    size_t cut = size_t(recording.directory().end);
    const rxt::Recording recovered = rxt::Recording::open({memory->data(), cut});
    check(!recovered.directory().finished &&
              recovered.directory().identity == recording.directory().identity &&
              recovered.verify(nullptr),
          name + " can be recovered");
}

struct Imported
{
    std::shared_ptr<const Store> store;
    ImportReport report;

    Value event(uint64_t number) const
    {
        return describe_events(*store, Filter(), number, 1).rows.at(0);
    }
    std::string json(uint64_t event_number, const std::string &member) const
    {
        const Value row = event(event_number);
        const Value *value = row.find(member);
        return value ? value->json() : "none";
    }
    uint64_t omitted(const std::string &what) const
    {
        for (const Omission &omission : report.omissions)
            if (omission.what == what)
                return omission.count;
        return 0;
    }
    // Changes of the mapped memory in a lane, each after the number of
    // instructions before it.
    std::string maps(size_t lane) const
    {
        std::string text;
        uint64_t begin = 0;
        const rxt::Recording &recording = store->recording();
        for (size_t number = 0; number < recording.lanes().at(lane).chunks.size(); ++number)
        {
            const rxt::Chunk chunk = recording.chunk(recording.lanes()[lane], number);
            for (const rxt::Event &event : chunk.events())
            {
                const std::optional<rxt::SystemEvent> change = rxt::decode_system_event(event);
                char line[128] = "";
                if (!change)
                    continue;
                if (const auto *map = std::get_if<rxt::MapEvent>(&*change))
                    std::snprintf(line, sizeof line, "%llu +%llx:%llx %u %s\n",
                                  static_cast<unsigned long long>(begin + event.position),
                                  static_cast<unsigned long long>(map->address),
                                  static_cast<unsigned long long>(map->length),
                                  unsigned(map->access), map->name.c_str());
                else if (const auto *unmap = std::get_if<rxt::UnmapEvent>(&*change))
                    std::snprintf(line, sizeof line, "%llu -%llx:%llx\n",
                                  static_cast<unsigned long long>(begin + event.position),
                                  static_cast<unsigned long long>(unmap->address),
                                  static_cast<unsigned long long>(unmap->length));
                text += line;
            }
            begin += chunk.instructions();
        }
        return text;
    }
};

Imported import_bytes(Bytes bytes)
{
    const std::optional<SourceFormat> format = detect_format(bytes);
    if (!format)
        fail_invalid("unknown format");
    const auto memory = std::make_shared<Memory>();
    Imported result;
    result.report = import_trace(
        bytes, *format, {{"extra", "1"}},
        [&](Bytes part) { memory->insert(memory->end(), part.begin(), part.end()); }, nullptr);
    result.store = open(memory);
    result.store->recording().verify(nullptr);
    return result;
}

Imported import_text(const std::string &text) { return import_bytes({text.data(), text.size()}); }

void test_user_text()
{
    const Imported trace = import_text("INS 0x0000000001002150  x86_64   48 31 ed\n"
                                       "INS 0x0000000001002153  x86_64   0f 05\r\n"
                                       "INS 0x0000000000000000  x86_64   \n"
                                       "INS 0x0000000008048000  i386     90\n");
    check(trace.report.format == SourceFormat::user_text && trace.report.instructions == 4 &&
              trace.report.omissions.empty(),
          "user text is read");
    check(trace.json(0, "address") == "\"0x1002150\"" && trace.json(0, "bytes") == "\"4831ed\"" &&
              trace.json(0, "mode") == "\"64\"",
          "an instruction keeps its address, bytes and mode");
    check(trace.json(2, "bytes") == "null" && trace.json(3, "mode") == "\"32\"",
          "an instruction can lack its bytes");
    check(trace.json(0, "flow") == "\"sequential\"" && trace.json(1, "flow") == "\"system\"" &&
              trace.json(2, "flow") == "null" && trace.json(1, "target") == "null",
          "the type of an instruction follows from its bytes");
    check(trace.json(0, "context") == "null", "lines without a thread leave it unknown");
    check(trace.json(1, "after_gap") == "null" && trace.json(1, "outcome") == "null" &&
              trace.json(1, "registers") == "null" && trace.json(1, "accesses") == "null",
          "user text does not tell more");
    check(!trace.store->recording().is_complete(), "the end of a text is not known");

    const Imported arm = import_text("INS 0x0000000000010000  arm      00 b0 a0 e3\n"
                                     "INS 0x0000000000010004  arm      79 44\n"
                                     "INS 0x0000000000010006  arm      20 f0 0f 0c\n");
    check(arm.json(0, "mode") == "null" && arm.json(1, "mode") == "\"thumb\"" &&
              arm.json(2, "mode") == "\"thumb\"",
          "only certain Thumb instructions get a mode");
    check(arm.json(0, "flow") == "null" && arm.json(1, "flow") == "\"sequential\"",
          "without a mode, the type is not known");

    const Imported threads = import_text("[tid=12] INS 0x0000000000001000  aarch64  1f 20 03 d5\n"
                                         "[tid=3] INS 0x0000000000001000  aarch64  1f 20 03 d5\n"
                                         "garbage\n"
                                         "[tid=12] INS 0x0000000000001004  aarch64  1f 20 03 d5\n"
                                         "[tid=12] INS 0x0000000000001008  riscv64  13 00 00 00\n"
                                         "[tid=12] INS 0x000000000000100c  riscv64  13 00 00 00\n"
                                         "[tid=12] INS 0x0000000000001008  aarch64  1f 20 03 d5\n"
                                         "[tid=3] INS 0x0000000000001004  aarch64  1f 20");
    const std::vector<rxt::Lane> &lanes = threads.store->recording().lanes();
    check(lanes.size() == 2 && lanes[0].name == "thread 12" && lanes[1].name == "thread 3",
          "every thread has a lane");
    check(threads.report.instructions == 4 &&
              threads.omitted("lines that are not understood") == 1 &&
              threads.omitted("instructions of another instruction set") == 2 &&
              threads.omitted("lines without an end") == 1,
          "what is left out is counted");
    check(threads.json(0, "after_gap") == "null" && threads.json(1, "after_gap") == "true" &&
              threads.json(2, "after_gap") == "true",
          "what is left out makes a gap");
    check(lanes[0].end->detail.find("lines that are not understood: 1, the first at 3") !=
              std::string::npos,
          "the recording says what was left out");
    const std::vector<rxt::Event> &events = threads.store->section(0)->chunk.events();
    check(events.size() == 3 && !events[0].counted && events[1].counted && events[1].value == 2,
          "a gap has its length when it is known");
}

void test_machine_text()
{
    const Imported trace = import_text(
        "[vcpu=1] INS 0x0000000001000000   48 31 c0       | rax = 0x0, rflags = 0x46\n"
        "[vcpu=1] \tXMM3 := 0123456789abcdef_00000000000000ff\n"
        "[vcpu=0] INS 0x0000000001000000   90             | \n"
        "[vcpu=1] INS 0x0000000001000003   90             | \n"
        "[vcpu=1] Write *(UINT32*)0x7ffff000 = 0x00000012\n"
        "[vcpu=1] Read 0x12 = *(UINT8*)0x7ffff000\n"
        "[vcpu=1] INS 0x0000000001000004   90             | rsp = 0xfffffffffffffff8\n");
    check(trace.report.format == SourceFormat::machine_text && trace.report.instructions == 4 &&
              trace.report.omissions.empty(),
          "machine text is read");
    check(trace.json(0, "registers") == "{\"rax\":\"0x0\",\"rflags\":\"0x46\","
                                        "\"xmm3\":\"0x0123456789abcdef00000000000000ff\"}",
          "changed registers belong to their instruction");
    check(trace.json(1, "registers") == "{}" && trace.json(1, "accesses") == "null",
          "no change differs from no knowledge");
    check(trace.json(2, "registers") == "{\"rsp\":\"0xfffffffffffffff8\"}" &&
              trace.json(2, "context") == "1" && trace.json(3, "context") == "0",
          "CPUs are told apart");
    check(trace.json(0, "mode") == "null", "the mode of machine text is not known");
    const std::vector<rxt::Event> &events = trace.store->section(0)->chunk.events();
    check(events.size() == 2 && events[0].code == rxt::EventCode::memory &&
              events[0].position == 2 && events[0].value == 0x7ffff000 &&
              events[0].bytes.size == 4 && events[0].bytes[0] == 0x12,
          "observed memory is kept");
    const rxt::Config &config = trace.store->recording().config();
    check(!config.has(rxt::Capability::flags) && !config.has(rxt::Capability::transitions) &&
              !config.has(rxt::Capability::external_registers),
          "machine text does not promise flags or transitions");

    const Imported damaged = import_text("INS 0x0000000001000000   90   | rax = 0x1\n"
                                         "INS 0x0000000001000001   90   | r8 = 0x1\n"
                                         "INS 0x0000000001000002   90   | rcx = 0x1\n"
                                         "\tXMM16 := 0000000000000000_0000000000000000\n"
                                         "\tXMM1 := 0000000000000000_0000000000000000\n");
    check(damaged.report.instructions == 2 &&
              damaged.omitted("lines that are not understood") == 2 &&
              damaged.omitted("changes without an instruction") == 1,
          "damaged machine text is counted");
    rxt::Replay replay(damaged.store->section(1)->chunk, damaged.store->lane(0).forms,
                       damaged.store->recording().config().architecture);
    replay.prepare();
    check(!replay.cell(0), "registers are unknown after a line was lost");
}

void put_record(Output &out, uint8_t tag, uint64_t size, uint64_t address, uint64_t value,
                uint64_t instruction, uint32_t thread, const std::string &name = "")
{
    out.u8(tag);
    out.u8(uint8_t(size));
    out.sized(name.size(), 2);
    out.u64(address);
    out.u64(value);
    out.u64(instruction);
    out.sized(thread, 4);
    out.raw({name.data(), name.size()});
}

Output memory_trace_header()
{
    Output out;
    out.raw({"RAXTRC1\n", 8});
    out.sized(1, 4);
    out.sized(1, 4);
    return out;
}

enum : uint8_t
{
    read = 1,
    write = 2,
    map = 3,
    run = 4,
    snapshot = 5
};

void test_memory_trace()
{
    Output out = memory_trace_header();
    put_record(out, snapshot, 0, 0, 0, 0, 0);
    put_record(out, map, 5, 0x1000, 0x2000, 0, 0, "a program");
    put_record(out, run, 15, 0x1000, 0, 0x1000, 0);
    put_record(out, write, 4, 0x8000, 0x12345678, 0x1000, 0);
    put_record(out, read, 8, 0x9000, 5, 0x1000, 0);
    put_record(out, run, 15, 0x1003, 0, 0x1003, 0);
    put_record(out, run, 15, 0x1000, 0, 0x1000, 77);
    put_record(out, write, 32, 0xa000, 0x1122334455667788, 0x1003, 0);
    // It belongs to an instruction that the trace does not have.
    put_record(out, write, 1, 0xb000, 9, 0x5555, 0);
    put_record(out, run, 15, 0x1006, 0, 0x1006, 0);
    const Imported trace = import_bytes(out.view());
    check(trace.report.format == SourceFormat::memory_trace && trace.report.instructions == 4 &&
              trace.report.omissions.size() == 1 &&
              trace.omitted("accesses without their instruction") == 1,
          "a memory trace is read");
    check(trace.maps(0) == "0 +1000:1000 5 a program\n" && trace.maps(1) == trace.maps(0),
          "every thread has the maps");
    check(trace.json(0, "accesses") ==
              "[{\"kind\":\"write\",\"address\":\"0x8000\",\"size\":4,\"value\":\"0x12345678\"},"
              "{\"kind\":\"read\",\"address\":\"0x9000\",\"size\":8,\"value\":\"0x5\"}]",
          "accesses belong to their instruction");
    check(trace.json(1, "accesses") ==
              "[{\"kind\":\"write\",\"address\":\"0xa000\",\"size\":8,"
              "\"value\":\"0x1122334455667788\"},"
              "{\"kind\":\"write\",\"address\":\"0xa008\",\"size\":24,\"value\":null}]",
          "the unknown part of an access stays unknown");
    check(trace.json(2, "accesses") == "[]" && trace.json(0, "bytes") == "null" &&
              trace.json(0, "registers") == "null",
          "a memory trace has no bytes and registers");
    check(trace.json(0, "context") == "null" && trace.json(3, "context") == "77",
          "thread zero stands for unknown threads");

    // Maps change when another thread starts, and at the end.
    Output maps = memory_trace_header();
    put_record(maps, snapshot, 0, 0, 0, 0, 0);
    put_record(maps, map, 1, 0x1000, 0x2000, 0, 0, "a");
    put_record(maps, map, 0xf3, 0x2000, 0x4000, 0, 0);
    put_record(maps, map, 1, 0x5000, 0x5000, 0, 0, "empty");
    put_record(maps, run, 15, 0x1000, 0, 0x1000, 7);
    put_record(maps, run, 15, 0x1001, 0, 0x1001, 7);
    put_record(maps, snapshot, 0, 0, 0, 0, 0);
    put_record(maps, map, 1, 0x1000, 0x2000, 0, 0, "a");
    put_record(maps, map, 1, 0x2000, 0x3000, 0, 0);
    put_record(maps, map, 5, 0x3000, 0x4000, 0, 0, "caf\xe9");
    put_record(maps, run, 15, 0x3000, 0, 0x3000, 8);
    put_record(maps, run, 15, 0x1002, 0, 0x1002, 7);
    put_record(maps, map, 2, 0x8000, 0x9000, 0, 0, "more");
    const Imported mapped = import_bytes(maps.view());
    check(mapped.report.instructions == 4 && mapped.report.omissions.size() == 1 &&
              mapped.omitted("maps that are not understood") == 1,
          "a trace with several snapshots");
    check(mapped.maps(0) == "0 +1000:1000 1 a\n0 +2000:2000 3 \n2 -2000:2000\n2 +2000:1000 1 \n"
                            "2 +3000:1000 5 caf?\n3 +8000:1000 2 more\n",
          "the first thread sees the changes: " + mapped.maps(0));
    check(mapped.maps(1) == "0 +1000:1000 1 a\n0 +2000:1000 1 \n0 +3000:1000 5 caf?\n"
                            "1 +8000:1000 2 more\n",
          "the second thread starts with the later maps: " + mapped.maps(1));
    check(!mapped.store->recording().config().has(rxt::Capability::mappings),
          "nobody promises that these are all changes");

    // A record of another kind can have any length.
    Output other = memory_trace_header();
    put_record(other, run, 15, 0x1000, 0, 0x1000, 0);
    put_record(other, 9, 0, 0, 0, 0, 0);
    put_record(other, run, 15, 0x1001, 0, 0x1001, 0);
    const Imported ended = import_bytes(other.view());
    check(ended.report.instructions == 1 &&
              ended.omitted("records of an unknown kind, which end the import") == 1,
          "an unknown record ends the import");
    Output wrapped = memory_trace_header();
    put_record(wrapped, run, 15, 0x1000, 0, 0x1000, 0);
    put_record(wrapped, write, 8, ~uint64_t(0) - 2, 0, 0x1000, 0);
    check(import_bytes(wrapped.view()).omitted("records that are not understood") == 1,
          "accesses do not wrap");
}

void test_formats(const std::string &folder)
{
    const auto format = [](const std::string &text)
    { return detect_format({text.data(), text.size()}); };
    check(!format("") && !format("\n\n") && !format("INS 0x10  x86_64   90"),
          "a file without a line has no format");
    check(!format("INS 0x10  z80      90\n") && !format("INS 10  x86_64   90\n") &&
              !format("INS 0x11112222333344445  x86_64   90\n") &&
              !format("INS 0x10  x86_64   9\n") && !format("INS 0x10  x86_64   90 zz\n") &&
              !format("[tid=] INS 0x10  x86_64   90\n") &&
              !format("INS 0x10  x86_64   00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00\n"),
          "similar lines are not accepted");
    check(format("noise\nINS 0x10  x86_64   90\n") == SourceFormat::user_text,
          "a trace can start with noise");
    check(format("INS 0x10   90 | \n") == SourceFormat::machine_text, "machine text is found");
    const auto fails = [](const std::string &text)
    {
        try
        {
            import_text(text);
        }
        catch (const FormatError &)
        {
            return true;
        }
        return false;
    };
    Output version = memory_trace_header();
    std::string bytes = version.view().text();
    check(fails(bytes), "a trace without instructions is rejected");
    bytes[8] = 2;
    check(fails(bytes), "another version is rejected");

    const OpenTrace recording = open_trace(std::filesystem::u8path(folder) / "x86_64.rxt");
    check(recording.report.format == SourceFormat::rxt && recording.store->events() > 0,
          "a recording is opened without an import");
    bool missing = false;
    try
    {
        open_trace(std::filesystem::u8path(folder) / "missing.rxt");
    }
    catch (const std::system_error &)
    {
        missing = true;
    }
    check(missing, "a missing file is a system error");
}

// Damage must lead to an error or to a valid recording.
void test_damage()
{
    std::string user, machine;
    Output memory = memory_trace_header();
    char line[200];
    Random random{5};
    for (int count = 0; count < 60; ++count)
    {
        const unsigned address = unsigned(random.below(12)) * 4;
        std::snprintf(line, sizeof line, "[tid=%u] INS 0x%016x  arm      %02x 00 a0 e1\n",
                      unsigned(random.below(3)), address, address);
        user += line;
        std::snprintf(line, sizeof line, "INS 0x%016x   90 %02x%-20s | rax = 0x%x, rbx = 0x%x\n",
                      address, address, "", unsigned(random.below(9)), unsigned(random.below(9)));
        machine += line;
        machine += "\tXMM1 := 0000000000000001_0000000000000002\n";
        put_record(memory, run, 15, address, 0, address, 1);
        put_record(memory, uint8_t(1 + random.below(2)), 1 + random.below(16),
                   0x5000 + random.below(16), random.next(), address, 1);
        if (!random.below(20))
            put_record(memory, map, 0, 0, 0, 0, 0, "name");
    }
    size_t imported = 0, rejected = 0;
    for (const std::string &original : {user, machine, memory.view().text()})
        for (int round = 0; round < 1500; ++round)
        {
            std::string damaged = original;
            for (uint64_t count = 1 + random.below(4); count; --count)
            {
                const size_t at = size_t(random.below(damaged.size()));
                if (random.below(4))
                    damaged[at] = char(random.below(3) ? damaged[at] ^ 1 << random.below(8)
                                                       : int(random.next() & 0xff));
                else if (random.below(2))
                    damaged.erase(at, size_t(random.below(40)));
                else
                    damaged.resize(at + 1);
            }
            try
            {
                import_text(damaged);
                ++imported;
            }
            catch (const FormatError &)
            {
                ++rejected;
            }
        }
    check(imported > 3000 && rejected > 10, "most damaged traces can be imported");
}

void test_cancellation()
{
    std::string text;
    for (int count = 0; count < 200000; ++count)
        text += "INS 0x0000000000001000  x86_64   90\n";
    Progress progress;
    size_t written = 0;
    bool cancelled = false;
    progress.cancel();
    try
    {
        import_trace(
            {text.data(), text.size()}, SourceFormat::user_text, {},
            [&](Bytes bytes) { written += bytes.size; }, &progress);
    }
    catch (const Cancelled &)
    {
        cancelled = true;
    }
    check(cancelled && written < 1000, "an import can be cancelled");
    Progress watched;
    import_trace({text.data(), text.size()}, SourceFormat::user_text, {}, [](Bytes) {}, &watched);
    check(watched.done() == text.size() && watched.total() == text.size(),
          "an import reports its progress");
}

void test_values()
{
    Value object = Value::object();
    object.set("text", Value::text("a\"\\\n\x7fü\xc2\x85"));
    object.set("list", Value::list({Value::number(~uint64_t(0)), Value::boolean(true), Value()}));
    object.set("address", Value::address(0));
    check(object.json() == "{\"text\":\"a\\\"\\\\\\u000a\x7fü\xc2\x85\","
                           "\"list\":[18446744073709551615,true,null],\"address\":\"0x0\"}",
          "values become JSON");
    check(object.plain() == "text=a\"\\\\x0a\\x7fü\\xc2\x85 "
                            "list=18446744073709551615,yes,- address=0x0",
          "control characters are not printed");
    check(Value::list({object, Value::boolean(false)}).plain() == object.plain() + "; no",
          "a list of an object cannot be taken for the list around it");
    check(Value::address(~uint64_t(0)).json() == "\"0xffffffffffffffff\"", "addresses are text");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FIXTURES\n", argv[0]);
        return 2;
    }
    try
    {
        test_writer(1, 1000, 5000);
        test_writer(2, 1, 700);
        test_writer(3, 1 << 18, 30000);
        test_user_text();
        test_machine_text();
        test_memory_trace();
        test_formats(argv[1]);
        test_damage();
        test_cancellation();
        test_values();
    }
    catch (const std::exception &error)
    {
        check(false, std::string("unexpected exception: ") + error.what());
    }
    if (!failures)
        std::puts("trace import tests passed");
    return failures != 0;
}
