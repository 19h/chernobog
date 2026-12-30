#include "trace/file.hpp"
#include "trace/query.hpp"
#include "trace/rxt/writer.hpp"
#include "trace/state.hpp"
#include "trace_contents.hpp"
#include "trace_uses.hpp"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <map>

using namespace chernobog::trace;

namespace
{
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

// The memory that the programs of the tests use. Some of it crosses the end of
// a page, and the last part ends with the address space, whose last byte no
// recording can describe.
struct Region
{
    uint64_t address, size;
};
constexpr Region regions[] = {
    {0x1fc0, 0x80}, {0x5000, 0x40}, {0x7fc0, 0x140}, {0xffffffffffffff80, 0x7f}};
constexpr size_t memory_size = 0x80 + 0x40 + 0x140 + 0x7f;
constexpr uint64_t shared_address = 0x8000, shared_size = 0x1000;

// One byte of these regions, by its position in all of them.
uint64_t address_of(size_t index)
{
    for (const Region &region : regions)
    {
        if (index < region.size)
            return region.address + index;
        index -= size_t(region.size);
    }
    return 0;
}

std::optional<size_t> index_of(uint64_t address)
{
    size_t index = 0;
    for (const Region &region : regions)
    {
        if (address - region.address < region.size)
            return index + size_t(address - region.address);
        index += size_t(region.size);
    }
    return std::nullopt;
}

using Memory = std::vector<uint8_t>;

// Something that a lane tells about its memory.
struct Fact
{
    enum Kind
    {
        read,
        write,
        change,
        // The recorder has looked at it.
        look,
        gap
    };
    Kind kind;
    // Of the instruction that does it, or before which it happens.
    uint64_t instruction;
    uint64_t space = 0;
    uint64_t address = 0, size = 0;
    // Empty when they were not observed.
    std::vector<uint8_t> bytes = {};

    bool contains(uint64_t at) const
    {
        return (!address && size == ~uint64_t(0)) || at - address < size;
    }
};

struct RegisterFile
{
    uint64_t context = 0;
    std::map<uint16_t, uint64_t> cells;
};

struct Moments
{
    uint64_t space = 0;
    bool is_shared = false;
    // The number of facts before its own ones, and with them.
    size_t before = 0, after = 0;
    // The memory of its address space at these times.
    Memory memory_before, memory_after;
    RegisterFile registers_before, registers_after;
    std::vector<uint16_t> changed;
};

// Runs a program with random instructions, writes its recording, and knows what
// is really in its memory. The recording can lack the changes of others.
class LaneModel
{
  public:
    LaneModel(rxt::RecordingWriter &file, ContentsWriter &contents, uint32_t number,
              bool has_changes, uint64_t seed)
        : writer_(file, "", 1), contents_(contents), number_(number), random_{seed},
          has_changes_(has_changes)
    {
        enter(1);
        truth_.emplace(1, random_memory());
        truth_.emplace(2, random_memory());
        registers_.context = 1;
    }
    void step()
    {
        for (uint64_t count = random_.below(4) ? 0 : 1 + random_.below(3); count; --count)
            change();
        if (is_shared() && !random_.below(3))
            scramble(shared_address, shared_size);
        if (!has_changes_ && !random_.below(4))
            scramble(address_of(size_t(random_.below(memory_size))), 1 + random_.below(16));
        Moments now;
        now.space = space_;
        now.is_shared = is_shared();
        now.before = facts.size();
        now.memory_before = truth_[space_];
        now.registers_before = registers_;
        const uint64_t accesses = random_.below(20) ? random_.below(4) : 9 + random_.below(4);
        for (uint64_t count = 0; count < accesses; ++count)
            access();
        for (uint64_t count = random_.below(4); count; --count)
        {
            const uint16_t cell = uint16_t(random_.below(4));
            const uint64_t value = random_.below(2) ? random_.next() : random_.below(3);
            // It has 32 bits.
            const uint64_t kept = cell == 1 ? uint32_t(value) : value;
            writer_.change(cell, kept);
            registers_.cells[cell] = kept;
            now.changed.push_back(cell);
        }
        const uint8_t code = uint8_t(random_.below(8));
        writer_.instruction(writer_.site(0x400 + code, 0, {&code, 1}));
        now.after = facts.size();
        now.memory_after = truth_[space_];
        now.registers_after = registers_;
        moments.push_back(std::move(now));
    }
    void finish()
    {
        change();
        writer_.finish(rxt::EndReason::completed, "");
    }

    std::vector<Fact> facts;
    std::vector<Moments> moments;

  private:
    Memory random_memory()
    {
        Memory memory(memory_size);
        for (uint8_t &byte : memory)
            byte = uint8_t(random_.next());
        return memory;
    }
    bool is_shared() const { return shared_.count(space_) != 0; }
    void enter(uint64_t space)
    {
        space_ = space;
        Output payload;
        payload.varint(100 + space);
        payload.varint(space);
        writer_.system_event(rxt::system_code::process, std::move(payload));
    }
    void store(uint64_t address, const std::vector<uint8_t> &bytes)
    {
        for (size_t at = 0; at < bytes.size(); ++at)
            if (const auto index = index_of(address + at))
                truth_[space_][*index] = bytes[at];
    }
    // Something changes memory, and the recording does not tell about it.
    void scramble(uint64_t address, uint64_t size)
    {
        for (size_t index = 0; index < memory_size; ++index)
            if (address_of(index) - address < size && random_.below(2))
                truth_[space_][index] = uint8_t(random_.next());
    }
    // A range that lies in one of the regions.
    std::pair<uint64_t, uint64_t> range(uint64_t longest)
    {
        const Region &region = regions[random_.below(std::size(regions))];
        const uint64_t offset = random_.below(region.size);
        const uint64_t size = 1 + random_.below(std::min(longest, region.size - offset));
        return {region.address + offset, size};
    }
    std::vector<uint8_t> random_bytes(uint64_t size)
    {
        std::vector<uint8_t> bytes;
        while (bytes.size() < size)
            bytes.push_back(uint8_t(random_.next()));
        return bytes;
    }
    void access()
    {
        const auto [address, size] = range(8);
        const bool is_known = random_.below(12) != 0, is_write = random_.below(2);
        Fact fact{is_write ? Fact::write : Fact::read, moments.size(), space_, address, size};
        std::vector<uint8_t> bytes;
        for (uint64_t at = 0; at < size; ++at)
            bytes.push_back(truth_[space_][*index_of(address + at)]);
        if (is_write)
        {
            bytes = random_bytes(size);
            store(address, bytes);
        }
        if (is_known)
        {
            uint64_t value = 0;
            for (uint64_t at = 0; at < size; ++at)
                value |= uint64_t(bytes[size_t(at)]) << (8 * at);
            writer_.access(is_write, address, unsigned(size), value);
            fact.bytes = bytes;
        }
        else
            writer_.unknown_access(is_write, address, size);
        facts.push_back(std::move(fact));
    }
    // The recorder looks at memory that instructions need not have used.
    void look()
    {
        const auto [address, size] = range(200);
        std::vector<uint8_t> bytes;
        for (uint64_t at = 0; at < size; ++at)
            bytes.push_back(truth_[space_][*index_of(address + at)]);
        const auto place = contents_.keep(number_, bytes, size_t(random_.below(300))).place;
        ContentsWriter::tell(writer_, address, size, place);
        facts.push_back({Fact::look, moments.size(), space_, address, size, bytes});
    }
    // The program gets new memory, or what was somewhere else before.
    void renew()
    {
        std::optional<rxt::ContentsPlace> place;
        // This has two of the regions.
        uint64_t address = 0x5000, size = 0x4000;
        std::vector<uint8_t> bytes;
        if (random_.below(3) && !contents_.kept.empty())
        {
            const auto &old = contents_.kept[random_.below(contents_.kept.size())];
            place = old.place;
            bytes = old.bytes;
            size = bytes.size();
        }
        else
            bytes.resize(size);
        store(address, bytes);
        writer_.memory_unknown(address, size);
        ContentsWriter::tell(writer_, address, size, place);
        facts.push_back({Fact::change, moments.size(), space_, address, size});
        facts.push_back({Fact::look, moments.size(), space_, address, size, bytes});
    }
    // Something happens between two instructions.
    void change()
    {
        const uint64_t kind = random_.below(24), next = moments.size();
        if (kind >= 20)
            kind < 23 ? look() : renew();
        else if (kind < 7)
        {
            const auto [address, size] = range(40);
            const std::vector<uint8_t> bytes = random_bytes(size);
            store(address, bytes);
            writer_.memory(address, {bytes.data(), bytes.size()});
            facts.push_back({Fact::change, next, space_, address, size, bytes});
        }
        else if (kind < 10)
        {
            auto [address, size] = range(40);
            // Sometimes the whole memory.
            if (!random_.below(5))
                std::tie(address, size) = std::make_pair(uint64_t(0), ~uint64_t(0));
            scramble(address, size);
            writer_.memory_unknown(address, size);
            facts.push_back({Fact::change, next, space_, address, size});
        }
        else if (kind < 11)
        {
            for (auto &entry : truth_)
                entry.second = random_memory();
            writer_.gap(random_.below(2) ? std::optional<uint64_t>(5) : std::nullopt);
            facts.push_back({Fact::gap, next});
        }
        else if (kind < 14)
            enter(1 + random_.below(2));
        else if (kind < 16)
        {
            const bool is_new = random_.below(2);
            Output payload;
            payload.varint(shared_address);
            payload.varint(shared_size);
            if (is_new)
            {
                payload.varint(rxt::access::read | rxt::access::write | rxt::access::shared);
                payload.varint(0);
                payload.varint(0);
                shared_.insert({space_, 0});
            }
            else
                shared_.erase(space_);
            writer_.system_event(is_new ? rxt::system_code::mapped : rxt::system_code::unmapped,
                                 std::move(payload));
            // The contents have an event of their own.
            scramble(shared_address, shared_size);
            writer_.memory_unknown(shared_address, shared_size);
            facts.push_back({Fact::change, next, space_, shared_address, shared_size});
        }
        else if (kind < 19)
        {
            waiting_[registers_.context] = registers_;
            const uint64_t context = 1 + random_.below(3);
            registers_ = waiting_[context];
            registers_.context = context;
            writer_.switch_to(context);
        }
        else
        {
            registers_.cells.clear();
            writer_.forget_registers();
        }
    }

    rxt::LaneWriter writer_;
    ContentsWriter &contents_;
    const uint32_t number_;
    Random random_;
    const bool has_changes_;
    uint64_t space_ = 0;
    std::map<uint64_t, Memory> truth_;
    std::map<uint64_t, int> shared_;
    RegisterFile registers_;
    std::map<uint64_t, RegisterFile> waiting_;
};

// What should be found out about one byte.
struct Expected
{
    std::optional<uint8_t> value;
    Evidence evidence = Evidence::read;
    Absence absence = Absence::unseen;
    std::optional<uint64_t> instruction;
};

// Goes through all facts of a lane, one after the other.
Expected expect(const LaneModel &lane, uint64_t instruction, Moment moment, uint64_t address,
                bool is_reliable)
{
    const Moments &now = lane.moments[size_t(instruction)];
    const size_t at = moment == Moment::before ? now.before : now.after;
    const auto is_about = [&](const Fact &fact)
    { return fact.kind == Fact::gap || (fact.space == now.space && fact.contains(address)); };
    const auto known = [&](const Fact &fact, Evidence evidence)
    {
        Expected expected;
        expected.value = fact.size == ~uint64_t(0) ? 0 : fact.bytes[size_t(address - fact.address)];
        expected.evidence = evidence;
        expected.instruction = fact.instruction;
        return expected;
    };
    // The first thing from here on that uses this byte.
    std::optional<Expected> later;
    for (size_t next = at; next < lane.facts.size(); ++next)
    {
        const Fact &fact = lane.facts[next];
        if (!is_about(fact) || (fact.kind == Fact::read && fact.bytes.empty()))
            continue;
        if (fact.kind == Fact::read)
            later = known(fact,
                          fact.instruction == instruction ? Evidence::read : Evidence::later_read);
        else if (fact.kind == Fact::look)
            later = known(fact, Evidence::later_contents);
        break;
    }
    if (!is_reliable && later && later->evidence == Evidence::read)
        return *later;
    Expected expected;
    for (size_t before = at; before-- > 0;)
    {
        const Fact &fact = lane.facts[before];
        if (!is_about(fact) || (fact.kind == Fact::read && fact.bytes.empty()))
            continue;
        if (!fact.bytes.empty())
            return known(fact, fact.kind == Fact::read    ? Evidence::read
                               : fact.kind == Fact::write ? Evidence::write
                               : fact.kind == Fact::look  ? Evidence::contents
                                                          : Evidence::change);
        expected.absence = fact.kind == Fact::gap ? Absence::left_out : Absence::changed;
        expected.instruction = fact.instruction;
        break;
    }
    return later ? *later : expected;
}

void test_registers(const Store &store, const StateReader &reader, const rxt::Config &config,
                    const Moments &now, uint64_t event, const std::string &name)
{
    const RegisterState state = reader.registers(event);
    const std::vector<rxt::Register> &registers = config.architecture.registers;
    bool is_same = state.context == now.registers_before.context && !state.is_certain &&
                   state.context == store.execution(event).context &&
                   state.before.size() == registers.size() &&
                   state.after.size() == registers.size() &&
                   state.is_set.size() == registers.size();
    for (size_t number = 0; number < registers.size() && is_same; ++number)
    {
        bool is_set = false;
        for (uint16_t part = 0; part < registers[number].cells(); ++part)
        {
            const uint16_t cell = uint16_t(registers[number].cell + part);
            const auto is_right = [&](const Cells &cells, const RegisterFile &wanted)
            {
                const auto entry = wanted.cells.find(cell);
                const std::optional<uint64_t> value = entry == wanted.cells.end()
                                                          ? std::nullopt
                                                          : std::optional<uint64_t>(entry->second);
                return cells.size() == registers[number].cells() && cells[part] == value;
            };
            is_same = is_same && is_right(state.before[number], now.registers_before) &&
                      is_right(state.after[number], now.registers_after);
            is_set |= std::count(now.changed.begin(), now.changed.end(), cell) != 0;
        }
        is_same = is_same && state.is_set[number] == is_set;
    }
    check(is_same, name + ": registers of event " + std::to_string(event));
}

// Returns how many bytes were known with certainty.
size_t test_memory(const Store &store, const StateReader &reader, const LaneModel &lane,
                   uint32_t number, uint64_t instruction, bool has_changes, Random &random,
                   const std::string &name)
{
    const Moments &now = lane.moments[size_t(instruction)];
    const uint64_t event = *store.event_of(number, instruction);
    const Moment moment = random.below(2) ? Moment::before : Moment::after;
    const Region &region = regions[random.below(std::size(regions))];
    const uint64_t address = region.address + random.below(region.size);
    // Also after the end of the region, but not after that of all addresses.
    const uint64_t longest = random.below(3) ? 16 : 300;
    const uint64_t size = 1 + random.below(std::min(longest, 0 - address));
    const std::string text = name + ": memory of event " + std::to_string(event) + " at " +
                             std::to_string(address) + " with " + std::to_string(size) + " bytes";
    const MemoryState state = reader.memory(event, moment, address, size);
    const auto is_shared = [&](uint64_t at)
    { return now.is_shared && at - shared_address < shared_size; };
    bool is_reliable = has_changes;
    for (uint64_t at = 0; at < size; ++at)
        is_reliable = is_reliable && !is_shared(address + at);
    uint64_t next = address;
    size_t certain = 0;
    for (const MemoryPart &part : state.parts)
    {
        if (!check(part.address == next && part.size &&
                       (part.bytes.empty() || part.bytes.size() == part.size),
                   text + ": parts"))
            return certain;
        next += part.size;
        for (uint64_t at = 0; at < part.size; ++at)
        {
            const uint64_t place = part.address + at;
            const Expected expected = expect(lane, instruction, moment, place, is_reliable);
            const std::optional<uint8_t> value =
                part.bytes.empty() ? std::nullopt : std::optional<uint8_t>(part.bytes[size_t(at)]);
            const std::optional<uint64_t> source =
                expected.instruction && *expected.instruction < lane.moments.size()
                    ? store.event_of(number, *expected.instruction)
                    : std::nullopt;
            const bool is_same =
                value == expected.value && source == part.event &&
                (value ? part.evidence == expected.evidence : part.absence == expected.absence);
            const bool is_own =
                expected.instruction == instruction &&
                (expected.evidence == Evidence::read || expected.evidence == Evidence::write);
            const bool is_certain = value && ((has_changes && !is_shared(place)) || is_own);
            const Memory &truth = moment == Moment::before ? now.memory_before : now.memory_after;
            const auto index = index_of(place);
            const bool is_true = !is_certain || !index || truth[*index] == *value;
            certain += is_certain;
            const auto show = [](const std::optional<uint8_t> &byte, Evidence evidence,
                                 Absence absence, const std::optional<uint64_t> &from)
            {
                return (byte ? "value " + std::to_string(*byte) + " by " +
                                   std::to_string(unsigned(evidence))
                             : "nothing because of " + std::to_string(unsigned(absence))) +
                       (from ? " from " + std::to_string(*from) : "");
            };
            if (!check(is_same && part.is_certain == is_certain && is_true,
                       text + ": byte " + std::to_string(place - address) + " has " +
                           show(value, part.evidence, part.absence, part.event) + " instead of " +
                           show(expected.value, expected.evidence, expected.absence, source)))
                return certain;
        }
    }
    check(next == address + size, text + ": size");
    check(bool(state.mapping) == is_shared(address), text + ": mapping");
    return certain;
}

void test_uses(const Store &store, const LaneModel &lane, uint32_t number, uint64_t instruction,
               bool has_changes, Random &random, const std::string &name)
{
    const Moments &now = lane.moments[size_t(instruction)];
    const Region &region = regions[random.below(std::size(regions))];
    const uint64_t address = region.address + random.below(region.size);
    const uint64_t size =
        1 + random.below(std::min<uint64_t>(random.below(3) ? 16 : 300, 0 - address));
    std::vector<MemoryUse> uses;
    for (const Fact &fact : lane.facts)
    {
        const bool is_everywhere = !fact.address && (!fact.size || fact.size == ~uint64_t(0));
        const bool is_here =
            fact.kind == Fact::gap ||
            (fact.space == now.space && (is_everywhere || fact.address - address < size ||
                                         address - fact.address < fact.size));
        if (fact.kind == Fact::look || !is_here)
            continue;
        MemoryUse use;
        use.kind = fact.kind == Fact::read     ? MemoryUse::Kind::read
                   : fact.kind == Fact::write  ? MemoryUse::Kind::write
                   : fact.kind == Fact::change ? MemoryUse::Kind::change
                                               : MemoryUse::Kind::gap;
        if (fact.instruction < lane.moments.size())
            use.event = store.event_of(number, fact.instruction);
        if (!is_everywhere)
        {
            use.address = fact.address;
            use.size = fact.size;
        }
        use.bytes = fact.bytes;
        uses.push_back(std::move(use));
    }
    bool is_complete = has_changes;
    for (uint64_t at = 0; at < size; ++at)
        is_complete &= !now.is_shared || address + at - shared_address >= shared_size;
    const uint64_t event = *store.event_of(number, instruction);
    const std::string wrong =
        UseList(std::move(uses))
            .check(store, event, {address, address + (size - 1)}, false, is_complete, random);
    check(wrong.empty(), name + ": uses of " + std::to_string(size) + " bytes at " +
                             std::to_string(address) + " for event " + std::to_string(event) +
                             ", " + wrong);
}

void test_random(uint32_t chunk_instructions, bool has_changes, uint64_t seed)
{
    const std::string name = "random program " + std::to_string(seed) + " with chunks of " +
                             std::to_string(chunk_instructions) +
                             (has_changes ? "" : " without the changes of others");
    const auto bytes = std::make_shared<std::vector<uint8_t>>();
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::registers, Capability::reads,
          Capability::writes, Capability::mappings})
        config.capabilities |= uint64_t(capability);
    if (has_changes)
        config.capabilities |= uint64_t(Capability::external_writes);
    config.chunk_instructions = chunk_instructions;
    config.architecture.add("a", rxt::RegisterClass::scalar, 64);
    config.architecture.add("b", rxt::RegisterClass::scalar, 32);
    config.architecture.add("v", rxt::RegisterClass::vector, 128);
    rxt::RecordingWriter file([&](Bytes part)
                              { bytes->insert(bytes->end(), part.begin(), part.end()); }, config);
    ContentsWriter contents(file);
    std::deque<LaneModel> lanes;
    for (uint32_t lane = 0; lane < 2; ++lane)
        lanes.emplace_back(file, contents, lane, has_changes, seed * 10 + lane);
    Random random{seed};
    for (int count = 0; count < 900; ++count)
        lanes[random.below(3) ? 0 : 1].step();
    for (LaneModel &lane : lanes)
        lane.finish();
    file.finish();

    const Store store(bytes, {bytes->data(), bytes->size()});
    store.verify();
    const StateReader reader(store);
    size_t certain = 0;
    for (int round = 0; round < 600; ++round)
    {
        const uint32_t number = uint32_t(random.below(lanes.size()));
        const LaneModel &lane = lanes[number];
        const uint64_t instruction = random.below(lane.moments.size());
        certain += test_memory(store, reader, lane, number, instruction, has_changes, random, name);
        test_registers(store, reader, config, lane.moments[size_t(instruction)],
                       *store.event_of(number, instruction), name);
        if (round % 4 == 0)
            test_uses(store, lane, number, instruction, has_changes, random, name);
    }
    check(certain > 1000 || !has_changes, name + " tells much about its memory");
}

// Recordings without the wanted things say so.
void test_unavailable(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/contexts.rxt");
    const Store store(file, file->bytes());
    const StateReader reader(store);
    const auto is_unavailable = [](const auto &work)
    {
        try
        {
            work();
        }
        catch (const UnavailableError &)
        {
            return true;
        }
        return false;
    };
    check(is_unavailable([&] { reader.registers(0); }), "a recording without registers");
    check(is_unavailable([&] { reader.memory(0, Moment::before, 0, 1); }),
          "a recording without memory");
    check(is_unavailable([&] { reader.memory_uses(0, {0, 0}, false, {}); }),
          "a recording without uses of memory");
}
} // namespace

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        std::fprintf(stderr, "usage: %s FOLDER\n", argv[0]);
        return 2;
    }
    test_unavailable(argv[1]);
    for (uint64_t seed = 1; seed <= 6; ++seed)
        for (const bool has_changes : {true, false})
            for (const uint32_t chunk : {1, 5, 40, 2000})
                test_random(chunk, has_changes, seed);
    return failures ? 1 : 0;
}
