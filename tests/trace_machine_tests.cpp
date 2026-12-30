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
#include <memory>
#include <tuple>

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

// The machine uses these virtual and physical pages, and in each of them only
// the bytes near its start and its end. The last physical page is a device.
constexpr uint64_t page_count = 14, frame_count = 9, device_frame = 8;
constexpr uint64_t edge = 0x40;
constexpr size_t memory_size = size_t(device_frame * 2 * edge);

bool is_used(uint64_t address)
{
    const uint64_t offset = address % rxt::page_size;
    return offset < edge || offset >= rxt::page_size - edge;
}

// The position of a byte of physical memory among all of these.
std::optional<size_t> index_of(uint64_t address)
{
    const uint64_t frame = address / rxt::page_size, offset = address % rxt::page_size;
    if (frame >= device_frame || !is_used(address))
        return std::nullopt;
    return size_t(frame * 2 * edge + (offset < edge ? offset : offset - rxt::page_size + 2 * edge));
}

using Memory = std::vector<uint8_t>;

// What the recording has told about pages: the kind of tables, their address and
// the number of the page.
using Told = std::map<std::tuple<rxt::Reach, uint64_t, uint64_t>, rxt::Place>;

uint64_t table_of(const std::optional<rxt::Tables> &tables, rxt::Reach reach)
{
    if (reach == rxt::Reach::everywhere)
        return 0;
    if (!tables)
        return reach == rxt::Reach::root ? ~uint64_t(0) : 0;
    return reach == rxt::Reach::root ? tables->root : tables->upper;
}

std::optional<rxt::Place> look_up(const Told &told, const std::optional<rxt::Tables> &tables,
                                  uint64_t number)
{
    for (const rxt::Reach reach : {rxt::Reach::root, rxt::Reach::upper, rxt::Reach::everywhere})
    {
        const auto found = told.find({reach, table_of(tables, reach), number});
        if (found != told.end())
            return found->second;
    }
    return std::nullopt;
}

// An access or a change with virtual addresses, which can be in several pages.
struct Whole
{
    uint64_t address, size;
    // Empty when they were not observed.
    std::vector<uint8_t> bytes = {};
};

// Something that a lane tells about physical memory.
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
    // A length of zero stands for everything.
    uint64_t address = 0, size = 0;
    // Empty when they were not observed.
    std::vector<uint8_t> bytes = {};
    // What this is a part of, and where in it. Null for physical addresses.
    std::shared_ptr<const Whole> whole = nullptr;
    uint64_t offset = 0;

    bool contains(uint64_t at) const { return !size || at - address < size; }
};

struct Range
{
    uint64_t address, size;
};

struct Moments
{
    std::optional<rxt::Tables> tables;
    Told told;
    // The number of facts before its own ones, and with them.
    size_t before = 0, after = 0;
    Memory memory_before, memory_after;
};

// Runs a machine with random instructions, writes its recording, and knows what
// is really in its memory. The recording can lack the changes of others.
class LaneModel
{
  public:
    LaneModel(rxt::RecordingWriter &file, ContentsWriter &contents, uint32_t number,
              bool has_changes, uint64_t seed)
        : writer_(file, "", 1), contents_(contents), number_(number), random_{seed},
          has_changes_(has_changes), truth_(random_memory())
    {
    }
    void step()
    {
        for (uint64_t count = random_.below(3) ? 0 : 1 + random_.below(3); count; --count)
            change();
        if (!has_changes_ && !random_.below(4))
            scramble(random_.below(device_frame * rxt::page_size), 1 + random_.below(100));
        std::vector<Range> accesses(random_.below(20) ? random_.below(4) : 9 + random_.below(4));
        for (Range &access : accesses)
        {
            access = range(8);
            for (const Range &part : in_pages(access))
                if (!look_up(told_, tables_, number_of(part)) && random_.below(10))
                    tell(number_of(part), true);
        }
        Moments now;
        now.tables = tables_;
        now.told = told_;
        now.before = facts.size();
        now.memory_before = truth_;
        for (const Range &access : accesses)
            use(access);
        const uint8_t code = uint8_t(random_.below(8));
        writer_.instruction(writer_.site(0x400 + code, 0, {&code, 1}));
        now.after = facts.size();
        now.memory_after = truth_;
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
    static uint64_t number_of(const Range &part) { return part.address / rxt::page_size; }
    static std::vector<Range> in_pages(const Range &range)
    {
        std::vector<Range> parts;
        for (uint64_t done = 0; done < range.size;)
        {
            const uint64_t address = range.address + done;
            const uint64_t size =
                std::min(range.size - done, rxt::page_size - address % rxt::page_size);
            parts.push_back({address, size});
            done += size;
        }
        return parts;
    }
    // Where the parts of a virtual range are. Those that the recording does not
    // tell, and devices, are left out.
    std::vector<std::pair<Range, uint64_t>> find(const Range &range) const
    {
        std::vector<std::pair<Range, uint64_t>> found;
        for (const Range &part : in_pages(range))
        {
            const auto place = look_up(told_, tables_, number_of(part));
            if (place && !place->is_device)
                found.push_back(
                    {part, place->frame * rxt::page_size + part.address % rxt::page_size});
        }
        return found;
    }
    // Virtual addresses near the end of a page, or across it.
    Range range(uint64_t longest)
    {
        const uint64_t size = 1 + random_.below(longest);
        const uint64_t end = random_.below(page_count) * rxt::page_size + edge;
        return {end - size - random_.below(end > edge ? 2 * edge - size : edge - size + 1), size};
    }
    std::vector<uint8_t> random_bytes(uint64_t size)
    {
        std::vector<uint8_t> bytes;
        while (bytes.size() < size)
            bytes.push_back(uint8_t(random_.next()));
        return bytes;
    }
    // Something changes physical memory, and the recording does not say to what.
    void scramble(uint64_t address, uint64_t size)
    {
        for (uint64_t at = 0; at < std::min(size, frame_count * rxt::page_size); ++at)
            if (const auto index = index_of(address + at))
                if (random_.below(2))
                    truth_[*index] = uint8_t(random_.next());
    }
    void store(uint64_t address, const std::vector<uint8_t> &bytes)
    {
        for (size_t at = 0; at < bytes.size(); ++at)
            if (const auto index = index_of(address + at))
                truth_[*index] = bytes[at];
    }
    // Tells where a page is from now on.
    void tell(uint64_t number, bool is_mapped)
    {
        // Few pages have more than one kind of tables.
        const auto reach = rxt::Reach(random_.below(8) ? (number < 7    ? 0
                                                          : number < 11 ? 1
                                                                        : 2)
                                                       : random_.below(3));
        const std::tuple<rxt::Reach, uint64_t, uint64_t> key{reach, table_of(tables_, reach),
                                                             number};
        const uint64_t frame = random_.below(frame_count);
        const bool is_device = frame == device_frame;
        Output payload;
        payload.varint(number);
        payload.varint(uint64_t(reach) | (is_mapped ? 4 : 0) | (is_mapped && is_device ? 8 : 0));
        if (is_mapped)
        {
            payload.varint(frame);
            told_[key] = {frame, is_device};
        }
        else
            told_.erase(key);
        writer_.system_event(rxt::system_code::page, std::move(payload));
    }
    void use(const Range &access)
    {
        const bool is_known = random_.below(12) != 0, is_write = random_.below(2);
        const auto parts = find(access);
        // What a device or an unknown page returns can be anything.
        std::vector<uint8_t> bytes = random_bytes(access.size);
        const auto whole = std::make_shared<Whole>(Whole{access.address, access.size});
        for (const auto &[part, place] : parts)
        {
            const auto first = bytes.begin() + ptrdiff_t(part.address - access.address);
            if (is_write)
                store(place, {first, first + ptrdiff_t(part.size)});
            else
                for (uint64_t at = 0; at < part.size; ++at)
                    first[ptrdiff_t(at)] = truth_[*index_of(place + at)];
            Fact fact{is_write ? Fact::write : Fact::read, moments.size(), place, part.size};
            if (is_known)
                fact.bytes.assign(first, first + ptrdiff_t(part.size));
            fact.whole = whole;
            fact.offset = part.address - access.address;
            facts.push_back(std::move(fact));
        }
        if (is_known)
            whole->bytes = bytes;
        uint64_t value = 0;
        for (uint64_t at = 0; at < access.size; ++at)
            value |= uint64_t(bytes[size_t(at)]) << (8 * at);
        if (is_known)
            writer_.access(is_write, access.address, unsigned(access.size), value);
        else
            writer_.unknown_access(is_write, access.address, access.size);
    }
    void forget_everything(Fact::Kind kind)
    {
        truth_ = random_memory();
        told_.clear();
        facts.push_back({kind, moments.size()});
    }
    // Something other than an instruction changes physical memory.
    void change_physical()
    {
        if (!has_changes_)
            return;
        const uint64_t kind = random_.below(8);
        Range place = range(kind ? 40 : 60);
        place.address %= device_frame * rxt::page_size;
        const std::vector<uint8_t> bytes =
            kind < 5 ? random_bytes(place.size) : std::vector<uint8_t>();
        if (kind == 7)
            place = random_.below(2) ? Range{0, ~uint64_t(0)} : Range{0x3000, 0x200000};
        if (bytes.empty())
            scramble(place.address, place.size);
        else
            store(place.address, bytes);
        tell_stored(place, bytes);
    }
    void tell_stored(const Range &place, const std::vector<uint8_t> &bytes)
    {
        Output payload;
        payload.varint(place.address);
        payload.varint(place.size);
        payload.varint(bytes.size());
        payload.raw({bytes.data(), bytes.size()});
        writer_.system_event(rxt::system_code::stored, std::move(payload));
        facts.push_back({Fact::change, moments.size(), place.address, place.size, bytes});
    }
    // The recorder looks at physical memory that instructions need not have used.
    void look()
    {
        Range place = range(60);
        place.address %= device_frame * rxt::page_size;
        std::vector<uint8_t> bytes = random_bytes(place.size);
        for (uint64_t at = 0; at < place.size; ++at)
            if (const auto index = index_of(place.address + at))
                bytes[size_t(at)] = truth_[*index];
        const auto kept = contents_.keep(number_, bytes, size_t(random_.below(90))).place;
        ContentsWriter::tell(writer_, place.address, place.size, kept);
        facts.push_back({Fact::look, moments.size(), place.address, place.size, bytes});
    }
    // Memory gets zeros, or what was somewhere else before.
    void renew()
    {
        std::optional<rxt::ContentsPlace> kept;
        Range place{0x2800, 0x5000};
        std::vector<uint8_t> bytes;
        if (random_.below(3) && !contents_.kept.empty())
        {
            const auto &old = contents_.kept[random_.below(contents_.kept.size())];
            kept = old.place;
            bytes = old.bytes;
            place = {rxt::page_size - random_.below(40), bytes.size()};
        }
        else
            bytes.resize(place.size);
        store(place.address, bytes);
        tell_stored(place, {});
        ContentsWriter::tell(writer_, place.address, place.size, kept);
        facts.push_back({Fact::look, moments.size(), place.address, place.size, bytes});
    }
    // Something happens between two instructions.
    void change()
    {
        const uint64_t kind = random_.below(46), next = moments.size();
        if (kind >= 40)
            kind < 45 ? look() : renew();
        else if (kind < 12)
            change_physical();
        else if (kind < 16)
        {
            const Range changed = range(40);
            const std::vector<uint8_t> bytes = random_bytes(changed.size);
            const auto whole = std::make_shared<Whole>(Whole{changed.address, changed.size, bytes});
            for (const auto &[part, place] : find(changed))
            {
                const uint64_t offset = part.address - changed.address;
                const auto first = bytes.begin() + ptrdiff_t(offset);
                const std::vector<uint8_t> contents(first, first + ptrdiff_t(part.size));
                store(place, contents);
                facts.push_back({Fact::change, next, place, part.size, contents, whole, offset});
            }
            writer_.memory(changed.address, {bytes.data(), bytes.size()});
        }
        else if (kind < 19)
        {
            // Sometimes all pages, and those of others behind them.
            const bool is_long = !random_.below(4);
            const Range changed = is_long ? Range{0, page_count * rxt::page_size} : range(40);
            const uint64_t size = is_long ? uint64_t(1) << 40 : changed.size;
            const auto whole = std::make_shared<Whole>(Whole{changed.address, size});
            for (const auto &[part, place] : find(changed))
            {
                scramble(place, part.size);
                facts.push_back({Fact::change,
                                 next,
                                 place,
                                 part.size,
                                 {},
                                 whole,
                                 part.address - changed.address});
            }
            writer_.memory_unknown(changed.address, size);
        }
        else if (kind < 20)
        {
            forget_everything(Fact::change);
            writer_.memory_unknown(0, ~uint64_t(0));
        }
        else if (kind < 21)
        {
            forget_everything(Fact::gap);
            writer_.gap(random_.below(2) ? std::optional<uint64_t>(5) : std::nullopt);
        }
        else if (kind < 31)
        {
            Output payload;
            tables_.reset();
            if (random_.below(8))
                tables_ = rxt::Tables{0x10000 + 0x1000 * random_.below(3),
                                      0x20000 + 0x1000 * random_.below(2), random_.below(4)};
            payload.varint(tables_.has_value());
            if (tables_)
                for (const uint64_t value : {tables_->root, tables_->upper, tables_->tag})
                    payload.varint(value);
            writer_.system_event(rxt::system_code::translation, std::move(payload));
        }
        else
            tell(random_.below(page_count), random_.below(4) != 0);
    }

    rxt::LaneWriter writer_;
    ContentsWriter &contents_;
    const uint32_t number_;
    Random random_;
    const bool has_changes_;
    Memory truth_;
    Told told_;
    std::optional<rxt::Tables> tables_;
};

// What should be found out about one byte.
struct Expected
{
    std::optional<uint8_t> value;
    Evidence evidence = Evidence::read;
    Absence absence = Absence::unseen;
    std::optional<uint64_t> instruction;

    bool operator==(const Expected &other) const
    {
        return value == other.value && instruction == other.instruction &&
               (value ? evidence == other.evidence : absence == other.absence);
    }
};

std::string show(const Expected &byte)
{
    return (byte.value ? "value " + std::to_string(*byte.value) + " by " +
                             std::to_string(unsigned(byte.evidence))
                       : "nothing because of " + std::to_string(unsigned(byte.absence))) +
           (byte.instruction ? " from " + std::to_string(*byte.instruction) : "");
}

// Goes through all facts of a lane, one after the other.
Expected expect(const LaneModel &lane, uint64_t instruction, Moment moment, uint64_t address,
                bool has_changes)
{
    const Moments &now = lane.moments[size_t(instruction)];
    const size_t at = moment == Moment::before ? now.before : now.after;
    const auto is_about = [&](const Fact &fact)
    { return fact.contains(address) && !(fact.kind == Fact::read && fact.bytes.empty()); };
    const auto known = [&](const Fact &fact, Evidence evidence)
    {
        Expected expected;
        expected.value = fact.bytes[size_t(address - fact.address)];
        expected.evidence = evidence;
        expected.instruction = fact.instruction;
        return expected;
    };
    std::optional<Expected> later;
    const auto next = std::find_if(lane.facts.begin() + ptrdiff_t(at), lane.facts.end(), is_about);
    if (next != lane.facts.end() && next->kind == Fact::read)
        later =
            known(*next, next->instruction == instruction ? Evidence::read : Evidence::later_read);
    if (next != lane.facts.end() && next->kind == Fact::look)
        later = known(*next, Evidence::later_contents);
    if (!has_changes && later && later->evidence == Evidence::read)
        return *later;
    Expected expected;
    for (size_t before = at; before-- > 0;)
    {
        const Fact &fact = lane.facts[before];
        if (!is_about(fact))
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

struct Machine
{
    const Store &store;
    const std::deque<LaneModel> &lanes;
    const bool has_changes;
    const std::string name;
    Random random;
    // How many bytes were known with certainty.
    size_t certain = 0;

    // The event of an instruction of a lane, or nothing after the last one.
    std::optional<uint64_t> event_of(uint32_t lane,
                                     const std::optional<uint64_t> &instruction) const
    {
        return instruction ? store.event_of(lane, *instruction) : std::nullopt;
    }

    void test_pages(uint32_t lane, uint64_t instruction)
    {
        const Moments &now = lanes[lane].moments[size_t(instruction)];
        bool is_same = true;
        for (uint64_t number = 0; number < page_count; ++number)
            is_same &=
                store.states().page(*store.event_of(lane, instruction),
                                    number * rxt::page_size + random.below(rxt::page_size)) ==
                look_up(now.told, now.tables, number);
        check(is_same, name + ": pages of instruction " + std::to_string(instruction));
    }

    // Some memory near the start of a page.
    Range pick()
    {
        const uint64_t longest = random.below(4) ? 40 : random.below(8) ? 300 : 5 * rxt::page_size;
        const uint64_t size = 1 + random.below(longest);
        const uint64_t middle = (1 + random.below(page_count - 1)) * rxt::page_size;
        return {middle - std::min(middle, random.below(size + edge)), size};
    }

    void test_uses(uint32_t lane, uint64_t instruction)
    {
        const LaneModel &model = lanes[lane];
        const Moments &now = model.moments[size_t(instruction)];
        const bool is_physical = !random.below(3);
        const auto [address, size] = pick();
        // The physical memory that the instruction finds there.
        std::vector<Range> places;
        for (uint64_t at = address; at < address + size;)
        {
            const uint64_t offset = at % rxt::page_size;
            const uint64_t length = std::min(address + size - at, rxt::page_size - offset);
            const auto place = look_up(now.told, now.tables, at / rxt::page_size);
            if (is_physical)
                places.push_back({at, length});
            else if (place && !place->is_device)
                places.push_back({place->frame * rxt::page_size + offset, length});
            at += length;
        }
        std::vector<MemoryUse> uses;
        const Whole *last = nullptr;
        for (const Fact &fact : model.facts)
        {
            const bool is_here = std::any_of(places.begin(), places.end(),
                                             [&](const Range &place)
                                             {
                                                 return fact.contains(place.address) ||
                                                        fact.address - place.address < place.size;
                                             });
            if (fact.kind == Fact::look || !is_here || (fact.whole && fact.whole.get() == last))
                continue;
            last = fact.whole.get();
            MemoryUse use;
            use.kind = fact.kind == Fact::read     ? MemoryUse::Kind::read
                       : fact.kind == Fact::write  ? MemoryUse::Kind::write
                       : fact.kind == Fact::change ? MemoryUse::Kind::change
                                                   : MemoryUse::Kind::gap;
            use.event = fact.instruction < model.moments.size() ? event_of(lane, fact.instruction)
                                                                : std::nullopt;
            if (last)
                use.address = last->address;
            if (fact.size && !fact.offset)
                use.physical = fact.address;
            if (fact.size)
                use.size = last ? last->size : fact.size;
            use.bytes = last ? last->bytes : fact.bytes;
            uses.push_back(std::move(use));
        }
        const uint64_t event = *store.event_of(lane, instruction);
        const std::string wrong = UseList(std::move(uses))
                                      .check(store, event, {address, address + size - 1},
                                             is_physical, has_changes && !places.empty(), random);
        check(wrong.empty(), name + ": uses of " + std::to_string(size) + " bytes at " +
                                 (is_physical ? "physical " : "") + std::to_string(address) +
                                 " for event " + std::to_string(event) + ", " + wrong);
    }

    void test_memory(uint32_t lane, uint64_t instruction)
    {
        const Moments &now = lanes[lane].moments[size_t(instruction)];
        const uint64_t event = *store.event_of(lane, instruction);
        const Moment moment = random.below(2) ? Moment::before : Moment::after;
        const bool is_physical = !random.below(3);
        const auto [address, size] = pick();
        const std::string text = name + (is_physical ? ": physical memory" : ": memory") +
                                 " of event " + std::to_string(event) + " at " +
                                 std::to_string(address) + " with " + std::to_string(size) +
                                 " bytes";
        const MemoryState state = is_physical
                                      ? store.states().physical_memory(event, moment, address, size)
                                      : store.states().memory(event, moment, address, size);
        const Memory &truth = moment == Moment::before ? now.memory_before : now.memory_after;
        uint64_t next = address;
        for (const MemoryPart &part : state.parts)
        {
            if (!check(part.address == next && part.size &&
                           (part.bytes.empty() || part.bytes.size() == part.size),
                       text + ": parts"))
                return;
            next += part.size;
            for (uint64_t at = 0; at < part.size; ++at)
            {
                const uint64_t byte = part.address + at;
                // Nothing happens to the others.
                if (!is_used(byte) && byte % 97)
                    continue;
                if (!test_byte(lane, instruction, moment, is_physical, part, at, truth, text))
                    return;
            }
        }
        check(next == address + size && !state.mapping, text + ": size");
    }

    bool test_byte(uint32_t lane, uint64_t instruction, Moment moment, bool is_physical,
                   const MemoryPart &part, uint64_t at, const Memory &truth,
                   const std::string &text)
    {
        const Moments &now = lanes[lane].moments[size_t(instruction)];
        const uint64_t address = part.address + at;
        const auto place = look_up(now.told, now.tables, address / rxt::page_size);
        std::optional<uint64_t> physical;
        if (is_physical)
            physical = address;
        else if (place)
            physical = place->frame * rxt::page_size + address % rxt::page_size;
        Expected expected;
        if (!physical)
            expected.absence = Absence::no_page;
        else if (!is_physical && place->is_device)
            expected.absence = Absence::device;
        else
            expected = expect(lanes[lane], instruction, moment, *physical, has_changes);
        const bool is_own =
            expected.instruction == instruction &&
            (expected.evidence == Evidence::read || expected.evidence == Evidence::write);
        const bool is_certain = expected.value && (has_changes || is_own);
        expected.instruction = event_of(lane, expected.instruction);
        Expected found;
        if (!part.bytes.empty())
            found.value = part.bytes[size_t(at)];
        found.evidence = part.evidence;
        found.absence = part.absence;
        found.instruction = part.event;
        const auto index = physical ? index_of(*physical) : std::nullopt;
        const bool is_true = !is_certain || !index || truth[*index] == *found.value;
        certain += is_certain;
        return check(found == expected && part.is_certain == is_certain && is_true &&
                         physical == (part.physical ? std::optional<uint64_t>(*part.physical + at)
                                                    : std::nullopt),
                     text + ": byte " + std::to_string(address - part.address) + " has " +
                         show(found) + " instead of " + show(expected));
    }
};

void test_random(uint32_t chunk_instructions, bool has_changes, uint64_t seed)
{
    const std::string name = "random machine " + std::to_string(seed) + " with chunks of " +
                             std::to_string(chunk_instructions) +
                             (has_changes ? "" : " without the changes of others");
    const auto bytes = std::make_shared<std::vector<uint8_t>>();
    rxt::Config config;
    using rxt::Capability;
    for (const Capability capability :
         {Capability::instruction_bytes, Capability::reads, Capability::writes, Capability::domains,
          Capability::translations})
        config.capabilities |= uint64_t(capability);
    if (has_changes)
        config.capabilities |= uint64_t(Capability::external_writes);
    config.chunk_instructions = chunk_instructions;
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
    Machine machine{store, lanes, has_changes, name, random};
    for (int round = 0; round < 600; ++round)
    {
        const uint32_t lane = uint32_t(random.below(lanes.size()));
        const uint64_t instruction = random.below(lanes[lane].moments.size());
        machine.test_memory(lane, instruction);
        if (round % 8 == 0)
            machine.test_pages(lane, instruction);
        if (round % 4 == 0)
            machine.test_uses(lane, instruction);
    }
    check(machine.certain > 1000 || !has_changes, name + " tells much about its memory");
}

// A program has no physical memory.
void test_unavailable(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/memory.rxt");
    const Store store(file, file->bytes());
    bool is_unavailable = false;
    try
    {
        store.states().physical_memory(0, Moment::before, 0, 1);
    }
    catch (const UnavailableError &)
    {
        is_unavailable = true;
    }
    check(is_unavailable, "a program without physical memory");
    check(!store.states().page(0, 0), "a program without physical pages");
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
