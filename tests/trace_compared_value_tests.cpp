// Which values functions and memory had in groups of recordings, and which texts they used.
// Random programs write down every value that they pass, return, read and write.
#include "trace/comparison.hpp"
#include "trace/consensus.hpp"
#include "trace/rxt/system.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <string>

using namespace chernobog::trace;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    if (++failures <= 30)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    return false;
}

struct Random
{
    uint64_t state;

    uint64_t next()
    {
        state += 0x9e3779b97f4a7c15;
        uint64_t value = state;
        value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
        value = (value ^ value >> 27) * 0x94d049bb133111eb;
        return value ^ value >> 31;
    }
    uint64_t below(uint64_t limit) { return next() % limit; }
};

// ---- Programs ----

// Images of the program and of a library. The end of both is not that of a page.
constexpr uint64_t image_size = 0x2800, page_size = 0x1000;
constexpr const char *names[] = {"rax", "rdi", "rsi", "rdx", "rcx", "rsp"};
constexpr uint16_t rax = 0, rdi = 1, rsp = 5;

// A value that something had, before it is known which numbers are addresses.
struct Seen
{
    enum class What
    {
        argument,
        result,
        read,
        write
    };
    What what = What::argument;
    // The function, or the memory if it is in an image.
    std::optional<CommonAddress> address;
    // Of the argument, or of the memory in bytes.
    uint64_t number = 0;
    std::optional<uint64_t> value;
    uint64_t event = 0;
    // The event that a part must have.
    uint64_t chosen = 0;
};

// A copy of an image from an event on.
struct Copy
{
    uint32_t image = 0;
    uint64_t base = 0, event = 0;
};

struct Recorded
{
    std::shared_ptr<Store> store;
    std::vector<Seen> seen;
    std::vector<Copy> copies;
    // Pages that were used or ran.
    std::set<uint64_t> pages;

    CommonValue find(uint64_t value, bool is_whole, uint64_t event) const
    {
        if (!is_whole || value < page_size)
            return {CommonValue::Kind::number, 0, value};
        for (size_t at = copies.size(); at-- > 0;)
            if (copies[at].event <= event && value - copies[at].base < image_size)
                return {CommonValue::Kind::place, copies[at].image, value - copies[at].base};
        if (pages.count(value / page_size))
            return {CommonValue::Kind::memory, 0, 0};
        return {CommonValue::Kind::number, 0, value};
    }
};

// A recording of one lane in memory, with everything that the values need.
class File
{
  public:
    explicit File(uint32_t chunk_instructions)
        : writer_([this](Bytes bytes)
                  { memory_->insert(memory_->end(), bytes.begin(), bytes.end()); },
                  make_config(chunk_instructions)),
          lane(writer_, "", 1)
    {
        Output process;
        process.varint(uint64_t(9));
        process.varint(uint64_t(1));
        lane.system_event(rxt::system_code::process, std::move(process));
    }

    void load(uint64_t number, uint64_t base, bool is_program)
    {
        const std::string identity = is_program ? "program" : "library";
        Output module;
        for (const uint64_t value : {number, base, image_size, uint64_t(0), uint64_t(is_program),
                                     uint64_t(rxt::ImageFormat::elf), uint64_t(identity.size())})
            module.varint(value);
        module.raw({identity.data(), identity.size()});
        module.varint(uint64_t(0));
        module.text("/lib/" + identity);
        lane.system_event(rxt::system_code::loaded, std::move(module));
    }

    void run(uint64_t address, uint8_t mode, const std::vector<uint8_t> &code)
    {
        lane.instruction(lane.site(address, mode, {code.data(), code.size()}));
    }

    std::shared_ptr<Store> finish()
    {
        lane.finish(rxt::EndReason::guest_exit, "", 0);
        writer_.finish();
        return std::make_shared<Store>(memory_, Bytes{memory_->data(), memory_->size()});
    }

  private:
    static rxt::Config make_config(uint32_t chunk_instructions)
    {
        rxt::Config config;
        config.architecture.isa = rxt::Isa::x86_64;
        for (const char *const name : names)
            config.architecture.add(name, rxt::RegisterClass::scalar, 64);
        using rxt::Capability;
        for (const Capability capability :
             {Capability::instruction_bytes, Capability::registers, Capability::reads,
              Capability::writes, Capability::lifecycle, Capability::modules,
              Capability::transitions})
            config.capabilities |= uint64_t(capability);
        config.chunk_instructions = chunk_instructions;
        return config;
    }

    const std::shared_ptr<std::vector<uint8_t>> memory_ = std::make_shared<std::vector<uint8_t>>();
    rxt::RecordingWriter writer_;

  public:
    rxt::LaneWriter lane;
};

// Runs a program with other values each time.
class Run
{
  public:
    Run(Random random, uint64_t steps)
        : random_(random), file_(uint32_t(5 + random_.below(random_.below(2) ? 30 : 3000)))
    {
        load(0);
        load(1);
        lowest_ = 500 * random_.below(2);
        width_ = random_.below(2) ? 200 : 1000;
        has_large_numbers_ = random_.below(2);
        is_varied_ = steps > 1000 && random_.below(3);
        heap_ = 0x700000000000 + page_size * random_.below(100000);
        stack_ = 0x7ff000000000 + page_size * random_.below(100000) + 0x800;
        step(0, 0, {}, {{rsp, stack_}});
        // Later, there are addresses of these pages.
        for (uint64_t page = 0; page < 2; ++page)
            use(true, heap_ + 2 * page_size * page, 8, 0);
        while (result_.seen.size() < steps)
        {
            if (!random_.below(20))
                load(1);
            if (random_.below(3))
                use_memory();
            else
                call(random_.below(is_varied_ ? 2 : 6), 0);
        }
        result_.store = file_.finish();
    }

    Recorded take() { return std::move(result_); }

  private:
    struct Change
    {
        uint16_t cell;
        uint64_t value;
    };

    void load(uint32_t image)
    {
        // Often in a part of the copy before it, so that the same pages have something else.
        const uint64_t base = bases_[image] && random_.below(2)
                                  ? bases_[image] + page_size * (random_.below(5) - 2)
                                  : (image ? 0x7e0000000000 : 0x550000000000) +
                                        page_size * (2 + random_.below(1000000));
        bases_[image] = base;
        result_.copies.push_back({image, base, lane_.instructions()});
        file_.load(result_.copies.size(), base, !image);
    }

    // Runs an instruction. Its accesses must have been told already.
    void step(uint32_t image, uint64_t offset, const std::vector<uint8_t> &code,
              const std::vector<Change> &changes)
    {
        const uint64_t address = bases_[image] + offset;
        result_.pages.insert(address / page_size);
        for (const Change &change : changes)
        {
            lane_.change(change.cell, change.value);
            registers_[change.cell] = change.value;
        }
        file_.run(address, 64, code.empty() ? std::vector<uint8_t>{0x90} : code);
    }

    // Tells an access of the next instruction.
    void access(bool is_write, uint64_t address, uint64_t size,
                const std::optional<uint64_t> &value)
    {
        if (value)
            lane_.access(is_write, address, unsigned(size), *value);
        else
            lane_.unknown_access(is_write, address, size);
        const uint64_t event = lane_.instructions();
        for (uint64_t at = 0; at < size; at += 8)
        {
            Seen seen;
            seen.what = is_write ? Seen::What::write : Seen::What::read;
            seen.address = place_of(address + at, event);
            seen.number = std::min<uint64_t>(size - at, 8);
            seen.value = value;
            seen.event = seen.chosen = event;
            result_.seen.push_back(seen);
        }
        result_.pages.insert(address / page_size);
        result_.pages.insert((address + size - 1) / page_size);
    }

    void use(bool is_write, uint64_t address, uint64_t size, const std::optional<uint64_t> &value)
    {
        access(is_write, address, size, value);
        step(0, 0x40 + 4 * random_.below(8), {}, {});
    }

    std::optional<CommonAddress> place_of(uint64_t address, uint64_t event) const
    {
        const CommonValue value = result_.find(address, true, event);
        return value.kind == CommonValue::Kind::place
                   ? std::optional(CommonAddress{value.image, value.number})
                   : std::nullopt;
    }

    uint64_t choose_value()
    {
        if (is_varied_ && random_.below(4))
            return lowest_ + random_.below(width_);
        switch (random_.below(8))
        {
        case 0:
            return bases_[random_.below(2)] + random_.below(6) * 8;
        case 1:
            return heap_ + random_.below(3) * page_size + random_.below(4);
        case 2:
            return stack_ - random_.below(64);
        case 3:
            // Many different ones.
            return lowest_ + random_.below(width_);
        case 4:
            // Behind the end of an image.
            if (has_large_numbers_)
                return bases_[1] + image_size + random_.below(2) * page_size;
            [[fallthrough]];
        default:
            return lowest_ + random_.below(4);
        }
    }

    void use_memory()
    {
        const uint64_t size = uint64_t(1) << random_.below(4);
        const uint64_t mask = size == 8 ? ~uint64_t(0) : (uint64_t(1) << 8 * size) - 1;
        const uint64_t offset = 0x2000 + 8 * random_.below(6);
        const uint64_t address =
            random_.below(5)   ? bases_[random_.below(2)] + offset
            : random_.below(2) ? heap_ + 2 * page_size * random_.below(2) + 8 * random_.below(4)
                               : bases_[0] + image_size + 8 * random_.below(4);
        if (random_.below(12))
            use(random_.below(2), address, size, choose_value() & mask);
        else
            use(random_.below(2), address, 1 + random_.below(30), std::nullopt);
    }

    // Three functions of the program and three of the library.
    void call(uint64_t function, unsigned depth)
    {
        const uint32_t image = function >= 3;
        const uint64_t offset = 0x400 + 0x100 * (function % 3);
        if (!random_.below(10))
        {
            lane_.forget_registers();
            registers_ = {};
            step(0, 0x20, {}, {{rsp, stack_}});
        }
        // Not all functions have as many arguments.
        for (uint16_t number = 0; number < 4; ++number)
            if (random_.below(4))
                step(0, 0x60 + 4u * number, {}, {{uint16_t(rdi + number), choose_value()}});
        const uint64_t site = 0x80 + 0x10 * function, call_event = lane_.instructions();
        const uint64_t back = bases_[0] + site + 2;
        stack_ -= 8;
        access(true, stack_, 8, back);
        step(0, site, {0xff, 0xd0}, {{rsp, stack_}});
        const uint64_t entry = lane_.instructions();
        for (uint16_t number = 0; number < 4; ++number)
            add_value(Seen::What::argument, {image, offset}, number,
                      registers_[size_t(rdi) + number], entry, call_event);
        step(image, offset, {}, {});
        for (uint64_t count = random_.below(3); count; --count)
            use_memory();
        // Only where the bases of the images do not change meanwhile.
        if (depth < 2 && !random_.below(3))
            call(random_.below(6), depth + 1);
        if (random_.below(4))
            step(image, offset + 4, {}, {{rax, choose_value()}});
        access(false, stack_, 8, back);
        add_value(Seen::What::result, {image, offset}, 0, registers_[rax], lane_.instructions(),
                  call_event);
        stack_ += 8;
        step(image, offset + 8, {0xc3}, {{rsp, stack_}});
        // The instruction behind the call.
        step(0, site + 2, {}, {});
    }

    void add_value(Seen::What what, const CommonAddress &function, uint64_t number,
                   const std::optional<uint64_t> &value, uint64_t event, uint64_t chosen)
    {
        result_.seen.push_back({what, function, number, value, event, chosen});
    }

    Random random_;
    File file_;
    rxt::LaneWriter &lane_ = file_.lane;
    Recorded result_;
    uint64_t bases_[2] = {}, heap_ = 0, stack_ = 0;
    // The numbers of some runs are greater than those of others.
    uint64_t lowest_ = 0, width_ = 0;
    bool has_large_numbers_ = false;
    // Has few functions with more different values than are kept.
    bool is_varied_ = false;
    // By cell.
    std::array<std::optional<uint64_t>, std::size(names)> registers_;
};

// ---- What must be found ----

struct Expected
{
    uint64_t known = 0, unknown = 0, reads = 0, writes = 0;
    // The number of times and the first event.
    std::map<CommonValue, std::pair<uint64_t, uint64_t>> values;
    std::optional<CommonValue> last;
    std::optional<uint64_t> event;

    bool is_many() const { return values.size() > ValueSet::most; }
};
// What it is about: whether it is memory, where, and which argument or how many bytes.
using Key = std::tuple<bool, CommonAddress, uint64_t>;

struct Part
{
    size_t recording = 0;
    uint64_t begin = 0, end = 0;
};

std::map<Key, Expected> collect(const Recorded &recorded, const Part &part, uint64_t &outside)
{
    std::map<Key, Expected> result;
    for (const Seen &seen : recorded.seen)
    {
        if (seen.chosen < part.begin || seen.chosen >= part.end)
            continue;
        const bool is_memory = seen.what == Seen::What::read || seen.what == Seen::What::write;
        if (!seen.address)
        {
            ++outside;
            continue;
        }
        const uint64_t number =
            seen.what == Seen::What::result ? ComparedArgument::result : seen.number;
        Expected &expected = result[{is_memory, *seen.address, number}];
        expected.reads += seen.what == Seen::What::read;
        expected.writes += seen.what == Seen::What::write;
        if (!seen.value)
        {
            ++expected.unknown;
            continue;
        }
        const CommonValue value =
            recorded.find(*seen.value, !is_memory || seen.number == 8, seen.event);
        ++expected.known;
        auto &[count, first] = expected.values[value];
        first = count++ ? first : seen.event;
        expected.event = expected.event.value_or(seen.event);
        expected.last = value;
    }
    return result;
}

using Found = std::array<std::vector<const Expected *>, 2>;

Change find_expected_change(const Found &found)
{
    // Shares of each value in every part that tells some.
    std::map<CommonValue, std::array<std::vector<double>, 2>> shares;
    std::array<uint64_t, 2> known = {0, 0};
    std::array<bool, 2> is_many = {false, false};
    std::array<std::set<uint64_t>, 2> numbers;
    for (size_t side = 0; side < 2; ++side)
        for (const Expected *const part : found[side])
            if (part && part->known)
            {
                known[side] += part->known;
                is_many[side] = is_many[side] || part->is_many();
                for (const auto &[value, count] : part->values)
                {
                    shares[value][side].push_back(double(count.first) / double(part->known));
                    if (value.kind == CommonValue::Kind::number)
                        numbers[side].insert(value.number);
                }
            }
    if (!known[0] || !known[1])
        return known[0] ? Change::only_a : known[1] ? Change::only_b : Change::same;
    if (is_many[0] || is_many[1])
    {
        // By value.
        std::set<std::map<CommonValue, uint64_t>> counts;
        for (const auto &side : found)
            for (const Expected *const part : side)
                if (part && part->known)
                {
                    std::map<CommonValue, uint64_t> own;
                    for (const auto &[value, count] : part->values)
                        own[value] = count.first;
                    counts.insert(own);
                }
        if (counts.size() == 1)
            return Change::same;
        const auto has_more = [&](size_t one)
        {
            const std::set<uint64_t> &own = numbers[one], &other = numbers[1 - one];
            return !own.empty() && (other.empty() || *own.begin() < *other.begin() ||
                                    *own.rbegin() > *other.rbegin());
        };
        const bool is_lost = !is_many[1] || has_more(0), is_new = !is_many[0] || has_more(1);
        return is_new && is_lost ? Change::other
               : is_new          ? Change::more
               : is_lost         ? Change::less
                                 : Change::varies;
    }
    bool is_new = false, is_lost = false, has_shares = false, is_same = true;
    for (auto &[value, sides] : shares)
    {
        is_new |= sides[0].empty();
        is_lost |= sides[1].empty();
        for (size_t side = 0; side < 2; ++side)
        {
            // Parts with other values have none of this one.
            size_t parts = 0;
            for (const Expected *const part : found[side])
                parts += part && part->known;
            sides[side].resize(parts, 0);
            std::sort(sides[side].begin(), sides[side].end());
        }
        has_shares |= sides[0].front() > sides[1].back() || sides[1].front() > sides[0].back();
        is_same &= sides[0].front() == sides[1].back() && sides[0].back() == sides[1].front();
    }
    return is_new       ? is_lost ? Change::other : Change::more
           : is_lost    ? Change::less
           : has_shares ? Change::shares
           : is_same    ? Change::same
                        : Change::varies;
}

void compare(const ComparedValues &values, const Found &found, const std::string &title)
{
    // How many parts have the same values, by whether these are too many. Only then their
    // numbers count.
    std::map<std::pair<bool, std::map<CommonValue, uint64_t>>, uint32_t> sets;
    uint32_t applicable = 0, agreeing = 0;
    for (size_t side = 0; side < 2; ++side)
    {
        const ComparedValues::Side &actual = values.sides[side];
        uint64_t known = 0, unknown = 0, lowest = ~uint64_t(0), highest = 0;
        uint32_t parts = 0, first = 0;
        std::map<CommonValue, uint64_t> counts;
        bool is_many = false;
        for (uint32_t number = 0; number < found[side].size(); ++number)
        {
            const Expected *const part = found[side][number];
            if (!part)
                continue;
            unknown += part->unknown;
            if (!part->known)
                continue;
            if (!parts++)
            {
                first = number;
                check(actual.event == *part->event, title + "wrong first event");
            }
            known += part->known;
            is_many |= part->is_many();
            std::map<CommonValue, uint64_t> set;
            for (const auto &[value, count] : part->values)
            {
                counts[value] += count.first;
                set[value] = part->is_many() ? count.first : 1;
                if (value.kind == CommonValue::Kind::number)
                {
                    lowest = std::min(lowest, value.number);
                    highest = std::max(highest, value.number);
                }
            }
            ++applicable;
            agreeing = std::max(agreeing, ++sets[{part->is_many(), set}]);
            if (found[side].size() == 1)
                check(actual.last == part->last, title + "wrong last value");
        }
        check(actual.known == known && actual.unknown == unknown && actual.parts == parts &&
                  (!parts || actual.part == first),
              title + "wrong numbers of a side");
        check(actual.is_many == is_many, title + "wrong number of different values");
        check(actual.lowest == lowest && actual.highest == highest, title + "wrong range");
        if (is_many)
            counts.clear();
        for (const ComparedValues::Value &value : values.values)
        {
            const auto wanted = counts.find(value.value);
            check(value.sides[side].count == (wanted == counts.end() ? 0 : wanted->second),
                  title + "wrong count of a value");
            if (wanted == counts.end())
                continue;
            const Expected &part = *found[side][value.sides[side].part];
            const auto own = part.values.find(value.value);
            check(own != part.values.end() && own->second.second == value.sides[side].event,
                  title + "wrong event of a value");
            counts.erase(wanted);
        }
        check(counts.empty(), title + "values are missing");
    }
    check(values.agreement.applicable == applicable && values.agreement.agreeing == agreeing,
          title + "wrong agreement");
    const bool is_listed = !values.agreement.values.empty();
    check(is_listed == std::any_of(sets.begin(), sets.end(), [&](const auto &set)
                                   { return !set.first.first && set.second == agreeing; }),
          title + "too many values agree instead of known ones");
    std::map<CommonValue, uint64_t> listed;
    for (const CommonValue &value : values.agreement.values)
        listed[value] = 1;
    check(!is_listed || sets[{false, listed}] == agreeing, title + "wrong values of the agreement");
    check(find_change(values) == find_expected_change(found),
          title + "wrong change " + name_of(find_change(values)) + " instead of " +
              name_of(find_expected_change(found)));
}

void test_random(uint64_t seed)
{
    const std::string title = "seed " + std::to_string(seed) + ": ";
    Random random{seed * 0x9e3779b97f4a7c15};
    std::vector<Recorded> recordings;
    std::vector<ComparedRecording> stores;
    for (uint64_t count = 1 + random.below(4); count; --count)
        recordings.push_back(
            Run(Random{random.next()}, random.below(4) ? random.below(300) : 4000).take());
    for (const Recorded &recorded : recordings)
        stores.push_back({recorded.store.get(), nullptr});

    std::array<std::vector<Part>, 2> parts;
    Comparison::Sides sides;
    std::array<uint64_t, 2> outside = {0, 0};
    std::array<std::vector<std::map<Key, Expected>>, 2> expected;
    std::set<Key> keys;
    for (size_t side = 0; side < 2; ++side)
        for (uint64_t count = 1 + random.below(2) * random.below(3); count; --count)
        {
            Part part;
            part.recording = random.below(recordings.size());
            const Recorded &recorded = recordings[part.recording];
            part.end = recorded.store->events();
            Filter filter;
            if (random.below(3) == 0 && part.end > 2)
            {
                part.begin = random.below(part.end - 1);
                part.end = part.begin + 1 + random.below(part.end - part.begin - 1);
                filter.begin = part.begin;
                filter.end = part.end;
            }
            parts[side].push_back(part);
            sides[side].push_back({part.recording, filter});
            expected[side].push_back(collect(recorded, part, outside[side]));
            for (const auto &[key, values] : expected[side].back())
                if (std::get<0>(key) || values.known)
                    keys.insert(key);
        }
    const Comparison comparison(stores, sides, false);
    const auto find = [&](const Key &key)
    {
        Found found;
        for (size_t side = 0; side < 2; ++side)
            for (const std::map<Key, Expected> &part : expected[side])
            {
                const auto known = part.find(key);
                found[side].push_back(known == part.end() ? nullptr : &known->second);
            }
        return found;
    };

    size_t count = 0;
    const auto arguments = comparison.arguments({});
    for (const ComparedArgument &argument : *arguments)
    {
        const Key key{false, argument.function, argument.number};
        const std::string place = title + "argument " + std::to_string(argument.number) + " of " +
                                  std::to_string(argument.function.address) + ": ";
        check(keys.count(key), place + "is not expected");
        const bool is_result = argument.number == ComparedArgument::result;
        check(argument.place == std::string(names[is_result ? rax : rdi + argument.number]),
              place + "wrong register");
        compare(argument.values, find(key), place);
        ++count;
    }
    const MemoryComparison &memory = comparison.memory();
    for (const ComparedMemory &entry : memory.memory)
    {
        const Key key{true, entry.address, entry.size};
        const std::string place = title + "memory at " + std::to_string(entry.address.address) +
                                  " with " + std::to_string(entry.size) + " bytes: ";
        check(keys.count(key), place + "is not expected");
        const Found found = find(key);
        compare(entry.values, found, place);
        for (size_t side = 0; side < 2; ++side)
        {
            uint64_t reads = 0, writes = 0;
            for (const Expected *const part : found[side])
            {
                reads += part ? part->reads : 0;
                writes += part ? part->writes : 0;
            }
            check(entry.uses[side].reads == reads && entry.uses[side].writes == writes,
                  place + "wrong number of uses");
        }
        ++count;
    }
    check(count == keys.size(), title + "wrong number of places");
    check(memory.outside == outside, title + "wrong number of uses outside of images");
}

// ---- Arguments on the stack ----

// Programs for 32-bit x86 write them down in front of a call.
void test_stack_arguments()
{
    const auto record = [](uint32_t second, uint32_t chunk_instructions)
    {
        constexpr uint64_t base = 0x8048000, stack = 0xffffd000;
        File file(chunk_instructions);
        file.load(1, base, true);
        const auto write = [&](uint64_t address, uint64_t value)
        { file.lane.access(true, address, 4, value); };
        file.lane.change(rsp, stack);
        file.run(base, 32, {0x90});
        // The third argument is not written, and the fourth one only in part.
        file.lane.access(true, stack + 12, 1, 0x55);
        file.run(base + 1, 32, {0x90});
        write(stack + 4, second);
        file.run(base + 2, 32, {0x90});
        write(stack, base + 0x2010);
        file.run(base + 3, 32, {0x90});
        write(stack - 4, base + 6);
        file.lane.change(rsp, stack - 4);
        file.run(base + 4, 32, {0xff, 0xd0});
        // The function changes its first argument. The value that it was given counts.
        write(stack, 7);
        file.lane.change(rax, 0xffffffff00000000 | second);
        file.run(base + 0x400, 32, {0x90});
        file.lane.access(false, stack - 4, 4, base + 6);
        file.lane.change(rsp, stack);
        file.run(base + 0x401, 32, {0xc3});
        file.run(base + 6, 32, {0x90});
        return file.finish();
    };
    const auto compare = [&](uint32_t chunk_instructions, const Prototypes &prototypes = {})
    {
        const auto first = record(5, chunk_instructions), second = record(6, chunk_instructions);
        const Comparison comparison({{first.get(), nullptr}, {second.get(), nullptr}},
                                    {{{ComparedPart{0, {}}}, {ComparedPart{1, {}}}}}, false);
        std::string result;
        const auto arguments = comparison.arguments(prototypes);
        for (const ComparedArgument &argument : *arguments)
        {
            const bool is_result = argument.number == ComparedArgument::result;
            result += (is_result ? "result" : std::to_string(argument.number)) + ' ' +
                      (argument.place.empty() ? "stack" : argument.place) + ' ' +
                      name_of(find_change(argument.values));
            for (const ComparedValues::Side &side : argument.values.sides)
                result += side.last ? (side.last->kind == CommonValue::Kind::place ? " +" : " ") +
                                          std::to_string(side.last->number)
                                    : " -";
            result += '\n';
        }
        return result;
    };
    check(compare(1000) == "0 stack same +8208 +8208\n1 stack other 5 6\nresult eax other 5 6\n",
          "wrong arguments on the stack: " + compare(1000));
    // A chunk with only the last instruction before the call has only the first argument.
    check(compare(3) == "0 stack same +8208 +8208\nresult eax other 5 6\n",
          "wrong arguments that were written in another chunk: " + compare(3));

    // What a prototype tells counts more: one byte at the fourth place, a register that has
    // the second value only after the call, and two words that are no number. It gives nothing
    // back.
    const auto parameter =
        [](const char *place, const std::optional<uint64_t> &stack, uint32_t size)
    {
        Parameter result;
        result.place = place;
        result.stack = stack;
        result.size = size;
        return result;
    };
    Prototypes prototypes;
    Prototype &function = prototypes[{0, 0x400}];
    function.arguments = {parameter("", 12, 1), parameter("sp", std::nullopt, 2),
                          parameter("", 4, 16), parameter("", std::nullopt, 4),
                          parameter("", 4, 2)};
    check(compare(1000, prototypes) ==
              "0 stack same 85 85\n1 sp same 53244 53244\n4 stack other 5 6\n",
          "wrong arguments of a prototype: " + compare(1000, prototypes));
    function.result = parameter("al", std::nullopt, 1);
    function.arguments.clear();
    check(compare(1000, prototypes) == "result al other 5 6\n",
          "wrong result of a prototype: " + compare(1000, prototypes));
}

// ---- Texts ----

void test_texts()
{
    // Each side reads some texts, one byte after the other.
    const auto record = [](uint64_t place, const std::vector<std::string> &texts)
    {
        File file(1000);
        for (const std::string &text : texts)
        {
            for (size_t at = 0; at <= text.size(); ++at)
            {
                file.lane.access(false, place + at, 1, uint8_t(text.c_str()[at]));
                file.run(0x1000, 64, {0x90});
            }
            place += 0x100;
        }
        return file.finish();
    };
    const auto first = record(0x100000, {"always there", "only first", "always there"}),
               second = record(0x200000, {"always there", "only second"});
    const auto compare = [&](Comparison::Sides sides)
    {
        const Comparison comparison({{first.get(), nullptr}, {second.get(), nullptr}},
                                    std::move(sides), false);
        std::string result;
        for (const ComparedText &text : comparison.texts().texts)
            result += text.text + ' ' + name_of(find_change(text.sides)) + ' ' +
                      std::to_string(text.sides[0].count) + ' ' +
                      std::to_string(text.sides[1].count) + '\n';
        return result;
    };
    const ComparedPart one{0, {}}, other{1, {}};
    check(compare({{{one}, {other}}}) ==
              "always there less 2 1\nonly first only-a 1 0\nonly second only-b 0 1\n",
          "wrong texts of two recordings");
    check(compare({{{one, other}, {other}}}) ==
              "always there varies 3 1\nonly first varies 1 0\nonly second varies 1 1\n",
          "wrong texts of a group");
    // Only the reads of the first text.
    Filter filter;
    filter.end = 13;
    check(compare({{{ComparedPart{0, filter}}, {other}}}) ==
              "always there same 1 1\nonly second only-b 0 1\n",
          "wrong texts of a part");
}

// ---- Agreement ----

void test_agreement()
{
    const auto number = [](uint64_t value)
    { return CommonValue{CommonValue::Kind::number, 0, value}; };
    const auto describe = [&](std::vector<DistinctValues> parts)
    {
        const Agreement agreement = find_agreement(std::move(parts));
        std::string text = std::string(name_of(find_standing(agreement))) + ' ' +
                           std::to_string(agreement.applicable) + ' ' +
                           std::to_string(agreement.agreeing);
        for (const CommonValue &value : agreement.values)
            text += ' ' + std::to_string(value.number);
        return text;
    };
    check(describe({}) == "unknown 0 0", "nothing is not unknown");
    const DistinctValues one{{number(5)}}, two{{number(5), number(6)}}, other{{number(1)}};
    check(describe({one}) == "observed 1 1 5", "one recording is more than an observation");
    check(describe({one, one, one}) == "consensus 3 3 5", "equal values do not agree");
    check(describe({other, two, two}) == "variable 3 2 5 6", "other values agree");
    // Too many of them.
    const auto many = [&](uint64_t first, uint64_t repeated, bool is_reversed)
    {
        ValueSet set;
        for (uint64_t at = 0; at < 100; ++at)
            set.add(number(first + (is_reversed ? 99 - at : at)), at);
        set.add(number(repeated), 100);
        return DistinctValues{{}, set.checksum(), set.known()};
    };
    check(describe({many(0, 7, false), many(0, 7, true)}) == "consensus 2 2",
          "the order of many values matters");
    check(describe({many(0, 7, false), many(0, 8, false)}) == "variable 2 1",
          "many values agree although one is more frequent");
    check(describe({many(0, 7, false), many(1, 7, false)}) == "variable 2 1",
          "other values agree when there are many");
    check(describe({many(0, 7, false), other}) == "variable 2 1 1", "many values agree with one");
}
} // namespace

// Other seeds: trace_compared_value_tests [FIRST COUNT]
int main(int argc, char **argv)
{
    test_stack_arguments();
    test_texts();
    test_agreement();
    const uint64_t first = argc == 3 ? std::stoull(argv[1]) : 1,
                   count = argc == 3 ? std::stoull(argv[2]) : 300;
    for (uint64_t seed = first; seed < first + count; ++seed)
        test_random(seed);
    return failures ? 1 : 0;
}
