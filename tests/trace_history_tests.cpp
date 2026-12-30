// Processes, address spaces and loaded images: how their events are read, what
// follows from them, and queries that select by them.
#include "trace/coverage.hpp"
#include "trace/file.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <cstdio>
#include <deque>
#include <map>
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

// ---- Events ----

Output numbers(std::initializer_list<uint64_t> values)
{
    Output payload;
    for (const uint64_t value : values)
        payload.varint(value);
    return payload;
}

Output module_payload(const rxt::Module &module)
{
    Output payload = numbers({module.number, module.base, module.size, module.preferred,
                              uint64_t(module.is_program), uint64_t(module.format)});
    payload.data({module.identity.data(), module.identity.size()});
    if (module.digest)
        payload.data({module.digest->data(), module.digest->size()});
    else
        payload.varint(0);
    payload.text(module.path);
    return payload;
}

std::optional<rxt::SystemEvent> decode(uint16_t code, Bytes bytes)
{
    rxt::Event event;
    event.code = rxt::EventCode(code);
    event.bytes = bytes;
    return rxt::decode_system_event(event);
}

bool is_damaged(uint16_t code, Bytes bytes)
{
    try
    {
        decode(code, bytes);
    }
    catch (const FormatError &)
    {
        return true;
    }
    return false;
}

void test_events()
{
    using namespace rxt;
    Module module;
    module.number = 300;
    module.base = 0xffff800080000000;
    module.size = 0x2000;
    module.preferred = 0x10000;
    module.is_program = true;
    module.format = ImageFormat::pe;
    module.identity = {1, 2, 3};
    module.digest.emplace().fill(7);
    module.path = "C:\\größe.exe";
    Output mapped = numbers({0x1000, 0x2000, 5, 1, 0x3000});
    mapped.text("file");
    Output called = numbers({9, 1, 257});
    called.text("openat");
    called.varint(2);
    called.varint(5);
    called.varint(1000);
    Output exception = numbers({9, 1, 14, 4, 1, 0x10, 0x401000});
    exception.text("#PF");
    Output stored = numbers({0x7ffd, 3});
    stored.text("abc");
    Output registers = numbers({1, 2});
    registers.text("cr3");
    registers.text("\x01\x02");
    registers.text("gdt");
    registers.text("123456789");
    const std::map<uint16_t, Output> events = {
        {system_code::process, numbers({100, 2})},
        {system_code::translation, numbers({1, 0x1000, 0x2000, 300})},
        {system_code::privilege, numbers({3})},
        {system_code::loaded, module_payload(module)},
        {system_code::unloaded, numbers({300})},
        {system_code::mapped, mapped},
        {system_code::unmapped, numbers({0x1000, 0x2000})},
        {system_code::is_protected, numbers({0x1000, 0x2000, 9})},
        {system_code::called, called},
        {system_code::returned, numbers({9, 1, 257, 1, 500})},
        {system_code::exception, exception},
        {system_code::resumed, numbers({9})},
        {system_code::thread, numbers({9, 2, 11})},
        {system_code::process_ended, numbers({100, 1, 3})},
        {system_code::cpu, numbers({1, 4})},
        {system_code::page, numbers({0xffff880000123, 4 | 8 | 1, 0xfee00})},
        {system_code::stored, stored},
        {system_code::contents, numbers({0x7ffd, 0x3000, 4, 0x12345})},
        {system_code::registers, registers}};
    for (const auto &entry : events)
    {
        const std::string name = "event " + std::to_string(entry.first);
        const Bytes bytes = entry.second.view();
        const std::optional<SystemEvent> event = decode(entry.first, bytes);
        check(event && event->index() == size_t(entry.first - system_code::process),
              name + " is read");
        for (size_t size = 0; size < bytes.size; ++size)
            check(is_damaged(entry.first, {bytes.data, size}),
                  name + " with " + std::to_string(size) + " bytes is damaged");
        // A later version can say more.
        Output longer = entry.second;
        longer.varint(12345);
        check(!is_damaged(entry.first, longer.view()), name + " can have more fields");
    }
    const auto read = [&](uint16_t code) { return *decode(code, events.at(code).view()); };
    const auto loaded = std::get<Module>(read(system_code::loaded));
    check(loaded.number == module.number && loaded.base == module.base &&
              loaded.size == module.size && loaded.preferred == module.preferred &&
              loaded.is_program && loaded.format == module.format &&
              loaded.identity == module.identity && loaded.digest == module.digest &&
              loaded.path == module.path,
          "the fields of an image");
    const auto map = std::get<MapEvent>(read(system_code::mapped));
    check(map.address == 0x1000 && map.length == 0x2000 &&
              map.access == (access::read | access::execute) && map.offset == 0x3000 &&
              map.name == "file",
          "the fields of mapped memory");
    const auto call = std::get<CallEvent>(read(system_code::called));
    check(call.context == 9 && call.number == 257 && call.name == "openat" &&
              call.arguments == std::vector<uint64_t>{5, 1000},
          "the fields of a call");
    const auto answer = std::get<ReturnEvent>(read(system_code::returned));
    check(answer.context == 9 && answer.number == 257 && answer.has_failed && answer.value == 500,
          "the fields of a return");
    const auto fault = std::get<ExceptionEvent>(read(system_code::exception));
    check(fault.context == 9 && fault.cause == Cause::instruction && fault.number == 14 &&
              fault.detail == 4 && fault.address == 0x10 && fault.source == 0x401000 &&
              fault.name == "#PF",
          "the fields of an exception");
    const auto thread = std::get<ThreadEvent>(read(system_code::thread));
    check(thread.context == 9 && thread.ending && thread.ending->is_killed &&
              thread.ending->status == 11,
          "the end of a thread");
    check(!std::get<ThreadEvent>(*decode(system_code::thread, numbers({9, 0}).view())).ending,
          "the start of a thread");
    check(
        !std::get<TranslationEvent>(*decode(system_code::translation, numbers({0}).view())).tables,
        "no translation");

    // Values that this version does not know are not errors where they only
    // add something.
    check(!decode(system_code::cpu, numbers({1, 99}).view()), "an unknown change of a CPU");
    const auto page = std::get<PageEvent>(read(system_code::page));
    check(page.number == 0xffff880000123 && page.reach == Reach::upper &&
              page.place == Place{0xfee00, true},
          "the place of a page");
    const auto gone = std::get<PageEvent>(*decode(system_code::page, numbers({7, 2}).view()));
    check(gone.number == 7 && gone.reach == Reach::everywhere && !gone.place,
          "a page that is not mapped any more");
    check(is_damaged(system_code::page, numbers({1, 7, 1}).view()), "an unknown kind of tables");
    const auto change = std::get<StoreEvent>(read(system_code::stored));
    check(change.address == 0x7ffd && change.length == 3 && change.bytes.size == 3 &&
              change.bytes[1] == 'b',
          "a change of physical memory");
    const Output lost = numbers({0x7ffd, 3, 0});
    const auto unknown = std::get<StoreEvent>(*decode(system_code::stored, lost.view()));
    check(unknown.length == 3 && !unknown.bytes.size, "an unknown change of physical memory");
    check(is_damaged(system_code::stored, numbers({1, 3, 2, 0, 0}).view()),
          "a change with too few contents");
    const auto told = std::get<ContentsEvent>(read(system_code::contents));
    check(told.address == 0x7ffd && told.length == 0x3000 && told.place && told.place->lane == 3 &&
              told.place->offset == 0x12345,
          "contents of memory");
    const Output zeros = numbers({0x7ffd, 0x3000, 0});
    check(!std::get<ContentsEvent>(*decode(system_code::contents, zeros.view())).place,
          "memory that has only zeros");
    check(is_damaged(system_code::contents, numbers({1, 1, (uint64_t(1) << 32) + 1, 0}).view()),
          "contents of a lane that cannot exist");
    const auto state = std::get<SystemRegistersEvent>(read(system_code::registers));
    check(state.context == 1 && state.registers.size() == 2 && state.registers[0].name == "cr3" &&
              state.registers[0].bytes == std::vector<uint8_t>{1, 2} &&
              state.registers[1].name == "gdt" && state.registers[1].bytes.size() == 9,
          "system registers");
    check(!decode(system_code::registers + 1, numbers({1}).view()), "an unknown event");
    check(!decode(uint16_t(EventCode::gap), {}), "an event of another kind");
    check(std::get<ExceptionEvent>(
              *decode(system_code::exception, numbers({9, 77, 1, 2, 0, 3, 0}).view()))
                  .cause == Cause::unknown,
          "an unknown cause");
    check(is_damaged(system_code::thread, numbers({9, 3, 0}).view()), "an unknown end");
    check(is_damaged(system_code::translation, numbers({2, 0, 0, 0}).view()),
          "an unknown kind of translation");
    module.identity.clear();
    module.digest.reset();
    module.path = "\xff";
    check(is_damaged(system_code::loaded, module_payload(module).view()),
          "a path that is not text");
    module.path.clear();
    check(!is_damaged(system_code::loaded, module_payload(module).view()),
          "an image without a name");
    Output short_digest = numbers({1, 2, 3, 4, 0, 1, 0, 2, 9, 9});
    short_digest.text("");
    check(is_damaged(system_code::loaded, short_digest.view()), "a digest of two bytes");
}

// ---- Queries ----

// Where an instruction ran.
struct Fact
{
    std::optional<uint32_t> space, image;
    std::optional<uint64_t> privilege;
};

// Compares all kinds of queries with a look at every event.
void test_filters(const Store &store, const std::vector<Fact> &facts, Random &random, int rounds,
                  const std::string &name)
{
    const History &history = store.history();
    std::vector<Execution> executions;
    for (uint64_t event = 0; event < store.events(); ++event)
        executions.push_back(store.execution(event));
    const auto place = [&](size_t event, bool is_relative)
    {
        const uint64_t base =
            is_relative ? history.images()[*facts[event].image].module.base : uint64_t(0);
        return executions[event].form->address - base;
    };
    const auto has = [](const std::vector<uint32_t> &wanted, const std::optional<uint32_t> &number)
    {
        return wanted.empty() ||
               (number && std::find(wanted.begin(), wanted.end(), *number) != wanted.end());
    };
    for (int round = 0; round < rounds; ++round)
    {
        const std::string title = name + " with filter " + std::to_string(round);
        Filter filter;
        if (!history.images().empty())
            for (uint64_t count = random.below(4); count; --count)
                filter.images.push_back(uint32_t(random.below(history.images().size())));
        if (!history.spaces().empty())
            for (uint64_t count = random.below(3); count; --count)
                filter.spaces.push_back(uint32_t(random.below(history.spaces().size())));
        const bool is_relative = !filter.images.empty();
        for (uint64_t count = random.below(3); count; --count)
        {
            const size_t event = size_t(random.below(facts.size()));
            const uint64_t first = place(event, is_relative && facts[event].image);
            const uint64_t length = random.below(2) ? 0 : random.below(0x1000);
            filter.addresses.push_back({first, first + std::min(length, ~first)});
        }
        if (!random.below(3))
            filter.lane = uint32_t(random.below(store.recording().lanes().size()));
        if (!random.below(3))
        {
            filter.begin = random.below(facts.size() + 1);
            filter.end = filter.begin + random.below(facts.size() + 1);
        }

        std::vector<uint64_t> expected;
        std::map<uint64_t, uint64_t> addresses, covered;
        for (size_t event = 0; event < facts.size(); ++event)
        {
            if (event < filter.begin || event >= filter.end ||
                (filter.lane && *filter.lane != executions[event].lane) ||
                !has(filter.images, facts[event].image) || !has(filter.spaces, facts[event].space))
                continue;
            const uint64_t address = place(event, is_relative);
            const auto contains = [&](const AddressRange &range)
            { return address >= range.first && address <= range.last; };
            if (!filter.addresses.empty() &&
                std::none_of(filter.addresses.begin(), filter.addresses.end(), contains))
                continue;
            expected.push_back(event);
            ++addresses[address];
        }
        const Query query(store, filter);
        check(query.count() == expected.size(), title + ": number of events");
        check(query.list(0, facts.size() + 1) == expected, title + ": list of events");
        check(query.list_before(facts.size(), facts.size() + 1) == expected,
              title + ": list from the end");
        const uint64_t event = random.below(facts.size() + 1);
        const auto after = std::lower_bound(expected.begin(), expected.end(), event);
        check(query.next(event) ==
                  (after == expected.end() ? std::nullopt : std::optional<uint64_t>(*after)),
              title + ": next event");
        check(query.previous(event) ==
                  (after == expected.begin() ? std::nullopt : std::optional<uint64_t>(after[-1])),
              title + ": previous event");
        for (const CoveredAddress &entry : find_coverage(store, filter))
            covered[entry.address] = entry.executions;
        check(covered == addresses, title + ": coverage");
    }
}

// Compares where every instruction ran, and what is counted for the address
// spaces.
void test_facts(const Store &store, const std::vector<Fact> &facts, const std::string &name)
{
    const History &history = store.history();
    check(facts.size() == store.events(), name + ": number of events");
    if (facts.size() != store.events())
        return;
    std::map<uint32_t, std::array<uint64_t, 3>> spaces;
    // Forwards and in jumps, because the reader keeps the last chunk.
    for (const uint64_t stride : {1, 7919})
    {
        SettingReader reader(store);
        for (uint64_t at = 0; at < facts.size(); ++at)
        {
            const uint64_t event = at * stride % facts.size();
            const Fact &wanted = facts[size_t(event)];
            const Execution execution = store.execution(event);
            const Setting setting = reader.setting(event);
            const std::string title = name + ": event " + std::to_string(event);
            check(setting.space == wanted.space, title + " has its address space");
            check(setting.privilege == wanted.privilege, title + " has its privilege");
            check(reader.image(execution, setting) == wanted.image, title + " has its image");
            check(store.event_of(execution.lane, execution.instruction) == event,
                  title + " is found by its lane");
        }
    }
    for (uint64_t event = 0; event < facts.size(); ++event)
        if (const std::optional<uint32_t> space = facts[size_t(event)].space)
        {
            const auto entry = spaces.try_emplace(*space, std::array<uint64_t, 3>{0, event, 0});
            ++entry.first->second[0];
            entry.first->second[2] = event;
        }
    for (size_t number = 0; number < history.spaces().size(); ++number)
    {
        const AddressSpace &space = history.spaces()[number];
        const auto wanted = spaces.find(uint32_t(number));
        const std::string title = name + ": address space " + std::to_string(number);
        if (wanted == spaces.end())
            check(!space.instructions, title + " ran nothing");
        else
            check(wanted->second ==
                      std::array<uint64_t, 3>{space.instructions, space.first, space.last},
                  title + " has its instructions");
    }
}

// ---- Recordings of RAX ----

struct Loaded
{
    uint32_t lane;
    std::optional<uint32_t> space;
    uint64_t number, begin;
    std::optional<uint64_t> end;
    bool is_copy;
};

void test_images(const History &history, const std::vector<Loaded> &images, const std::string &name)
{
    check(history.images().size() == images.size(), name + ": number of images");
    for (size_t at = 0; at < std::min(images.size(), history.images().size()); ++at)
    {
        const LoadedImage &image = history.images()[at];
        const Loaded &wanted = images[at];
        check(image.lane == wanted.lane && image.space == wanted.space &&
                  image.module.number == wanted.number && image.begin == wanted.begin &&
                  image.end == wanted.end && image.is_copy == wanted.is_copy && !image.is_covered,
              name + ": image " + std::to_string(at));
    }
}

// A program loads a library, loads it again elsewhere, starts a thread, forks,
// and runs another program.
void test_programs(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/programs.rxt");
    const Store store(file, file->bytes());
    // Address space and image of each event.
    constexpr uint32_t places[][2] = {{0, 0}, {0, 0}, {0, 1}, {0, 1}, {0, 0}, {0, 0}, {0, 0},
                                      {0, 2}, {0, 2}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {2, 4},
                                      {2, 5}, {2, 4}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},
                                      {0, 0}, {0, 0}, {1, 3}, {1, 3}};
    std::vector<Fact> facts;
    for (const auto &place : places)
        facts.push_back({place[0], place[1], std::nullopt});
    test_facts(store, facts, "programs");
    const History &history = store.history();
    test_images(history,
                {{0, 0, 0, 0, 20, false},
                 {0, 0, 1, 0, 5, false},
                 {0, 0, 2, 7, 20, false},
                 {0, 1, 3, 20, 22, false},
                 {1, 2, 0, 0, 3, true},
                 {1, 2, 2, 0, 3, true}},
                "programs");
    struct Wanted
    {
        uint32_t lane;
        uint64_t process, number, begin, end;
        std::optional<rxt::Ending> ending;
        bool is_copy;
    };
    const Wanted spaces[] = {{0, 100, 1, 0, 20, std::nullopt, false},
                             {0, 100, 2, 20, 22, rxt::Ending{false, 3}, false},
                             {1, 102, 1, 0, 3, rxt::Ending{true, 4}, true}};
    check(history.spaces().size() == std::size(spaces), "programs: number of address spaces");
    for (size_t at = 0; at < std::min(std::size(spaces), history.spaces().size()); ++at)
    {
        const AddressSpace::OfProcess *space = history.spaces()[at].process();
        const Wanted &wanted = spaces[at];
        check(space && space->lane == wanted.lane && space->process == wanted.process &&
                  space->number == wanted.number && space->begin == wanted.begin &&
                  space->end == wanted.end && space->is_copy == wanted.is_copy &&
                  space->ending.has_value() == wanted.ending.has_value() &&
                  (!space->ending || (space->ending->is_killed == wanted.ending->is_killed &&
                                      space->ending->status == wanted.ending->status)),
              "programs: address space " + std::to_string(at));
    }
    check(history.thread_ends().size() == 1 && !history.thread_ends()[0].lane &&
              history.thread_ends()[0].context == 101 &&
              !history.thread_ends()[0].ending.is_killed && !history.thread_ends()[0].ending.status,
          "programs: the end of the thread");
    Random random{1};
    test_filters(store, facts, random, 400, "programs");

    // The library had two addresses, but it is the same code.
    Filter filter;
    filter.images = {1, 2, 5};
    filter.addresses = {{0x500, 0x500}};
    check(Query(store, filter).list(0, 10) == std::vector<uint64_t>{2, 7, 14},
          "programs: code of an image that moved");
}

// A kernel and two programs at the same address, with two CPUs.
void test_machine(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/machine.rxt");
    const Store store(file, file->bytes());
    // Address space, privilege, and whether the kernel has the code.
    constexpr uint32_t places[][3] = {{0, 1, 0}, {1, 1, 1}, {0, 1, 0}, {2, 1, 1}, {2, 0, 0},
                                      {2, 0, 0}, {2, 1, 1}, {3, 1, 1}, {3, 0, 0}, {3, 1, 1},
                                      {3, 1, 1}, {3, 0, 0}, {3, 1, 1}, {3, 1, 1}, {0, 1, 0}};
    std::vector<Fact> facts;
    for (const auto &place : places)
        facts.push_back({place[0], place[2] ? std::optional<uint32_t>(0) : std::nullopt, place[1]});
    test_facts(store, facts, "machine");
    const History &history = store.history();
    test_images(history, {{0, std::nullopt, 0, 0, std::nullopt, false}}, "machine");
    constexpr uint64_t roots[] = {0, 0x42000000, 0x43000000, 0x44000000};
    check(history.spaces().size() == std::size(roots), "machine: number of address spaces");
    for (size_t at = 0; at < std::min(std::size(roots), history.spaces().size()); ++at)
    {
        const rxt::TranslationEvent *space = history.spaces()[at].translation();
        check(space && space->tables.has_value() == (at != 0) &&
                  (!space->tables ||
                   (space->tables->root == roots[at] && space->tables->upper == 0x41000000 &&
                    space->tables->tag == at - 1)),
              "machine: address space " + std::to_string(at));
    }
    Random random{2};
    test_filters(store, facts, random, 400, "machine");
}

// ---- Recordings with random events ----

// Writes a lane and keeps what is known about its instructions.
class LaneModel
{
  public:
    // How the address space of an instruction is found in the history.
    struct Place
    {
        std::optional<uint64_t> space, privilege, module;
        uint64_t address = 0;
    };

    LaneModel(rxt::RecordingWriter &file, bool is_machine, uint64_t seed)
        : writer_(file, "", seed), random_{seed}, is_machine_(is_machine)
    {
    }
    void step()
    {
        for (uint64_t count = random_.below(3) ? 0 : 1 + random_.below(3); count; --count)
            change();
        Place place;
        place.address = 0x100 * random_.below(0x60);
        place.privilege = privilege_;
        place.space = space();
        for (const Image &image : images_)
            if (place.address >= image.base && place.address - image.base < image.size &&
                (is_machine_ || image.space == place.space))
                place.module = image.number;
        places.push_back(place);
        const uint8_t code = uint8_t(place.address >> 8);
        writer_.instruction(writer_.site(place.address, 0, {&code, 1}));
    }
    void finish()
    {
        // Events at the end of a lane belong to no instruction.
        for (int count = 0; count < 3; ++count)
            change();
        writer_.finish(rxt::EndReason::completed, "");
    }

    std::vector<Place> places;

  private:
    struct Image
    {
        uint64_t number, base, size;
        std::optional<uint64_t> space;
    };

    std::optional<uint64_t> space() const
    {
        if (is_machine_)
            return translation_;
        const auto entry = processes_.find(process_);
        return entry == processes_.end() ? std::nullopt : std::optional<uint64_t>(entry->second);
    }
    void enter(uint64_t process, bool is_new)
    {
        const auto entry = processes_.find(process);
        if (is_new && entry != processes_.end())
            leave(entry->second);
        if (is_new || entry == processes_.end())
            processes_[process] = ++last_space_;
        process_ = process;
        writer_.system_event(rxt::system_code::process, numbers({process, processes_[process]}));
    }
    // Nothing remains of an address space without its process.
    void leave(uint64_t space)
    {
        images_.erase(std::remove_if(images_.begin(), images_.end(),
                                     [&](const Image &image) { return image.space == space; }),
                      images_.end());
    }
    void load()
    {
        Image image;
        image.number = next_image_++;
        image.base = 0x1000 * random_.below(6);
        image.size = 0x400 * (1 + random_.below(10));
        image.space = is_machine_ ? std::nullopt : space();
        // Nobody would know where it is.
        if (!is_machine_ && !image.space)
            return;
        images_.push_back(image);
        rxt::Module module;
        module.number = image.number;
        module.base = image.base;
        module.size = image.size;
        writer_.system_event(rxt::system_code::loaded, module_payload(module));
    }
    void change()
    {
        const uint64_t kind = random_.below(12);
        if (kind < 4)
            load();
        else if (kind < 6 && !images_.empty())
        {
            const size_t at = size_t(random_.below(images_.size()));
            writer_.system_event(rxt::system_code::unloaded, numbers({images_[at].number}));
            images_.erase(images_.begin() + ptrdiff_t(at));
        }
        else if (kind < 7)
        {
            privilege_ = random_.below(4);
            writer_.system_event(rxt::system_code::privilege, numbers({*privilege_}));
        }
        else if (is_machine_)
        {
            // Few different ones, and also none.
            translation_ = random_.below(4);
            if (*translation_)
                writer_.system_event(rxt::system_code::translation,
                                     numbers({1, *translation_ * 0x1000, 0, 0}));
            else
                writer_.system_event(rxt::system_code::translation, numbers({0}));
        }
        else if (kind < 11)
            enter(100 + random_.below(3), kind == 10);
        else
        {
            const uint64_t process = 100 + random_.below(3);
            const auto entry = processes_.find(process);
            // The next instruction needs a process.
            if (process == process_ || entry == processes_.end())
                return;
            leave(entry->second);
            processes_.erase(entry);
            writer_.system_event(rxt::system_code::process_ended, numbers({process, 1, 0}));
        }
    }

    rxt::LaneWriter writer_;
    Random random_;
    bool is_machine_;
    uint64_t next_image_ = 5, last_space_ = 0, process_ = 0;
    std::map<uint64_t, uint64_t> processes_;
    std::vector<Image> images_;
    std::optional<uint64_t> translation_, privilege_;
};

// Position in the history of what a model means.
Fact find_fact(const History &history, uint32_t lane, bool is_machine,
               const LaneModel::Place &place)
{
    Fact fact;
    fact.privilege = place.privilege;
    for (size_t at = 0; place.space && at < history.spaces().size(); ++at)
    {
        const AddressSpace &space = history.spaces()[at];
        const rxt::TranslationEvent *translation = space.translation();
        const bool is_same =
            is_machine ? translation && (translation->tables ? translation->tables->root / 0x1000
                                                             : 0) == *place.space
                       : space.process() && space.process()->lane == lane &&
                             space.process()->number == *place.space;
        if (is_same)
            fact.space = uint32_t(at);
    }
    for (size_t at = 0; place.module && at < history.images().size(); ++at)
        if (history.images()[at].lane == lane &&
            history.images()[at].module.number == *place.module)
            fact.image = uint32_t(at);
    return fact;
}

void test_random(bool is_machine, uint32_t chunk_instructions, uint64_t seed)
{
    const std::string name = std::string(is_machine ? "random machine " : "random programs ") +
                             std::to_string(seed) + " with chunks of " +
                             std::to_string(chunk_instructions);
    const auto memory = std::make_shared<std::vector<uint8_t>>();
    rxt::Config config;
    config.capabilities = uint64_t(rxt::Capability::instruction_bytes);
    config.chunk_instructions = chunk_instructions;
    rxt::RecordingWriter file(
        [&](Bytes bytes) { memory->insert(memory->end(), bytes.begin(), bytes.end()); }, config);
    std::deque<LaneModel> lanes;
    for (uint64_t lane = 0; lane < 3; ++lane)
        lanes.emplace_back(file, is_machine, seed * 10 + lane);
    Random random{seed};
    for (int count = 0; count < 700; ++count)
        lanes[random.below(lanes.size())].step();
    for (LaneModel &lane : lanes)
        lane.finish();
    file.finish();

    const Store store(memory, {memory->data(), memory->size()});
    const History &history = store.history();
    std::vector<Fact> facts(size_t(store.events()));
    for (uint32_t lane = 0; lane < lanes.size(); ++lane)
        for (size_t at = 0; at < lanes[lane].places.size(); ++at)
        {
            const std::optional<uint64_t> event = store.event_of(lane, at);
            check(event && *event < facts.size(), name + ": an instruction has an event");
            if (event && *event < facts.size())
                facts[size_t(*event)] =
                    find_fact(history, lane, is_machine, lanes[lane].places[at]);
        }
    check(!store.event_of(0, lanes[0].places.size()), name + ": no event after the end");
    check(std::any_of(history.images().begin(), history.images().end(),
                      [](const LoadedImage &image) { return image.is_covered; }),
          name + " has images at the same addresses");
    test_facts(store, facts, name);
    test_filters(store, facts, random, 150, name);
    store.verify();
}

// Recordings that do not tell have an empty history.
void test_silence(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/contexts.rxt");
    const Store store(file, file->bytes());
    const History &history = store.history();
    check(history.spaces().empty() && history.images().empty() && history.thread_ends().empty(),
          "a recording without events of the system");
    SettingReader reader(store);
    const Setting setting = reader.setting(0);
    check(!setting.space && !setting.privilege && !reader.image(store.execution(0), setting),
          "an instruction without its place");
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
    test_events();
    test_programs(folder);
    test_machine(folder);
    test_silence(folder);
    for (uint64_t seed = 1; seed <= 6; ++seed)
        for (const bool is_machine : {false, true})
            for (const uint32_t chunk : {1, 4, 30, 1000})
                test_random(is_machine, chunk, seed);
    return failures ? 1 : 0;
}
