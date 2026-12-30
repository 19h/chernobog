#include "trace/coverage.hpp"
#include "trace/effects.hpp"
#include "trace/file.hpp"
#include "trace/summary.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <system_error>
#include <thread>
#include <tuple>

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

// What a walk over the whole recording finds.
struct Expected
{
    uint32_t lane = 0;
    uint64_t instruction = 0;
    uint64_t context = 0, window = 0;
    const rxt::Form *form = nullptr;
    std::optional<rxt::Outcome> outcome;
    bool after_gap = false;
    Effects effects;
};

std::vector<Expected> walk(const Store &store)
{
    const rxt::Recording &recording = store.recording();
    using Order = std::tuple<uint64_t, uint32_t, size_t>;
    std::map<Order, std::vector<Expected>> chunks;
    for (uint32_t number = 0; number < recording.lanes().size(); ++number)
    {
        const rxt::Lane &lane = recording.lanes()[number];
        uint64_t epoch = 0, instruction = 0;
        bool gap = false;
        for (size_t at = 0; at < lane.chunks.size(); ++at)
        {
            const rxt::Chunk chunk = recording.chunk(lane, at);
            epoch = std::max(epoch, chunk.epoch());
            Expected now;
            now.lane = number;
            now.context = chunk.contexts().front().context;
            now.window = chunk.window();
            std::vector<Expected> &found = chunks[{epoch, number, at}];
            size_t next = 0;
            const std::vector<uint32_t> path = chunk.path();
            for (size_t position = 0; position <= path.size(); ++position)
            {
                now.outcome.reset();
                for (; next < chunk.events().size() && chunk.events()[next].position == position;
                     ++next)
                {
                    const rxt::Event &event = chunk.events()[next];
                    if (event.code == rxt::EventCode::context_switch)
                        now.context = event.value;
                    else if (event.code == rxt::EventCode::window)
                        now.window = event.value;
                    else if (event.code == rxt::EventCode::outcome)
                        now.outcome = rxt::Outcome(event.value);
                    else if (event.code == rxt::EventCode::gap)
                        gap = true;
                }
                if (position == path.size())
                    break;
                now.instruction = instruction++;
                now.form = &store.lane(number).forms[chunk.forms()[path[position]]];
                now.after_gap = gap;
                gap = false;
                found.push_back(now);
            }
        }
    }
    std::vector<Expected> all;
    for (const auto &chunk : chunks)
        all.insert(all.end(), chunk.second.begin(), chunk.second.end());
    EffectReader effects(store);
    for (uint64_t event = 0; event < all.size(); ++event)
        all[size_t(event)].effects = effects.read(event);
    return all;
}

bool overlaps(const AddressRange &range, uint64_t address, uint64_t size)
{
    // One byte after the other, so that nothing can overflow.
    for (uint64_t at = 0; at < size; ++at)
        if (address + at >= range.first && address + at <= range.last)
            return true;
    return false;
}

bool changes_any(const Filter &filter, const Expected &entry)
{
    const std::vector<RegisterChange> &changes = entry.effects.registers;
    return filter.registers.empty() ||
           std::any_of(changes.begin(), changes.end(),
                       [&](const RegisterChange &change)
                       {
                           return std::count(filter.registers.begin(), filter.registers.end(),
                                             change.number) != 0;
                       });
}

bool accesses_any(const Filter &filter, const Expected &entry)
{
    bool found = filter.accesses.empty();
    for (const AccessRange &range : filter.accesses)
        for (const MemoryAccess &access : entry.effects.accesses)
            found |= (access.write ? range.writes : range.reads) &&
                     overlaps(range.addresses, access.address, access.size);
    return found;
}

bool matches(const Filter &filter, const Expected &entry, uint64_t event)
{
    const auto contains = [&](const AddressRange &range)
    { return entry.form->address >= range.first && entry.form->address <= range.last; };
    return event >= filter.begin && event < filter.end &&
           (filter.addresses.empty() ||
            std::any_of(filter.addresses.begin(), filter.addresses.end(), contains)) &&
           (!filter.lane || *filter.lane == entry.lane) &&
           (!filter.context || *filter.context == entry.context) &&
           (!filter.window || *filter.window == entry.window) && changes_any(filter, entry) &&
           accesses_any(filter, entry);
}

// Some registers and memory that the recording can tell about.
void add_effects(Filter &filter, Random &random, const std::vector<Expected> &all,
                 const rxt::Config &config)
{
    const Effects &effects = all[size_t(random.below(all.size()))].effects;
    for (const RegisterChange &change : effects.registers)
    {
        constexpr rxt::Capability needed[] = {rxt::Capability::registers, rxt::Capability::flags,
                                              rxt::Capability::vectors};
        const rxt::RegisterClass kind = config.architecture.registers[change.number].kind;
        if (config.has(needed[size_t(kind)]) && random.below(2))
            filter.registers.push_back(change.number);
    }
    for (const MemoryAccess &access : effects.accesses)
    {
        AccessRange range;
        range.addresses.first = access.address + random.below(access.size + 1);
        range.addresses.last = range.addresses.first;
        if (!random.below(3))
            range.addresses.last += std::min(random.below(10000), ~range.addresses.first);
        range.reads = config.has(rxt::Capability::reads) && random.below(4);
        range.writes = config.has(rxt::Capability::writes) && random.below(4);
        filter.accesses.push_back(range);
    }
}

Filter random_filter(Random &random, const std::vector<Expected> &all, const rxt::Config &config)
{
    Filter filter;
    const auto some = [&]() -> const Expected & { return all[size_t(random.below(all.size()))]; };
    if (random.below(2))
        add_effects(filter, random, all, config);
    for (uint64_t count = random.below(4); count; --count)
    {
        const uint64_t first = some().form->address;
        const uint64_t length = random.below(3) ? 0 : random.below(64);
        filter.addresses.push_back({first, first + std::min(length, ~first)});
    }
    if (!random.below(3))
        filter.lane = some().lane;
    if (!random.below(3))
        filter.context = some().context;
    if (!random.below(3))
        filter.window = some().window;
    if (!random.below(2))
    {
        filter.begin = random.below(all.size() + 1);
        filter.end = filter.begin + random.below(all.size() + 100);
    }
    return filter;
}

void test_filter(const Store &store, const std::vector<Expected> &all, const Filter &filter,
                 Random &random, const std::string &name)
{
    std::vector<uint64_t> expected;
    // Executions and the first event of each address.
    using Counts = std::map<uint64_t, std::pair<uint64_t, uint64_t>>;
    Counts addresses;
    for (uint64_t event = 0; event < all.size(); ++event)
        if (matches(filter, all[size_t(event)], event))
        {
            expected.push_back(event);
            ++addresses.try_emplace(all[size_t(event)].form->address, 0, event).first->second.first;
        }
    const Query query(store, filter);
    check(query.count() == expected.size(), name + ": number of events");
    check(query.list(0, all.size() + 1) == expected, name + ": list of events");
    for (int probe = 0; probe < 4; ++probe)
    {
        const uint64_t event = random.below(all.size() + 3);
        const auto after = std::lower_bound(expected.begin(), expected.end(), event);
        check(query.next(event) ==
                  (after == expected.end() ? std::nullopt : std::optional<uint64_t>(*after)),
              name + ": next event");
        check(query.previous(event) ==
                  (after == expected.begin() ? std::nullopt : std::optional<uint64_t>(after[-1])),
              name + ": previous event");
        const size_t limit = size_t(random.below(5));
        const size_t left = std::min(limit, size_t(expected.end() - after));
        check(query.list(event, limit) == std::vector<uint64_t>(after, after + ptrdiff_t(left)),
              name + ": some events");
        const size_t earlier = std::min(limit, size_t(after - expected.begin()));
        check(query.list_before(event, limit) ==
                  std::vector<uint64_t>(after - ptrdiff_t(earlier), after),
              name + ": some earlier events");
    }
    Counts covered;
    for (const CoveredAddress &entry : find_coverage(store, filter, {false, true}))
        covered[entry.address] = {entry.executions, entry.first};
    check(covered == addresses, name + ": coverage");
}

void test_summary(const Store &store, const std::vector<Expected> &all, const std::string &name)
{
    const Summary summary = summarize(store);
    // Instructions, first and last event.
    using Facts = std::tuple<uint64_t, uint64_t, uint64_t>;
    std::map<std::pair<uint64_t, uint64_t>, Facts> contexts, windows, found;
    std::array<uint64_t, 5> outcomes{};
    uint64_t gaps = 0;
    for (uint64_t event = 0; event < all.size(); ++event)
    {
        const Expected &entry = all[size_t(event)];
        for (auto *groups : {&contexts, &windows})
        {
            const uint64_t context = groups == &contexts ? entry.context : entry.window;
            const auto place =
                groups->try_emplace({entry.lane, context}, Facts(0, event, event)).first;
            ++std::get<0>(place->second);
            std::get<2>(place->second) = event;
        }
        outcomes[entry.outcome ? size_t(*entry.outcome) : 0] += entry.outcome.has_value();
        gaps += entry.after_gap;
    }
    for (const ContextSummary &context : summary.contexts)
        found[{context.lane, context.context}] =
            Facts(context.instructions, context.first, context.last);
    check(found == contexts, name + ": contexts");
    found.clear();
    for (const WindowSummary &window : summary.windows)
        found[{window.lane, window.window}] = Facts(window.instructions, window.first, window.last);
    check(found == windows, name + ": windows");
    check(summary.outcomes == outcomes, name + ": outcomes");
    // One can follow the last instruction, or another one.
    check(summary.gaps >= gaps, name + ": gaps");
}

// A query must not look as if something had not happened when the recording
// cannot tell.
void test_unavailable(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/contexts.rxt");
    const Store store(file, file->bytes());
    const auto is_refused = [&](const Filter &filter)
    {
        try
        {
            const Query query(store, filter);
        }
        catch (const UnavailableError &)
        {
            return true;
        }
        return false;
    };
    Filter filter;
    check(!is_refused(filter), "a filter that needs nothing");
    filter.accesses = {{{0, 1}, true, false}};
    check(is_refused(filter), "a filter by reads");
    filter.accesses = {{{0, 1}, false, true}};
    check(is_refused(filter), "a filter by writes");
    filter.accesses.clear();
    if (!store.recording().config().architecture.registers.empty())
    {
        filter.registers = {0};
        check(is_refused(filter), "a filter by a register");
    }
}

void test_recording(const std::string &folder, const std::string &name)
{
    const auto file = MappedFile::open(folder + "/" + name);
    // Room for a few chunks, so that others have to leave.
    const Store store(file, file->bytes(), 5000);
    const std::vector<Expected> all = walk(store);
    check(store.events() == all.size(), name + ": number of all events");
    bool same = true;
    for (uint64_t event = 0; event < all.size(); ++event)
    {
        const Execution found = store.execution(event);
        const Expected &wanted = all[size_t(event)];
        same &= found.event == event && found.lane == wanted.lane &&
                found.instruction == wanted.instruction && found.context == wanted.context &&
                found.window == wanted.window && found.form == wanted.form &&
                found.outcome == wanted.outcome && found.after_gap == wanted.after_gap;
    }
    check(same, name + ": every event");
    Random random{uint64_t(all.size())};
    test_filter(store, all, Filter(), random, name + " without a filter");
    const rxt::Config &config = store.recording().config();
    for (int round = 0; round < 120; ++round)
        test_filter(store, all, random_filter(random, all, config), random,
                    name + " with filter " + std::to_string(round));
    test_summary(store, all, name);

    // Several threads ask at the same time.
    std::vector<std::thread> threads;
    std::atomic<bool> agree{true};
    for (uint64_t seed = 0; seed < 4; ++seed)
        threads.emplace_back(
            [&, seed]
            {
                Random own{seed};
                for (int round = 0; round < 200; ++round)
                {
                    const uint64_t event = own.below(all.size());
                    if (store.execution(event).form != all[size_t(event)].form)
                        agree = false;
                }
            });
    for (std::thread &thread : threads)
        thread.join();
    check(agree, name + ": the same answers in every thread");
}

void test_limits(const std::string &folder)
{
    const auto file = MappedFile::open(folder + "/groups.rxt");
    const Store store(file, file->bytes());
    Filter filter;
    filter.context = 12345;
    const Query nothing(store, filter);
    check(!nothing.next(0) && !nothing.previous(store.events()) && !nothing.count(),
          "a context that never ran");
    filter = Filter();
    filter.begin = 10;
    filter.end = 5;
    const Query reversed(store, filter);
    check(!reversed.next(0) && !reversed.previous(100) && !reversed.count(), "an empty interval");

    filter = Filter();
    filter.begin = 1;
    const Query query(store, filter);
    Progress progress;
    check(query.count(&progress) == store.events() - 1 && progress.total() &&
              progress.done() == progress.total(),
          "progress of a count");
    progress.cancel();
    const auto is_cancelled = [&](const auto &work)
    {
        try
        {
            work();
        }
        catch (const Cancelled &)
        {
            return true;
        }
        return false;
    };
    check(is_cancelled([&] { query.count(&progress); }) &&
              is_cancelled([&] { query.next(0, &progress); }) &&
              is_cancelled([&] { query.previous(100, &progress); }),
          "a query can be cancelled");
}

void test_parallel_work()
{
    std::vector<std::atomic<int>> visits(1000);
    for_each_parallel(visits.size(), [&](size_t number) { ++visits[number]; });
    check(std::all_of(visits.begin(), visits.end(), [](const auto &count) { return count == 1; }),
          "every number is visited once");
    bool failed = false;
    try
    {
        for_each_parallel(100,
                          [](size_t number)
                          {
                              if (number == 50)
                                  throw std::runtime_error("50");
                          });
    }
    catch (const std::runtime_error &error)
    {
        failed = error.what() == std::string("50");
    }
    check(failed, "an exception reaches the caller");
}

void test_coverage()
{
    const uint64_t top = ~uint64_t(0);
    const std::vector<CoveredRange> ranges = join_coverage(
        {{0x10, 4, 2, 1}, {0x12, 2, 1, 1}, {0x14, 0, 5, 1}, {0x16, 1, 1, 1}, {top - 1, 8, 1, 1}});
    const auto same = [&](size_t at, CoveredRange wanted)
    {
        const CoveredRange &range = ranges[at];
        return range.begin == wanted.begin && range.end == wanted.end &&
               range.instructions == wanted.instructions && range.executions == wanted.executions;
    };
    check(ranges.size() == 3 && same(0, {0x10, 0x15, 3, 8}) && same(1, {0x16, 0x17, 1, 1}) &&
              same(2, {top - 1, 0, 1, 1}),
          "covered ranges");
}

// Puts random code of several recordings together and compares it with sets of
// addresses.
void test_combinations()
{
    Random random{7};
    // Few addresses, so that they meet. One of them does not know its bytes, and
    // the last two only their mode.
    const uint8_t instruction = 0x90;
    std::vector<rxt::Form> forms(24);
    for (size_t number = 0; number < forms.size(); ++number)
    {
        forms[number].address = number / 4;
        forms[number].mode = number % 4 == 3 ? rxt::unknown_mode : uint8_t(number % 4 / 2);
        forms[number].bytes = {&instruction, size_t(number % 4 ? 1 : 0)};
    }
    for (int round = 0; round < 300; ++round)
    {
        const std::string name = "combination " + std::to_string(round);
        const size_t count = 1 + size_t(random.below(4)), wanted = 1 + size_t(random.below(count));
        const bool is_shared = random.below(2);
        std::vector<std::vector<CoveredCode>> recordings(count);
        std::map<uint64_t, CoveredAddress> expected;
        std::map<uint64_t, size_t> others;
        for (size_t number = 0; number < count; ++number)
        {
            uint64_t last = ~uint64_t(0);
            for (const rxt::Form &form : forms)
            {
                if (random.below(3))
                    continue;
                const uint64_t executions = 1 + random.below(9);
                const CoveredCode code{form.address, &form, executions, random.below(executions),
                                       random.below(100)};
                recordings[number].push_back(code);
                if (number >= wanted)
                {
                    ++others[form.address];
                    continue;
                }
                CoveredAddress &address = expected[form.address];
                address.recordings =
                    address.executions ? address.recordings + (last != form.address) : 1;
                last = form.address;
                address.size = std::max(address.size, uint32_t(form.bytes.size()));
                address.executions += code.executions;
                address.failures += code.failures;
                address.first = std::min(address.first, code.first);
            }
        }
        for (auto address = expected.begin(); address != expected.end();)
            if (others.count(address->first) || (is_shared && address->second.recordings != wanted))
                address = expected.erase(address);
            else
                ++address;
        const std::vector<CoveredAddress> found =
            join_code(combine_code(std::move(recordings), wanted, is_shared));
        bool is_same = found.size() == expected.size();
        for (const CoveredAddress &entry : found)
        {
            const auto wanted_entry = expected.find(entry.address);
            is_same = is_same && wanted_entry != expected.end();
            if (!is_same)
                break;
            const CoveredAddress &other = wanted_entry->second;
            is_same = entry.size == other.size && entry.executions == other.executions &&
                      entry.failures == other.failures && entry.first == other.first &&
                      entry.recordings == other.recordings && entry.versions;
        }
        check(is_same, name);
    }

    // What one recording does not know makes no other version.
    const auto versions = [&](std::vector<size_t> numbers)
    {
        std::vector<std::vector<CoveredCode>> recordings;
        for (const size_t number : numbers)
            recordings.push_back({{0, &forms[number], 1}});
        return join_code(combine_code(recordings, recordings.size(), false)).front().versions;
    };
    check(versions({1, 1}) == 1 && versions({1, 2}) == 2, "versions with different modes");
    check(versions({0, 1}) == 1 && versions({0, 0}) == 1, "versions without bytes");
    check(versions({1, 3}) == 1 && versions({0, 1, 3}) == 1, "versions without a mode");
}

void test_files(const std::string &folder)
{
    bool failed = false;
    try
    {
        MappedFile::open(folder + "/missing.rxt");
    }
    catch (const std::system_error &error)
    {
        failed = error.code() == std::errc::no_such_file_or_directory;
    }
    check(failed, "a file that does not exist");
    failed = false;
    try
    {
        MappedFile::open(folder);
    }
    catch (const std::system_error &)
    {
        failed = true;
    }
    check(failed, "a folder is not a file");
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
    test_files(folder);
    test_parallel_work();
    test_coverage();
    test_combinations();
    test_limits(folder);
    test_unavailable(folder);
    for (const char *name :
         {"x86_64.rxt", "aarch64.rxt", "riscv64.rxt", "aarch32.rxt", "groups.rxt", "contexts.rxt",
          "partial.rxt", "rules-x86.rxt", "memory.rxt"})
        test_recording(folder, name);
    return failures ? 1 : 0;
}
