#include "trace/coverage.hpp"
#include "trace/file.hpp"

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
    return all;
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
           (!filter.window || *filter.window == entry.window);
}

Filter random_filter(Random &random, const std::vector<Expected> &all)
{
    Filter filter;
    const auto some = [&]() -> const Expected & { return all[size_t(random.below(all.size()))]; };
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
    std::map<uint64_t, uint64_t> addresses;
    for (uint64_t event = 0; event < all.size(); ++event)
        if (matches(filter, all[size_t(event)], event))
        {
            expected.push_back(event);
            ++addresses[all[size_t(event)].form->address];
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
    }
    std::map<uint64_t, uint64_t> covered;
    for (const CoveredAddress &entry : find_coverage(store, query))
        covered[entry.address] = entry.executions;
    check(covered == addresses, name + ": coverage");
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
    for (int round = 0; round < 60; ++round)
        test_filter(store, all, random_filter(random, all), random,
                    name + " with filter " + std::to_string(round));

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
    test_limits(folder);
    for (const char *name : {"x86_64.rxt", "aarch64.rxt", "riscv64.rxt", "aarch32.rxt",
                             "groups.rxt", "contexts.rxt", "partial.rxt", "rules-x86.rxt"})
        test_recording(folder, name);
    return failures ? 1 : 0;
}
