// Measures the reader of recordings: trace_benchmark [--check] FILE...
//
// Each query is asked for many random places with a new store, so that chunks
// have to be decoded, but the system may have the file in memory. With --check,
// a slow query makes the program fail.
#include "trace/coverage.hpp"
#include "trace/effects.hpp"
#include "trace/import.hpp"
#include "trace/invocations.hpp"
#include "trace/query.hpp"
#include "trace/rxt/replay.hpp"
#include "trace/text_uses.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <functional>
#include <string>

using namespace chernobog::trace;

namespace
{
constexpr int rounds = 200;
bool has_failed = false;

double milliseconds_for(const std::function<void()> &work)
{
    const auto start = std::chrono::steady_clock::now();
    work();
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start)
        .count();
}

struct Measured
{
    double median, worst;
};
Measured measure(int count, const std::function<void()> &work)
{
    std::vector<double> times;
    for (int round = 0; round < count; ++round)
        times.push_back(milliseconds_for(work));
    std::sort(times.begin(), times.end());
    return {times[times.size() / 2], times.back()};
}

// `limit` in milliseconds applies to the median, because other programs can
// disturb single queries.
void report(const char *what, const Measured &measured, double limit)
{
    const bool is_slow = limit > 0 && measured.median > limit;
    has_failed |= is_slow;
    std::printf("  %-34s %10.4f ms %10.4f ms", what, measured.median, measured.worst);
    if (limit > 0)
        std::printf("  %s limit %g ms", is_slow ? "ABOVE" : "within", limit);
    std::printf("\n");
}

struct Random
{
    uint64_t state = 0x123456789abcdef;
    uint64_t below(uint64_t limit)
    {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return state % limit;
    }
};

void run(const std::string &name)
{
    const std::filesystem::path path = std::filesystem::u8path(name);
    // Converts an older trace, which is not measured.
    const OpenTrace trace = open_trace(path);
    const rxt::Recording &recording = trace.store->recording();
    const Bytes file = recording.file();
    const uint64_t events = trace.store->events();
    if (!events)
        throw std::runtime_error("nothing was recorded");
    std::printf("%s\n  %llu instructions, %llu bytes, %.3f bits per instruction, %zu lanes\n"
                "  %-34s %13s %13s\n",
                path.filename().u8string().c_str(), static_cast<unsigned long long>(events),
                static_cast<unsigned long long>(file.size), double(file.size) * 8 / double(events),
                recording.lanes().size(), "", "median", "worst");
    const auto open = [&] { return std::make_unique<const Store>(trace.store, file); };
    Random random;
    std::unique_ptr<const Store> store = open();
    const auto some_event = [&] { return random.below(events); };
    const auto at_address = [&](uint64_t event)
    {
        Filter filter;
        const uint64_t address = store->execution(event).form->address;
        filter.addresses = {{address, address}};
        return filter;
    };

    report("open", measure(20, [&] { open(); }), 100);
    std::vector<Filter> filters;
    for (int round = 0; round < rounds; ++round)
        filters.push_back(at_address(some_event()));
    size_t next = 0;
    const auto some_filter = [&]() -> const Filter & { return filters[next++ % filters.size()]; };
    store = open();
    report("count executions of an address",
           measure(rounds, [&] { Query(*store, some_filter()).count(); }), 1);
    store = open();
    report("next execution of an address",
           measure(rounds, [&] { Query(*store, some_filter()).next(some_event()); }), 50);
    store = open();
    report("previous execution of an address",
           measure(rounds, [&] { Query(*store, some_filter()).previous(some_event()); }), 50);
    store = open();
    report("100 events from a place",
           measure(rounds,
                   [&]
                   {
                       EffectReader effects(*store);
                       const uint64_t first = some_event();
                       const uint64_t last = std::min(events, first + 100);
                       for (uint64_t at = first; at < last; ++at)
                           effects.read(at);
                   }),
           50);
    report("registers at an event",
           measure(rounds,
                   [&]
                   {
                       const uint64_t event = some_event();
                       const size_t number = store->segment_of(event);
                       const Store::Segment &segment = store->segments()[number];
                       const rxt::Chunk chunk = store->chunk(number);
                       rxt::Replay replay(chunk, store->lane(segment.lane).forms,
                                          recording.config().architecture);
                       replay.run_to(uint32_t(event - segment.first));
                   }),
           10);
    report("coverage of everything",
           measure(20,
                   [&]
                   {
                       const std::unique_ptr<const Store> fresh = open();
                       join_coverage(find_coverage(*fresh, {}));
                   }),
           0);
    report("coverage with failures, first events",
           measure(20, [&] { find_coverage(*store, {}, {true, true}); }), 0);
    report("contexts, windows and outcomes", measure(5, [&] { summarize(*store); }), 0);
    report("address spaces and images", measure(5, [&] { History history(*store); }), 0);
    if (!store->history().images().empty())
        report("count executions in an image",
               measure(rounds,
                       [&]
                       {
                           Filter filter;
                           const size_t images = store->history().images().size();
                           filter.images = {uint32_t(random.below(images))};
                           Query(*store, filter).count();
                       }),
               0);
    if (recording.config().has(rxt::Capability::transitions))
    {
        std::unique_ptr<const Invocations> calls;
        report("find all calls",
               measure(3, [&] { calls = std::make_unique<const Invocations>(*store); }), 0);
        report("callers of an event",
               measure(rounds,
                       [&]
                       {
                           uint64_t number = calls->at(some_event());
                           for (int depth = 0; number && depth < 100; ++depth)
                               number = calls->get(number).parent;
                       }),
               100);
        report("100 calls of a function",
               measure(rounds,
                       [&]
                       {
                           const uint64_t number = 1 + random.below(calls->size());
                           calls->called_by(calls->get(number).parent ? calls->get(number).parent
                                                                      : number,
                                            0, 100);
                       }),
               100);
        std::printf("  %llu invocations, %zu kinds of calls\n",
                    static_cast<unsigned long long>(calls->size()), calls->edges().size());
    }
    if (recording.config().has(rxt::Capability::reads) ||
        recording.config().has(rxt::Capability::writes))
    {
        std::unique_ptr<const Texts> texts;
        report("find all texts", measure(3, [&] { texts = std::make_unique<const Texts>(*store); }),
               0);
        store->texts();
        report("texts that 1000 events used",
               measure(rounds,
                       [&]
                       {
                           TextChoice choice;
                           const uint64_t first = some_event();
                           choice.filter.begin = first;
                           choice.filter.end = first + 1000;
                           const TextUses uses(*store, choice);
                       }),
               100);
        std::printf("  %zu texts\n", texts->list().size());
    }
    // All registers and accesses of all instructions, on one core.
    constexpr double least_speed = 50;
    const double restored = milliseconds_for(
        [&]
        {
            for (size_t number = 0; number < store->segments().size(); ++number)
            {
                const rxt::Chunk chunk = store->chunk(number);
                rxt::Replay replay(chunk, store->lane(store->segments()[number].lane).forms,
                                   recording.config().architecture);
                for (rxt::Replay::Step step; replay.step(step);)
                    ;
            }
        });
    const double speed = double(events) / restored / 1000;
    // Short recordings have mostly the cost of their chunks.
    const bool is_slow = events >= 1000000 && speed < least_speed;
    has_failed |= is_slow;
    std::printf("  restore everything: %.0f ms, %.1f million instructions per second%s\n", restored,
                speed, is_slow ? "  BELOW 50" : "");
    const double verified = milliseconds_for([&] { store->verify(); });
    std::printf("  check everything: %.0f ms, %.1f million instructions per second\n", verified,
                double(events) / verified / 1000);
}
} // namespace

int main(int argc, char **argv)
{
    bool is_check = false;
    try
    {
        for (int index = 1; index < argc; ++index)
            if (std::string(argv[index]) == "--check")
                is_check = true;
            else
                run(argv[index]);
    }
    catch (const std::exception &error)
    {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return is_check && has_failed ? 1 : 0;
}
