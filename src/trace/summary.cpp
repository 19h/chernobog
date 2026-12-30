#include "summary.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
namespace
{
// Instructions that belong together.
struct Group
{
    uint64_t instructions = 0;
    uint64_t first = ~uint64_t(0), last = 0;

    void add(uint64_t begin, uint64_t end)
    {
        instructions += end - begin;
        first = std::min(first, begin);
        last = std::max(last, end - 1);
    }
};
} // namespace

Summary summarize(const Store &store, Progress *progress)
{
    Summary summary;
    std::map<std::pair<uint32_t, uint64_t>, Group> contexts;
    std::map<std::pair<uint64_t, uint32_t>, Group> windows;
    const std::vector<Store::Segment> &segments = store.segments();
    if (progress)
        progress->start(segments.size());
    std::mutex mutex;
    for_each_parallel(segments.size(),
                      [&](size_t number)
                      {
                          Progress::step(progress, 1);
                          const Store::Segment &segment = segments[number];
                          const rxt::Chunk chunk = store.chunk(number);
                          const Spans spans = find_spans(chunk);
                          const std::lock_guard<std::mutex> lock(mutex);
                          for (const Span &span : spans.list)
                          {
                              const uint64_t begin = segment.first + span.begin,
                                             end = segment.first + span.end;
                              contexts[{segment.lane, span.context}].add(begin, end);
                              windows[{span.window, segment.lane}].add(begin, end);
                          }
                          for (const rxt::Event &event : chunk.events())
                              if (event.code == rxt::EventCode::gap)
                                  ++summary.gaps;
                              else if (event.code == rxt::EventCode::outcome)
                                  ++summary.outcomes[size_t(event.value)];
                      });
    for (const auto &[key, group] : contexts)
        summary.contexts.push_back(
            {key.first, key.second, group.instructions, group.first, group.last});
    for (const auto &[key, group] : windows)
        summary.windows.push_back(
            {key.first, key.second, group.instructions, group.first, group.last});
    return summary;
}
} // namespace chernobog::trace
