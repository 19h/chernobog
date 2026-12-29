#include "contexts.hpp"
#include <map>

namespace chernobog::trace
{
std::vector<ContextSummary> find_contexts(const Store &store, Progress *progress)
{
    std::map<std::pair<uint32_t, uint64_t>, uint64_t> counts;
    // Segments in which several contexts ran.
    std::vector<size_t> shared;
    const std::vector<rxt::Lane> &lanes = store.recording().lanes();
    for (uint32_t lane = 0; lane < lanes.size(); ++lane)
    {
        const Store::LaneData &data = store.lane(lane);
        for (size_t group = 0; group < data.index.size(); ++group)
        {
            const rxt::Index &index = data.index[group];
            for (size_t chunk = 0; chunk < index.chunks.size(); ++chunk)
            {
                const rxt::Index::ContextEntry *found = nullptr;
                size_t many = 0;
                for (const rxt::Index::ContextEntry &entry : index.contexts)
                    if (entry.chunks.contains(chunk))
                    {
                        found = &entry;
                        ++many;
                    }
                if (many == 1)
                    counts[{lane, found->context}] += index.chunks[chunk].instructions;
                else
                    shared.push_back(data.segments[group * rxt::index_group + chunk]);
            }
        }
    }
    if (progress)
        progress->start(shared.size());
    std::mutex mutex;
    for_each_parallel(shared.size(),
                      [&](size_t number)
                      {
                          Progress::step(progress, 1);
                          const std::shared_ptr<const Section> section =
                              store.section(shared[number], false);
                          const uint32_t lane = store.segments()[shared[number]].lane;
                          const std::lock_guard<std::mutex> lock(mutex);
                          for (const Span &span : section->spans)
                              counts[{lane, span.context}] += span.end - span.begin;
                      });
    std::vector<ContextSummary> contexts;
    for (const auto &[key, instructions] : counts)
        if (instructions)
            contexts.push_back({key.first, key.second, instructions});
    return contexts;
}
} // namespace chernobog::trace
