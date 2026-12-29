#include "query.hpp"
#include <algorithm>
#include <numeric>

namespace chernobog::trace
{
Query::Query(const Store &store, Filter filter) : store_(store), filter_(std::move(filter))
{
    const size_t lanes = store_.recording().lanes().size();
    lanes_.reserve(lanes);
    for (uint32_t lane = 0; lane < lanes; ++lane)
        lanes_.push_back(filter_.lane && *filter_.lane != lane ? Selection() : select(lane));
}

Query::Selection Query::select(uint32_t lane) const
{
    const Store::LaneData &data = store_.lane(lane);
    Selection selection;
    const auto address_of = [&](uint32_t form) { return data.forms[form].address; };
    for (const AddressRange &range : filter_.addresses)
    {
        auto at = std::lower_bound(data.by_address.begin(), data.by_address.end(), range.first,
                                   [&](uint32_t form, uint64_t wanted)
                                   { return address_of(form) < wanted; });
        for (; at != data.by_address.end() && address_of(*at) <= range.last; ++at)
            selection.forms.push_back(*at);
    }
    std::sort(selection.forms.begin(), selection.forms.end());
    selection.forms.erase(std::unique(selection.forms.begin(), selection.forms.end()),
                          selection.forms.end());
    for (const rxt::Index &group : data.index)
    {
        rxt::ChunkSet chunks;
        if (filter_.addresses.empty())
            for (size_t chunk = 0; chunk < group.chunks.size(); ++chunk)
                chunks.insert(chunk);
        for (const uint32_t form : selection.forms)
            if (const rxt::Index::FormEntry *entry = group.find_form(form))
                chunks = chunks | entry->chunks;
        if (filter_.context)
        {
            const rxt::Index::ContextEntry *entry = group.find_context(*filter_.context);
            chunks = entry ? chunks & entry->chunks : rxt::ChunkSet();
        }
        selection.chunks.push_back(chunks);
    }
    return selection;
}

bool Query::may_match(const Store::Segment &segment) const
{
    if (segment.first >= filter_.end || segment.end() <= filter_.begin)
        return false;
    const Selection &selection = lanes_[segment.lane];
    const size_t group = segment.chunk / rxt::index_group;
    return group < selection.chunks.size() &&
           selection.chunks[group].contains(segment.chunk % rxt::index_group);
}

std::vector<Query::Run> Query::runs(const Store::Segment &segment, const Section &section) const
{
    std::vector<Run> runs;
    const uint32_t begin = uint32_t(std::max(filter_.begin, segment.first) - segment.first);
    const uint32_t end = uint32_t(std::min(filter_.end, segment.end()) - segment.first);
    for (const Span &span : section.spans)
    {
        if ((filter_.context && *filter_.context != span.context) ||
            (filter_.window && *filter_.window != span.window))
            continue;
        const Run run{std::max(begin, span.begin), std::min(end, span.end)};
        if (run.begin < run.end)
            runs.push_back(run);
    }
    return runs;
}

std::vector<uint8_t> Query::local_forms(const Store::Segment &segment, const Section &section) const
{
    if (filter_.addresses.empty())
        return {};
    const std::vector<uint32_t> &forms = section.chunk.forms();
    std::vector<uint8_t> wanted(forms.size());
    for (const uint32_t form : lanes_[segment.lane].forms)
    {
        const auto found = std::lower_bound(forms.begin(), forms.end(), form);
        if (found != forms.end() && *found == form)
            wanted[size_t(found - forms.begin())] = 1;
    }
    return wanted;
}

std::vector<uint64_t> Query::list(uint64_t event, size_t limit, const Progress *progress) const
{
    std::vector<uint64_t> events;
    event = std::max(event, filter_.begin);
    if (event >= store_.events())
        return events;
    const std::vector<Store::Segment> &segments = store_.segments();
    for (size_t number = store_.segment_of(event);
         number < segments.size() && segments[number].first < filter_.end && events.size() < limit;
         ++number)
    {
        const Store::Segment &segment = segments[number];
        if (!may_match(segment))
            continue;
        Progress::check(progress);
        const std::shared_ptr<const Section> section = store_.section(number);
        const std::vector<uint8_t> wanted = local_forms(segment, *section);
        for (const Run &run : runs(segment, *section))
        {
            uint32_t position = run.begin;
            if (event > segment.first + position)
                position = uint32_t(std::min<uint64_t>(event - segment.first, run.end));
            for (; position < run.end && events.size() < limit; ++position)
                if (wanted.empty() || wanted[section->path[position]])
                    events.push_back(segment.first + position);
        }
    }
    return events;
}

std::optional<uint64_t> Query::next(uint64_t event, const Progress *progress) const
{
    const std::vector<uint64_t> found = list(event, 1, progress);
    return found.empty() ? std::nullopt : std::optional<uint64_t>(found.front());
}

std::optional<uint64_t> Query::previous(uint64_t event, const Progress *progress) const
{
    event = std::min({event, filter_.end, store_.events()});
    if (!event)
        return std::nullopt;
    const std::vector<Store::Segment> &segments = store_.segments();
    for (size_t number = store_.segment_of(event - 1) + 1; number--;)
    {
        const Store::Segment &segment = segments[number];
        if (segment.end() <= filter_.begin && segment.instructions)
            break;
        if (!may_match(segment))
            continue;
        Progress::check(progress);
        const std::shared_ptr<const Section> section = store_.section(number);
        const std::vector<uint8_t> wanted = local_forms(segment, *section);
        const std::vector<Run> runs = this->runs(segment, *section);
        for (auto run = runs.rbegin(); run != runs.rend(); ++run)
        {
            uint32_t position = uint32_t(std::min<uint64_t>(event - segment.first, run->end));
            while (position > run->begin)
            {
                --position;
                if (wanted.empty() || wanted[section->path[position]])
                    return segment.first + position;
            }
        }
    }
    return std::nullopt;
}

std::vector<size_t> Query::count_indexed(std::vector<std::vector<uint64_t>> &executions) const
{
    std::vector<size_t> unread;
    for (uint32_t number = 0; number < lanes_.size(); ++number)
    {
        const Store::LaneData &data = store_.lane(number);
        const Selection &selection = lanes_[number];
        std::vector<uint64_t> &counts = executions[number];
        for (size_t group = 0; group < selection.chunks.size(); ++group)
        {
            const rxt::Index &index = data.index[group];
            const size_t first = group * rxt::index_group;
            const Store::Segment &start = store_.segments()[data.segments[first]];
            const Store::Segment &end =
                store_.segments()[data.segments[first + index.chunks.size() - 1]];
            // The index counts all executions of a group together.
            if (!filter_.context && !filter_.window && start.first >= filter_.begin &&
                end.end() <= filter_.end)
            {
                if (filter_.addresses.empty())
                    for (const rxt::Index::FormEntry &entry : index.forms)
                        counts[entry.form] += entry.executions;
                for (const uint32_t form : selection.forms)
                    if (const rxt::Index::FormEntry *entry = index.find_form(form))
                        counts[form] += entry->executions;
                continue;
            }
            const rxt::ChunkSet &chunks = selection.chunks[group];
            for (std::optional<size_t> chunk = chunks.next(0); chunk;
                 chunk = chunks.next(*chunk + 1))
            {
                const size_t segment = data.segments[first + *chunk];
                if (may_match(store_.segments()[segment]))
                    unread.push_back(segment);
            }
        }
    }
    return unread;
}

std::vector<std::vector<uint64_t>> Query::executions(Progress *progress) const
{
    Progress::check(progress);
    std::vector<std::vector<uint64_t>> executions(lanes_.size());
    for (size_t lane = 0; lane < lanes_.size(); ++lane)
        executions[lane].resize(store_.lane(lane).forms.size());
    const std::vector<size_t> unread = count_indexed(executions);
    if (progress)
        progress->start(unread.size());
    std::mutex mutex;
    for_each_parallel(unread.size(),
                      [&](size_t number)
                      {
                          Progress::step(progress, 1);
                          const Store::Segment &segment = store_.segments()[unread[number]];
                          const std::shared_ptr<const Section> section =
                              store_.section(unread[number], false);
                          const std::vector<uint8_t> wanted = local_forms(segment, *section);
                          const std::vector<uint32_t> &forms = section->chunk.forms();
                          std::vector<uint32_t> counts(forms.size());
                          for (const Run &run : runs(segment, *section))
                              for (uint32_t position = run.begin; position < run.end; ++position)
                                  ++counts[section->path[position]];
                          const std::lock_guard<std::mutex> lock(mutex);
                          for (size_t form = 0; form < counts.size(); ++form)
                              if (wanted.empty() || wanted[form])
                                  executions[segment.lane][forms[form]] += counts[form];
                      });
    return executions;
}

uint64_t Query::count(Progress *progress) const
{
    uint64_t count = 0;
    for (const std::vector<uint64_t> &lane : executions(progress))
        count = std::accumulate(lane.begin(), lane.end(), count);
    return count;
}
} // namespace chernobog::trace
