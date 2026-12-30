#include "query.hpp"
#include "rxt/replay.hpp"
#include <algorithm>
#include <numeric>

namespace chernobog::trace
{
namespace
{
constexpr unsigned page_bits = 12;

rxt::Capability capability_of(rxt::RegisterClass kind)
{
    switch (kind)
    {
    case rxt::RegisterClass::flags:
        return rxt::Capability::flags;
    case rxt::RegisterClass::vector:
        return rxt::Capability::vectors;
    default:
        return rxt::Capability::registers;
    }
}
} // namespace

Query::Query(const Store &store, Filter filter) : store_(store), filter_(std::move(filter))
{
    check_available();
    const size_t lanes = store_.recording().lanes().size();
    lanes_.reserve(lanes);
    for (uint32_t lane = 0; lane < lanes; ++lane)
        lanes_.push_back(filter_.lane && *filter_.lane != lane ? Selection() : select(lane));
}

void Query::check_available() const
{
    const rxt::Config &config = store_.recording().config();
    for (const size_t number : filter_.registers)
    {
        const rxt::Register &entry = config.architecture.registers.at(number);
        if (!config.has(capability_of(entry.kind)))
            throw UnavailableError("the recording does not have every change of " + entry.name);
    }
    for (const AccessRange &range : filter_.accesses)
    {
        if (range.reads && !config.has(rxt::Capability::reads))
            throw UnavailableError("the recording does not have the memory reads");
        if (range.writes && !config.has(rxt::Capability::writes))
            throw UnavailableError("the recording does not have the memory writes");
    }
}

std::vector<uint32_t> Query::select_forms(const Store::LaneData &data) const
{
    std::vector<uint32_t> forms;
    if (filter_.addresses.empty())
    {
        forms.resize(data.forms.size());
        std::iota(forms.begin(), forms.end(), 0);
    }
    const auto address_of = [&](uint32_t form) { return data.forms[form].address; };
    for (const AddressRange &range : filter_.addresses)
    {
        auto at = std::lower_bound(data.by_address.begin(), data.by_address.end(), range.first,
                                   [&](uint32_t form, uint64_t wanted)
                                   { return address_of(form) < wanted; });
        for (; at != data.by_address.end() && address_of(*at) <= range.last; ++at)
            forms.push_back(*at);
    }
    if (!filter_.registers.empty())
    {
        const rxt::Architecture &architecture = store_.recording().config().architecture;
        std::vector<uint8_t> cells(architecture.cells);
        for (const size_t number : filter_.registers)
        {
            const rxt::Register &entry = architecture.registers[number];
            std::fill_n(cells.begin() + entry.cell, entry.cells(), uint8_t(1));
        }
        const auto keeps_all = [&](uint32_t form)
        {
            const std::vector<uint16_t> &changed = data.forms[form].cells;
            return std::none_of(changed.begin(), changed.end(),
                                [&](uint16_t cell) { return cells[cell]; });
        };
        forms.erase(std::remove_if(forms.begin(), forms.end(), keeps_all), forms.end());
    }
    std::sort(forms.begin(), forms.end());
    forms.erase(std::unique(forms.begin(), forms.end()), forms.end());
    return forms;
}

// The chunks in which the wanted memory was accessed, and those that do not
// tell.
rxt::ChunkSet Query::select_by_access(const rxt::Index &group) const
{
    rxt::ChunkSet chunks;
    for (size_t chunk = 0; chunk < group.chunks.size(); ++chunk)
        if (group.chunks[chunk].barrier)
            chunks.insert(chunk);
    for (const AccessRange &range : filter_.accesses)
    {
        const uint64_t last = range.addresses.last >> page_bits;
        auto page = std::lower_bound(group.pages.begin(), group.pages.end(),
                                     range.addresses.first >> page_bits,
                                     [](const rxt::Index::PageEntry &entry, uint64_t wanted)
                                     { return entry.number < wanted; });
        for (; page != group.pages.end() && page->number <= last; ++page)
        {
            if (range.reads)
                chunks = chunks | page->reads;
            if (range.writes)
                chunks = chunks | page->changes;
        }
    }
    return chunks;
}

Query::Selection Query::select(uint32_t lane) const
{
    const Store::LaneData &data = store_.lane(lane);
    Selection selection;
    if (chooses_forms())
        selection.forms = select_forms(data);
    for (const rxt::Index &group : data.index)
    {
        rxt::ChunkSet chunks;
        if (!chooses_forms())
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
        if (!filter_.accesses.empty())
            chunks = chunks & select_by_access(group);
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

bool Query::is_wanted(bool write, uint64_t address, uint64_t size) const
{
    if (!size)
        return false;
    const uint64_t last = address + size - 1;
    return std::any_of(filter_.accesses.begin(), filter_.accesses.end(),
                       [&](const AccessRange &range)
                       {
                           if (!(write ? range.writes : range.reads))
                               return false;
                           const bool begins_before_end = address <= range.addresses.last;
                           const bool ends_after_begin = last >= range.addresses.first;
                           // An access can continue at address zero.
                           return last >= address ? begins_before_end && ends_after_begin
                                                  : begins_before_end || ends_after_begin;
                       });
}

// A flag for each instruction of the chunk that accesses the wanted memory.
std::vector<uint8_t> Query::find_accesses(const Store::Segment &segment, const Section &section,
                                          const std::vector<uint8_t> &forms) const
{
    std::vector<uint8_t> found(section.path.size());
    for (const rxt::Event &event : section.chunk.events())
        if (event.is_transfer() && event.position < found.size() &&
            is_wanted(event.is_write(), event.value,
                      event.bytes.size ? event.bytes.size : event.length))
            found[event.position] = 1;
    const std::vector<rxt::Form> &all = store_.lane(segment.lane).forms;
    // The accesses of the local forms that matter.
    std::vector<const std::vector<rxt::AccessShape> *> shapes;
    bool is_any = false;
    for (size_t local = 0; local < section.chunk.forms().size(); ++local)
    {
        const std::vector<rxt::AccessShape> &shape = all[section.chunk.forms()[local]].accesses;
        const bool matters = !shape.empty() && (forms.empty() || forms[local]);
        shapes.push_back(matters ? &shape : nullptr);
        is_any |= matters;
    }
    if (!is_any)
        return found;
    rxt::Replay replay(section.chunk, all, store_.recording().config().architecture);
    for (rxt::Replay::Step step; replay.step(step);)
    {
        if (!shapes[step.local_form])
            continue;
        const uint64_t *value = step.values;
        for (const rxt::AccessShape &shape : *shapes[step.local_form])
        {
            if (is_wanted(shape.write, *value, shape.size))
                found[step.position] = 1;
            value += 1 + shape.units();
        }
    }
    return found;
}

Query::Choice Query::choose(const Store::Segment &segment, const Section &section) const
{
    Choice choice{section, {}, {}};
    if (chooses_forms())
    {
        const std::vector<uint32_t> &forms = section.chunk.forms();
        const std::vector<uint32_t> &wanted = lanes_[segment.lane].forms;
        choice.forms.resize(forms.size());
        auto next = wanted.begin();
        for (size_t local = 0; local < forms.size(); ++local)
        {
            next = std::lower_bound(next, wanted.end(), forms[local]);
            choice.forms[local] = next != wanted.end() && *next == forms[local];
        }
    }
    if (!filter_.accesses.empty())
        choice.positions = find_accesses(segment, section, choice.forms);
    return choice;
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
        const Choice choice = choose(segment, *section);
        for (const Run &run : runs(segment, *section))
        {
            uint32_t position = run.begin;
            if (event > segment.first + position)
                position = uint32_t(std::min<uint64_t>(event - segment.first, run.end));
            for (; position < run.end && events.size() < limit; ++position)
                if (choice.has(position))
                    events.push_back(segment.first + position);
        }
    }
    return events;
}

std::vector<uint64_t> Query::list_before(uint64_t event, size_t limit,
                                         const Progress *progress) const
{
    std::vector<uint64_t> events;
    event = std::min({event, filter_.end, store_.events()});
    if (!event)
        return events;
    const std::vector<Store::Segment> &segments = store_.segments();
    for (size_t number = store_.segment_of(event - 1) + 1; number-- && events.size() < limit;)
    {
        const Store::Segment &segment = segments[number];
        if (segment.end() <= filter_.begin && segment.instructions)
            break;
        if (!may_match(segment))
            continue;
        Progress::check(progress);
        const std::shared_ptr<const Section> section = store_.section(number);
        const Choice choice = choose(segment, *section);
        const std::vector<Run> runs = this->runs(segment, *section);
        for (auto run = runs.rbegin(); run != runs.rend(); ++run)
        {
            uint32_t position = uint32_t(std::min<uint64_t>(event - segment.first, run->end));
            while (position > run->begin && events.size() < limit)
                if (choice.has(--position))
                    events.push_back(segment.first + position);
        }
    }
    std::reverse(events.begin(), events.end());
    return events;
}

std::optional<uint64_t> Query::next(uint64_t event, const Progress *progress) const
{
    const std::vector<uint64_t> found = list(event, 1, progress);
    return found.empty() ? std::nullopt : std::optional<uint64_t>(found.front());
}

std::optional<uint64_t> Query::previous(uint64_t event, const Progress *progress) const
{
    const std::vector<uint64_t> found = list_before(event, 1, progress);
    return found.empty() ? std::nullopt : std::optional<uint64_t>(found.front());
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
            if (!filter_.context && !filter_.window && filter_.accesses.empty() &&
                start.first >= filter_.begin && end.end() <= filter_.end)
            {
                if (!chooses_forms())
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
                          const Choice choice = choose(segment, *section);
                          const std::vector<uint32_t> &forms = section->chunk.forms();
                          std::vector<uint32_t> counts(forms.size());
                          for (const Run &run : runs(segment, *section))
                              for (uint32_t position = run.begin; position < run.end; ++position)
                                  counts[section->path[position]] += choice.has(position);
                          const std::lock_guard<std::mutex> lock(mutex);
                          for (size_t form = 0; form < counts.size(); ++form)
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
