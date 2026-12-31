#include "query.hpp"
#include "happenings.hpp"
#include "rxt/replay.hpp"
#include <algorithm>
#include <numeric>

namespace chernobog::trace
{
namespace
{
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

// Appends the forms at these addresses.
void add_forms(const Store::LaneData &data, const AddressRange &range, std::vector<uint32_t> &forms)
{
    data.forms.each_at(range.first, range.last, [&](size_t number, const rxt::Form &)
                       { forms.push_back(uint32_t(number)); });
}

void sort_unique(std::vector<uint32_t> &numbers)
{
    std::sort(numbers.begin(), numbers.end());
    numbers.erase(std::unique(numbers.begin(), numbers.end()), numbers.end());
}
} // namespace

Query::Query(const Store &store, Filter filter, Progress *progress)
    : store_(store), filter_(std::move(filter))
{
    check_available();
    if (!filter_.images.empty() || !filter_.spaces.empty() || !filter_.kinds.empty())
        history_ = &store_.history(progress);
    check_types();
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

void Query::check_types() const
{
    const rxt::Recording &recording = store_.recording();
    for (size_t number = 0; number < kind_count; ++number)
    {
        const Kind kind = Kind(number);
        // What it has can be shown even if there can be more.
        if (filter_.kinds.contains(kind) && !tells_all(recording.config(), kind) &&
            !history_->kinds().contains(kind))
            throw UnavailableError(std::string("the recording does not tell about \"") +
                                   name_of(kind) + "\"");
    }
    if (filter_.flows.empty() || !store_.events())
        return;
    for (size_t lane = 0; lane < recording.lanes().size(); ++lane)
        for (const rxt::Form &form : store_.lane(lane).forms)
            if (form.flow != rxt::Flow::unknown)
                return;
    throw UnavailableError("the recording does not tell what kinds of instructions ran");
}

std::vector<uint32_t> Query::select_forms(const Store::LaneData &data) const
{
    std::vector<uint32_t> forms;
    if (filter_.addresses.empty())
    {
        forms.resize(data.forms.size());
        std::iota(forms.begin(), forms.end(), 0);
    }
    for (const AddressRange &range : filter_.addresses)
        add_forms(data, range, forms);
    keep_wanted(data, forms);
    sort_unique(forms);
    return forms;
}

std::vector<Query::ImagePart> Query::select_images(uint32_t lane) const
{
    const Store::LaneData &data = store_.lane(lane);
    std::vector<uint32_t> numbers = filter_.images;
    sort_unique(numbers);
    std::vector<ImagePart> parts;
    for (const uint32_t number : numbers)
    {
        const LoadedImage &image = history_->images().at(number);
        const rxt::Module &module = image.module;
        if (image.lane != lane || !module.size)
            continue;
        ImagePart part{number, {}};
        const auto add = [&](uint64_t first, uint64_t last)
        {
            last = std::min(last, module.size - 1);
            if (first <= last)
                add_forms(data, {module.base + first, module.base + last}, part.forms);
        };
        if (filter_.addresses.empty())
            add(0, module.size - 1);
        for (const AddressRange &range : filter_.addresses)
            add(range.first, range.last);
        keep_wanted(data, part.forms);
        sort_unique(part.forms);
        parts.push_back(std::move(part));
    }
    return parts;
}

void Query::keep_wanted(const Store::LaneData &data, std::vector<uint32_t> &forms) const
{
    keep_changing(data, forms);
    if (chooses_flows())
        forms.erase(std::remove_if(forms.begin(), forms.end(), [&](uint32_t form)
                                   { return !filter_.flows.contains(data.forms[form].flow); }),
                    forms.end());
}

void Query::keep_changing(const Store::LaneData &data, std::vector<uint32_t> &forms) const
{
    if (filter_.registers.empty())
        return;
    const rxt::Architecture &architecture = store_.recording().config().architecture;
    std::vector<uint8_t> cells(architecture.cells);
    for (const size_t number : filter_.registers)
    {
        const rxt::Register &entry = architecture.registers[number];
        std::fill_n(cells.begin() + entry.cell, entry.cells(), uint8_t(1));
    }
    const auto keeps_all = [&](uint32_t form)
    {
        const rxt::List<uint16_t> &changed = data.forms[form].cells;
        return std::none_of(changed.begin(), changed.end(),
                            [&](uint16_t cell) { return cells[cell]; });
    };
    forms.erase(std::remove_if(forms.begin(), forms.end(), keeps_all), forms.end());
}

// The chunks in which the wanted memory was accessed, and those that do not
// tell.
rxt::ChunkSet Query::select_by_access(uint32_t lane, size_t number) const
{
    const rxt::Index &group = store_.lane(lane).index[number];
    std::shared_ptr<const rxt::UsedBytes> used;
    rxt::ChunkSet chunks;
    for (size_t chunk = 0; chunk < group.chunks.size(); ++chunk)
        if (group.chunks[chunk].barrier)
            chunks.insert(chunk);
    for (const AccessRange &range : filter_.accesses)
    {
        const uint64_t first = range.addresses.first >> rxt::page_bits;
        const uint64_t last = range.addresses.last >> rxt::page_bits;
        for (size_t at = group.page_from(first);
             at < group.pages.size() && group.pages[at].number <= last; ++at)
        {
            const rxt::Index::PageEntry &page = group.pages[at];
            const rxt::ChunkSet none;
            const rxt::ChunkSet users =
                (range.reads ? page.reads : none) | (range.writes ? page.changes : none);
            const size_t begin =
                page.number == first ? size_t(range.addresses.first % rxt::page_size) : 0;
            const size_t end = page.number == last
                                   ? size_t(range.addresses.last % rxt::page_size) + 1
                                   : rxt::page_size;
            if (!used)
                used = store_.used_bytes(lane, number);
            chunks = chunks | used->select(at, users, begin, end);
        }
    }
    return chunks;
}

// The chunks with a wanted flow, and those next to which something wanted can
// have happened.
rxt::ChunkSet Query::select_by_type(const Store::LaneData &data, size_t number) const
{
    const rxt::Index &group = data.index[number];
    rxt::ChunkSet chunks;
    if (!filter_.flows.empty())
        for (const rxt::Index::FormEntry &entry : group.forms)
            if (filter_.flows.contains(data.forms[entry.form].flow))
                chunks = chunks | entry.chunks;
    for (size_t chunk = 0; chunk < group.chunks.size(); ++chunk)
        if (history_->kinds_at(data.segments[number * rxt::index_group + chunk])
                .meets(filter_.kinds))
            chunks.insert(chunk);
    return chunks;
}

Query::Selection Query::select(uint32_t lane) const
{
    const Store::LaneData &data = store_.lane(lane);
    Selection selection;
    if (!filter_.images.empty())
    {
        selection.parts = select_images(lane);
        for (const ImagePart &part : selection.parts)
            selection.forms.insert(selection.forms.end(), part.forms.begin(), part.forms.end());
        sort_unique(selection.forms);
    }
    else if (chooses_forms())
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
            chunks = chunks & select_by_access(lane, selection.chunks.size());
        if (!filter_.kinds.empty())
            chunks = chunks & select_by_type(data, selection.chunks.size());
        selection.chunks.push_back(chunks);
    }
    return selection;
}

bool Query::is_wanted_space(const std::optional<uint32_t> &space) const
{
    return filter_.spaces.empty() ||
           (space && std::find(filter_.spaces.begin(), filter_.spaces.end(), *space) !=
                         filter_.spaces.end());
}

std::optional<bool> Query::is_present(uint32_t wanted, size_t number) const
{
    const LoadedImage &image = history_->images()[wanted];
    const Store::Segment &segment = store_.segments()[number];
    const uint64_t first = store_.recording().lanes()[segment.lane].chunks[segment.chunk].base;
    const uint64_t end = first + segment.instructions;
    if (image.begin >= end || (image.end && *image.end <= first))
        return false;
    if (image.space)
    {
        const auto space = history_->only_space(number);
        if (space && *space != image.space)
            return false;
        if (!space)
            return std::nullopt;
    }
    if (image.begin <= first && (!image.end || *image.end >= end) && !image.is_covered)
        return true;
    return std::nullopt;
}

bool Query::may_match(size_t number) const
{
    const Store::Segment &segment = store_.segments()[number];
    if (segment.first >= filter_.end || segment.end() <= filter_.begin)
        return false;
    const Selection &selection = lanes_[segment.lane];
    const size_t group = segment.chunk / rxt::index_group;
    if (group >= selection.chunks.size() ||
        !selection.chunks[group].contains(segment.chunk % rxt::index_group))
        return false;
    if (!filter_.spaces.empty())
    {
        const auto space = history_->only_space(number);
        if (space && !is_wanted_space(*space))
            return false;
    }
    return filter_.images.empty() ||
           std::any_of(selection.parts.begin(), selection.parts.end(), [&](const ImagePart &part)
                       { return is_present(part.image, number) != false; });
}

bool Query::is_uniform(size_t segment) const
{
    if (!filter_.spaces.empty())
    {
        const auto space = history_->only_space(segment);
        if (!space || !is_wanted_space(*space))
            return false;
    }
    const std::vector<ImagePart> &parts = lanes_[store_.segments()[segment].lane].parts;
    return std::all_of(parts.begin(), parts.end(), [&](const ImagePart &part)
                       { return is_present(part.image, segment) == true; });
}

std::vector<Query::Run> Query::runs(size_t number, const Section &section) const
{
    const Store::Segment &segment = store_.segments()[number];
    std::vector<Run> runs;
    const uint32_t begin = uint32_t(std::max(filter_.begin, segment.first) - segment.first);
    const uint32_t end = uint32_t(std::min(filter_.end, segment.end()) - segment.first);
    std::vector<Stay> stays;
    if (!filter_.spaces.empty())
        stays = history_->stays(number, section.chunk);
    else
        stays.push_back({0, segment.instructions, {}});
    auto stay = stays.begin();
    for (const Span &span : section.spans)
    {
        if ((filter_.context && *filter_.context != span.context) ||
            (filter_.window && *filter_.window != span.window))
            continue;
        while (stay != stays.end() && stay->end <= span.begin)
            ++stay;
        for (auto part = stay; part != stays.end() && part->begin < span.end; ++part)
        {
            if (!is_wanted_space(part->setting.space))
                continue;
            const Run run{std::max({begin, span.begin, part->begin}),
                          std::min({end, span.end, part->end})};
            if (run.begin < run.end)
                runs.push_back(run);
        }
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
    const rxt::Forms &all = store_.lane(segment.lane).forms;
    // The accesses of the local forms that matter.
    std::vector<const rxt::List<rxt::AccessShape> *> shapes;
    bool is_any = false;
    for (size_t local = 0; local < section.chunk.forms().size(); ++local)
    {
        const rxt::List<rxt::AccessShape> &shape = all[section.chunk.forms()[local]].accesses;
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

std::vector<uint8_t> Query::flag_forms(const rxt::Chunk &chunk, const std::vector<uint32_t> &wanted)
{
    const std::vector<uint32_t> &forms = chunk.forms();
    std::vector<uint8_t> flags(forms.size());
    auto next = wanted.begin();
    for (size_t local = 0; local < forms.size(); ++local)
    {
        next = std::lower_bound(next, wanted.end(), forms[local]);
        flags[local] = next != wanted.end() && *next == forms[local];
    }
    return flags;
}

// A flag for each instruction that ran in a wanted image while it was loaded.
std::vector<uint8_t> Query::find_in_images(size_t number, const Section &section) const
{
    const uint32_t lane = store_.segments()[number].lane;
    const uint64_t base = section.chunk.base();
    const std::vector<Stay> stays = history_->stays(number, section.chunk);
    std::vector<uint8_t> found(section.path.size());
    for (const ImagePart &part : lanes_[lane].parts)
    {
        const LoadedImage &image = history_->images()[part.image];
        if (is_present(part.image, number) == false)
            continue;
        const std::vector<uint8_t> forms = flag_forms(section.chunk, part.forms);
        const auto is_visible = [&](uint64_t at, const Stay &stay)
        {
            const uint32_t form = section.chunk.forms()[section.path[at - base]];
            return history_->find_image(lane, at, stay.setting.space,
                                        store_.lane(lane).forms[form].address) == part.image;
        };
        for (const Stay &stay : stays)
        {
            if (image.space && stay.setting.space != image.space)
                continue;
            const uint64_t begin = std::max(base + stay.begin, image.begin);
            const uint64_t end = std::min(base + stay.end, image.end.value_or(~uint64_t(0)));
            for (uint64_t at = begin; at < end; ++at)
                if (forms[section.path[at - base]] && (!image.is_covered || is_visible(at, stay)))
                    found[at - base] = 1;
        }
    }
    return found;
}

// A flag for each instruction with a wanted flow or a wanted happening.
std::vector<uint8_t> Query::find_types(size_t number,
                                       const std::shared_ptr<const Section> &section) const
{
    std::vector<uint8_t> found = flag_happenings(store_, number, section, filter_.kinds);
    if (filter_.flows.empty())
        return found;
    const rxt::Forms &forms = store_.lane(store_.segments()[number].lane).forms;
    std::vector<uint8_t> wanted;
    for (const uint32_t form : section->chunk.forms())
        wanted.push_back(filter_.flows.contains(forms[form].flow));
    for (size_t at = 0; at < found.size(); ++at)
        found[at] |= wanted[section->path[at]];
    return found;
}

Query::Choice Query::choose(size_t number, const std::shared_ptr<const Section> &section) const
{
    const Store::Segment &segment = store_.segments()[number];
    Choice choice{*section, {}, {}};
    const auto keep = [&](std::vector<uint8_t> flags)
    {
        if (choice.positions.empty())
            choice.positions = std::move(flags);
        else
            for (size_t at = 0; at < flags.size(); ++at)
                choice.positions[at] &= flags[at];
    };
    if (chooses_forms())
        choice.forms = flag_forms(section->chunk, lanes_[segment.lane].forms);
    if (!filter_.images.empty() && !is_uniform(number))
        keep(find_in_images(number, *section));
    if (!filter_.kinds.empty())
        keep(find_types(number, section));
    if (!filter_.accesses.empty())
        keep(find_accesses(segment, *section, choice.forms));
    return choice;
}

std::vector<size_t> Query::segments() const
{
    std::vector<size_t> found;
    for (size_t segment = 0; segment < store_.segments().size(); ++segment)
        if (may_match(segment))
            found.push_back(segment);
    return found;
}

std::vector<uint32_t> Query::positions(size_t segment,
                                       const std::shared_ptr<const Section> &section) const
{
    std::vector<uint32_t> found;
    const Choice choice = choose(segment, section);
    for (const Run &run : runs(segment, *section))
        for (uint32_t position = run.begin; position < run.end; ++position)
            if (choice.has(position))
                found.push_back(position);
    return found;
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
        if (!may_match(number))
            continue;
        Progress::check(progress);
        const std::shared_ptr<const Section> section = store_.section(number);
        const Choice choice = choose(number, section);
        for (const Run &run : runs(number, *section))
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
        if (!may_match(number))
            continue;
        Progress::check(progress);
        const std::shared_ptr<const Section> section = store_.section(number);
        const Choice choice = choose(number, section);
        const std::vector<Run> runs = this->runs(number, *section);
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

template <typename Add> std::vector<size_t> Query::count_indexed(Add &add) const
{
    std::vector<size_t> unread;
    for (uint32_t number = 0; number < lanes_.size(); ++number)
    {
        const Store::LaneData &data = store_.lane(number);
        const Selection &selection = lanes_[number];
        for (size_t group = 0; group < selection.chunks.size(); ++group)
        {
            const rxt::Index &index = data.index[group];
            const size_t first = group * rxt::index_group;
            const Store::Segment &start = store_.segments()[data.segments[first]];
            const Store::Segment &end =
                store_.segments()[data.segments[first + index.chunks.size() - 1]];
            // The index counts all executions of a group together.
            bool is_whole = !filter_.context && !filter_.window && filter_.accesses.empty() &&
                            filter_.kinds.empty() && start.first >= filter_.begin &&
                            end.end() <= filter_.end;
            if (history_)
                for (size_t chunk = 0; is_whole && chunk < index.chunks.size(); ++chunk)
                    is_whole = is_uniform(data.segments[first + chunk]);
            if (is_whole)
            {
                if (!chooses_forms())
                    for (const rxt::Index::FormEntry &entry : index.forms)
                        add(number, entry.form, entry.executions);
                for (const uint32_t form : selection.forms)
                    if (const rxt::Index::FormEntry *entry = index.find_form(form))
                        add(number, form, entry->executions);
                continue;
            }
            const rxt::ChunkSet &chunks = selection.chunks[group];
            for (std::optional<size_t> chunk = chunks.next(0); chunk;
                 chunk = chunks.next(*chunk + 1))
            {
                const size_t segment = data.segments[first + *chunk];
                if (may_match(segment))
                    unread.push_back(segment);
            }
        }
    }
    return unread;
}

std::vector<std::vector<uint64_t>> Query::for_forms(uint64_t value) const
{
    std::vector<std::vector<uint64_t>> numbers;
    for (size_t lane = 0; lane < lanes_.size(); ++lane)
        numbers.emplace_back(store_.lane(lane).forms.size(), value);
    return numbers;
}

std::vector<std::vector<uint64_t>> Query::failures(Progress *progress) const
{
    constexpr KindSet failed{Kind::faulted, Kind::partial, Kind::rewound};
    std::vector<std::vector<uint64_t>> failures = for_forms(0);
    const History &history = store_.history(progress);
    std::vector<size_t> segments;
    for (size_t segment = 0; segment < store_.segments().size(); ++segment)
        if (history.chunk_kinds(segment).all().meets(failed) && may_match(segment))
            segments.push_back(segment);
    if (progress)
        progress->start(segments.size());
    std::mutex mutex;
    for_each_parallel(
        segments.size(),
        [&](size_t number)
        {
            Progress::step(progress, 1);
            const std::shared_ptr<const Section> section = store_.section(segments[number], false);
            const Choice choice = choose(segments[number], section);
            const std::vector<Run> runs = this->runs(segments[number], *section);
            auto run = runs.begin();
            std::vector<uint32_t> forms;
            for (const rxt::Event &event : section->chunk.events())
            {
                const std::optional<Kind> kind = kind_of(event);
                if (!kind || !failed.contains(*kind))
                    continue;
                while (run != runs.end() && run->end <= event.position)
                    ++run;
                if (run != runs.end() && run->begin <= event.position && choice.has(event.position))
                    forms.push_back(section->chunk.forms()[section->path[event.position]]);
            }
            const std::lock_guard<std::mutex> lock(mutex);
            for (const uint32_t form : forms)
                ++failures[store_.segments()[segments[number]].lane][form];
        });
    return failures;
}

std::optional<size_t> Query::find_segment(uint32_t lane, uint32_t form, size_t chunk,
                                          Side side) const
{
    const Store::LaneData &data = store_.lane(lane);
    const Selection &selection = lanes_[lane];
    // The chunks of a group that have the form and can have wanted events.
    const auto find_chunks = [&](size_t group)
    {
        const rxt::Index::FormEntry *entry = data.index[group].find_form(form);
        return entry ? entry->chunks & selection.chunks[group] : rxt::ChunkSet();
    };
    if (side == Side::first)
    {
        for (size_t group = chunk / rxt::index_group; group < selection.chunks.size(); ++group)
        {
            const size_t first = group * rxt::index_group;
            const rxt::ChunkSet chunks = find_chunks(group);
            for (std::optional<size_t> found = chunks.next(chunk > first ? chunk - first : 0);
                 found; found = chunks.next(*found + 1))
                if (may_match(data.segments[first + *found]))
                    return data.segments[first + *found];
        }
        return std::nullopt;
    }
    for (size_t group = (chunk + rxt::index_group - 1) / rxt::index_group; group--;)
    {
        const size_t first = group * rxt::index_group;
        const rxt::ChunkSet chunks = find_chunks(group);
        for (std::optional<size_t> found =
                 chunks.previous(std::min<size_t>(chunk - first, rxt::index_group));
             found; found = chunks.previous(*found))
            if (may_match(data.segments[first + *found]))
                return data.segments[first + *found];
    }
    return std::nullopt;
}

void Query::find_outer(size_t number, Side side, std::vector<uint32_t> &forms,
                       std::vector<uint64_t> &events) const
{
    const std::shared_ptr<const Section> section = store_.section(number, false);
    const Choice choice = choose(number, section);
    const std::vector<uint32_t> &local = section->chunk.forms();
    std::vector<uint8_t> is_missing = flag_forms(section->chunk, forms);
    size_t missing = forms.size();
    const auto look_at = [&](uint32_t position)
    {
        const uint32_t form = section->path[position];
        if (!is_missing[form] || !choice.has(position))
            return;
        events[local[form]] = store_.segments()[number].first + position;
        is_missing[form] = 0;
        --missing;
    };
    const std::vector<Run> runs = this->runs(number, *section);
    if (side == Side::first)
        for (const Run &run : runs)
            for (uint32_t position = run.begin; position < run.end && missing; ++position)
                look_at(position);
    else
        for (auto run = runs.rbegin(); run != runs.rend(); ++run)
            for (uint32_t position = run->end; position > run->begin && missing;)
                look_at(--position);
    forms.erase(std::remove_if(forms.begin(), forms.end(),
                               [&](uint32_t form) { return events[form] != no_event; }),
                forms.end());
}

std::vector<std::vector<uint64_t>> Query::outer_events(Side side, Progress *progress) const
{
    std::vector<std::vector<uint64_t>> events = for_forms(no_event);
    // The forms that are looked for in each segment, in ascending order.
    using Searches = std::map<size_t, std::vector<uint32_t>>;
    Searches searches;
    for (uint32_t lane = 0; lane < lanes_.size(); ++lane)
    {
        Progress::check(progress);
        const size_t start = side == Side::first ? 0 : store_.lane(lane).segments.size();
        const auto search = [&](uint32_t form)
        {
            if (const std::optional<size_t> segment = find_segment(lane, form, start, side))
                searches[*segment].push_back(form);
        };
        if (chooses_forms())
            std::for_each(lanes_[lane].forms.begin(), lanes_[lane].forms.end(), search);
        else
            for (uint32_t form = 0; form < events[lane].size(); ++form)
                search(form);
    }
    // What this segment does not have can be in the next one on the way.
    while (!searches.empty())
    {
        std::vector<Searches::value_type *> parts;
        for (auto &part : searches)
            parts.push_back(&part);
        if (progress)
            progress->start(parts.size());
        for_each_parallel(parts.size(),
                          [&](size_t number)
                          {
                              Progress::step(progress, 1);
                              // Every form belongs to one part, and so does its event.
                              const uint32_t lane = store_.segments()[parts[number]->first].lane;
                              find_outer(parts[number]->first, side, parts[number]->second,
                                         events[lane]);
                          });
        Searches later;
        for (const auto &[segment, forms] : searches)
        {
            const Store::Segment &place = store_.segments()[segment];
            const size_t start = size_t(place.chunk) + (side == Side::first);
            for (const uint32_t form : forms)
                if (const auto next = find_segment(place.lane, form, start, side))
                    later[*next].push_back(form);
        }
        // Several segments can send their forms to the same one.
        for (auto &part : later)
            std::sort(part.second.begin(), part.second.end());
        searches = std::move(later);
    }
    return events;
}

template <typename Add> void Query::each_count(Progress *progress, Add add) const
{
    Progress::check(progress);
    const std::vector<size_t> unread = count_indexed(add);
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
                          const Choice choice = choose(unread[number], section);
                          const std::vector<uint32_t> &forms = section->chunk.forms();
                          std::vector<uint32_t> counts(forms.size());
                          for (const Run &run : runs(unread[number], *section))
                              for (uint32_t position = run.begin; position < run.end; ++position)
                                  counts[section->path[position]] += choice.has(position);
                          const std::lock_guard<std::mutex> lock(mutex);
                          for (size_t form = 0; form < counts.size(); ++form)
                              add(segment.lane, forms[form], counts[form]);
                      });
}

std::vector<std::vector<uint64_t>> Query::executions(Progress *progress) const
{
    std::vector<std::vector<uint64_t>> executions = for_forms(0);
    each_count(progress, [&](uint32_t lane, uint32_t form, uint64_t count)
               { executions[lane][form] += count; });
    return executions;
}

std::vector<uint64_t> Query::count_by_space(Progress *progress) const
{
    const History &history = store_.history(progress);
    const std::vector<size_t> segments = this->segments();
    if (progress)
        progress->start(segments.size());
    std::vector<uint64_t> counts(history.spaces().size() + 1);
    std::mutex mutex;
    for_each_parallel(
        segments.size(),
        [&](size_t number)
        {
            Progress::step(progress, 1);
            const size_t segment = segments[number];
            const std::shared_ptr<const Section> section = store_.section(segment, false);
            const Choice choice = choose(segment, section);
            const std::vector<Stay> stays = history.stays(segment, section->chunk);
            std::vector<uint64_t> found(stays.size());
            size_t stay = 0;
            for (const Run &run : runs(segment, *section))
                for (uint32_t position = run.begin; position < run.end; ++position)
                {
                    while (stays[stay].end <= position)
                        ++stay;
                    found[stay] += choice.has(position);
                }
            const std::lock_guard<std::mutex> lock(mutex);
            for (size_t at = 0; at < stays.size(); ++at)
                counts[stays[at].setting.space.value_or(uint32_t(history.spaces().size()))] +=
                    found[at];
        });
    return counts;
}

uint64_t Query::count(Progress *progress) const
{
    uint64_t sum = 0;
    each_count(progress, [&](uint32_t, uint32_t, uint64_t count) { sum += count; });
    return sum;
}
} // namespace chernobog::trace
