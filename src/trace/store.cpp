#include "store.hpp"
#include "allocations.hpp"
#include "history.hpp"
#include "invocations.hpp"
#include "state.hpp"
#include "text_uses.hpp"
#include "translations.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
namespace
{
// Most memory for lists of used bytes that are kept.
constexpr size_t most_used_bytes = size_t(64) << 20;
// For so many choices of instructions, the texts that they used are kept.
constexpr size_t most_text_uses = 8;
// The functions of a program change only when somebody names one.
constexpr size_t most_allocations = 2;
} // namespace

// The runs of instructions between switches, windows and gaps.
Spans find_spans(const rxt::Chunk &chunk)
{
    Spans spans;
    Span span;
    span.context = chunk.contexts().front().context;
    span.window = chunk.window();
    const auto split = [&](uint32_t position)
    {
        if (position == span.begin)
            return;
        span.end = position;
        spans.list.push_back(span);
        span.begin = position;
        span.after_gap = false;
    };
    for (const rxt::Event &event : chunk.events())
    {
        switch (event.code)
        {
        case rxt::EventCode::context_switch:
            if (event.value != span.context)
                split(event.position);
            span.context = event.value;
            break;
        case rxt::EventCode::window:
            split(event.position);
            span.window = event.value;
            break;
        case rxt::EventCode::gap:
            split(event.position);
            span.after_gap = true;
            break;
        default:
            break;
        }
    }
    split(chunk.instructions());
    spans.ends_in_gap = span.after_gap;
    return spans;
}

const Span &Section::span_at(uint32_t position) const
{
    const auto after =
        std::upper_bound(spans.begin(), spans.end(), position,
                         [](uint32_t wanted, const Span &span) { return wanted < span.begin; });
    return *(after - 1);
}

Store::Store(std::shared_ptr<const void> owner, Bytes file, size_t cache_bytes)
    : Store(std::move(owner), rxt::Recording::open(file), cache_bytes)
{
}

Store::Store(const std::shared_ptr<const MappedFile> &file, size_t cache_bytes)
    : Store(file, rxt::Recording::open(file->bytes(), file.get()), cache_bytes)
{
}

Store::Store(std::shared_ptr<const void> owner, rxt::Recording recording, size_t cache_bytes)
    : owner_(std::move(owner)), recording_(std::move(recording)), forms_(recording_.forms()),
      lanes_(recording_.lanes().size()), cache_bytes_(cache_bytes),
      states_(std::make_shared<StateReader>(*this))
{
    for_each_parallel(lanes_.size(),
                      [&](size_t number)
                      {
                          LaneData &data = lanes_[number];
                          data.forms = forms_.lane(number);
                          data.index = recording_.index(recording_.lanes()[number]);
                      });
    number_events();
}

void Store::number_events()
{
    struct Place
    {
        uint64_t epoch;
        Segment segment;
    };
    std::vector<Place> places;
    for (size_t number = 0; number < lanes_.size(); ++number)
    {
        const rxt::Lane &lane = recording_.lanes()[number];
        LaneData &data = lanes_[number];
        data.segments.reserve(lane.chunks.size());
        uint64_t base = 0, epoch = 0;
        for (const rxt::Index &group : data.index)
            for (const rxt::Index::ChunkEntry &entry : group.chunks)
            {
                const size_t chunk = data.segments.size();
                if (lane.chunks[chunk].base != base)
                    fail_invalid("chunk that does not follow the last one");
                base += entry.instructions;
                // A lane keeps its order even if its epochs do not.
                epoch = std::max(epoch, entry.epoch);
                data.segments.push_back(0);
                places.push_back(
                    {epoch, {0, entry.instructions, uint32_t(number), uint32_t(chunk)}});
            }
    }
    std::sort(places.begin(), places.end(),
              [](const Place &first, const Place &second)
              {
                  return std::tie(first.epoch, first.segment.lane, first.segment.chunk) <
                         std::tie(second.epoch, second.segment.lane, second.segment.chunk);
              });
    uint64_t next = 0;
    for (Place &place : places)
    {
        Segment &segment = place.segment;
        lanes_[segment.lane].segments[segment.chunk] = uint32_t(segments_.size());
        segment.first = next;
        next += segment.instructions;
        segments_.push_back(segment);
    }
}

size_t Store::segment_of(uint64_t event) const
{
    const auto after = std::upper_bound(segments_.begin(), segments_.end(), event,
                                        [](uint64_t wanted, const Segment &segment)
                                        { return wanted < segment.first; });
    return size_t(after - segments_.begin()) - 1;
}

std::optional<uint64_t> Store::event_of(uint32_t lane, uint64_t instruction) const
{
    const rxt::Lane &place = recording_.lanes()[lane];
    const std::optional<size_t> chunk = place.chunk_of(instruction);
    if (!chunk)
        return std::nullopt;
    const Segment &segment = segments_[lanes_[lane].segments[*chunk]];
    const uint64_t position = instruction - place.chunks[*chunk].base;
    return position < segment.instructions ? std::optional<uint64_t>(segment.first + position)
                                           : std::nullopt;
}

uint64_t Store::instruction_of(uint64_t event) const
{
    const Segment &segment = segments_[segment_of(event)];
    return recording_.lanes()[segment.lane].chunks[segment.chunk].base + (event - segment.first);
}

std::optional<uint64_t> Store::last_event(uint32_t lane) const
{
    const std::vector<uint32_t> &segments = lanes_[lane].segments;
    for (auto segment = segments.rbegin(); segment != segments.rend(); ++segment)
        if (segments_[*segment].instructions)
            return segments_[*segment].end() - 1;
    return std::nullopt;
}

void Store::verify(Progress *progress) const
{
    if (progress)
        progress->start(events());
    const bool finished = recording_.verify(
        [&](uint64_t instructions)
        {
            if (progress)
                progress->advance(instructions - progress->done());
            return !progress || !progress->is_cancelled();
        });
    if (!finished)
        throw Cancelled();
    for_each_parallel(segments_.size(),
                      [&](size_t segment)
                      {
                          Progress::check(progress);
                          const rxt::Chunk chunk = this->chunk(segment);
                          for (const rxt::Event &event : chunk.events())
                              rxt::decode_system_event(event);
                      });
    history();
}

const History &Store::history(Progress *progress) const
{
    const std::lock_guard<std::mutex> lock(history_mutex_);
    if (!history_)
        history_ = std::make_shared<History>(*this, progress);
    return *history_;
}

const Translations &Store::translations(Progress *progress) const
{
    const std::lock_guard<std::mutex> lock(translations_mutex_);
    if (!translations_)
        translations_ = std::make_shared<Translations>(*this, progress);
    return *translations_;
}

const Invocations &Store::invocations(Progress *progress) const
{
    const std::lock_guard<std::mutex> lock(invocations_mutex_);
    if (!invocations_)
        invocations_ = std::make_shared<Invocations>(*this, progress);
    return *invocations_;
}

const Texts &Store::texts(Progress *progress) const
{
    const std::lock_guard<std::mutex> lock(texts_mutex_);
    if (!texts_)
        texts_ = std::make_shared<Texts>(*this, progress);
    return *texts_;
}

std::shared_ptr<const TextUses> Store::text_uses(const TextChoice &choice, Progress *progress) const
{
    texts(progress);
    const std::lock_guard<std::mutex> lock(text_uses_mutex_);
    const auto known = std::find_if(text_uses_.begin(), text_uses_.end(),
                                    [&](const std::shared_ptr<const TextUses> &uses)
                                    { return uses->choice() == choice; });
    if (known != text_uses_.end())
        text_uses_.splice(text_uses_.begin(), text_uses_, known);
    else
        text_uses_.push_front(std::make_shared<TextUses>(*this, choice, progress));
    if (text_uses_.size() > most_text_uses)
        text_uses_.pop_back();
    return text_uses_.front();
}

std::shared_ptr<const Allocations>
Store::allocations(const std::vector<AllocatorFunction> &functions, Progress *progress) const
{
    const std::lock_guard<std::mutex> lock(allocations_mutex_);
    const auto known = std::find_if(allocations_.begin(), allocations_.end(),
                                    [&](const std::shared_ptr<const Allocations> &all)
                                    { return all->wanted() == functions; });
    if (known != allocations_.end())
        allocations_.splice(allocations_.begin(), allocations_, known);
    else
        allocations_.push_front(std::make_shared<Allocations>(*this, functions, progress));
    if (allocations_.size() > most_allocations)
        allocations_.pop_back();
    return allocations_.front();
}

std::shared_ptr<const Section> Store::section(size_t segment, bool keep) const
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        const auto found = cache_.find(segment);
        if (found != cache_.end())
        {
            uses_.splice(uses_.begin(), uses_, found->second.use);
            return found->second.section;
        }
    }
    // Two threads may read the same chunk, but they do not wait for others.
    std::shared_ptr<const Section> section = read_section(segment);
    if (!keep)
        return section;
    const size_t bytes = section->path.size() * sizeof(uint32_t) +
                         section->spans.size() * sizeof(Span) +
                         section->chunk.events().size() * sizeof(rxt::Event);
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto [entry, is_new] = cache_.try_emplace(segment);
    if (!is_new)
        return entry->second.section;
    uses_.push_front(segment);
    entry->second = {section, bytes, uses_.begin()};
    cached_bytes_ += bytes;
    while (cached_bytes_ > cache_bytes_ && uses_.size() > 1)
    {
        const auto oldest = cache_.find(uses_.back());
        cached_bytes_ -= oldest->second.bytes;
        cache_.erase(oldest);
        uses_.pop_back();
    }
    return section;
}

rxt::Chunk Store::chunk(size_t segment) const
{
    const Segment &place = segments_[segment];
    rxt::Chunk chunk = recording_.chunk(recording_.lanes()[place.lane], place.chunk);
    if (chunk.instructions() != place.instructions)
        fail_invalid("index that does not match its chunks");
    const std::vector<uint32_t> &forms = chunk.forms();
    if (!forms.empty() && forms.back() >= lanes_[place.lane].forms.size())
        fail_invalid("form that is not defined");
    return chunk;
}

std::shared_ptr<const rxt::UsedBytes> Store::used_bytes(uint32_t lane, size_t group) const
{
    // Others wait, because they usually want the same.
    const std::lock_guard<std::mutex> lock(used_mutex_);
    const auto found = std::find_if(used_.begin(), used_.end(), [&](const UsedEntry &entry)
                                    { return entry.lane == lane && entry.group == group; });
    if (found != used_.end())
    {
        used_.splice(used_.begin(), used_, found);
        return found->bytes;
    }
    const rxt::Lane &place = recording_.lanes()[lane];
    auto bytes = std::make_shared<const rxt::UsedBytes>(
        recording_.used_bytes(place, group, lanes_[lane].index[group]));
    used_.push_front({lane, group, bytes});
    size_t weight = 0;
    for (auto entry = used_.begin(); entry != used_.end();)
    {
        weight += entry->bytes->weight();
        entry = weight > most_used_bytes && entry != used_.begin() ? used_.erase(entry)
                                                                   : std::next(entry);
    }
    return bytes;
}

std::shared_ptr<const Section> Store::read_section(size_t segment) const
{
    auto section = std::make_shared<Section>();
    section->chunk = chunk(segment);
    section->path = section->chunk.path();
    Spans spans = find_spans(section->chunk);
    section->spans = std::move(spans.list);
    section->ends_in_gap = spans.ends_in_gap;
    return section;
}

Execution Store::execution(uint64_t event) const
{
    const size_t segment = segment_of(event);
    return execution(segment, *section(segment), uint32_t(event - segments_[segment].first));
}

Execution Store::execution(size_t segment, const Section &section, uint32_t position) const
{
    const Segment &place = segments_[segment];
    const Span &span = section.span_at(position);
    Execution execution;
    execution.event = place.first + position;
    execution.lane = place.lane;
    execution.instruction = section.chunk.base() + position;
    execution.context = span.context;
    execution.window = span.window;
    execution.form = &lanes_[place.lane].forms[section.chunk.forms()[section.path[position]]];
    const std::vector<rxt::Event> &events = section.chunk.events();
    auto found = std::lower_bound(events.begin(), events.end(), position,
                                  [](const rxt::Event &entry, uint32_t wanted)
                                  { return entry.position < wanted; });
    for (; found != events.end() && found->position == position; ++found)
        if (found->code == rxt::EventCode::outcome)
            execution.outcome = rxt::Outcome(found->value);
    execution.after_gap = position == span.begin && span.after_gap;
    // The chunks before it can be empty.
    bool is_first = position == 0;
    for (uint32_t chunk = place.chunk; is_first && chunk && !execution.after_gap; --chunk)
    {
        const auto before = this->section(lanes_[place.lane].segments[chunk - 1]);
        execution.after_gap = before->ends_in_gap;
        is_first = before->path.empty();
    }
    return execution;
}
} // namespace chernobog::trace
