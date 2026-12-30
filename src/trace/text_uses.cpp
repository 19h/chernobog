#include "text_uses.hpp"
#include "accesses.hpp"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <tuple>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t line_size = 64;

// A flag for every wanted instruction of a segment.
std::vector<uint8_t> choose(const Query &query, const std::optional<ContextRanges> &parts,
                            const Store::Segment &place, size_t segment,
                            const std::shared_ptr<const Section> &section)
{
    std::vector<uint8_t> flags(place.instructions, uint8_t(!parts));
    if (parts)
        for (const Span &span : section->spans)
            for (const EventRange &range : parts->within(
                     place.lane, span.context, {place.first + span.begin, place.first + span.end}))
                std::fill(flags.begin() + ptrdiff_t(range.begin - place.first),
                          flags.begin() + ptrdiff_t(range.end - place.first), uint8_t(1));
    std::vector<uint8_t> wanted(place.instructions);
    for (const uint32_t position : query.positions(segment, section))
        wanted[position] = flags[position];
    return wanted;
}

// A part of a text in 64 bytes of memory.
struct TextLine
{
    uint32_t space = 0, text = 0;
    uint64_t number = 0;

    std::pair<uint32_t, uint64_t> place() const { return {space, number}; }
    bool operator<(const TextLine &other) const
    {
        return std::tie(space, number, text) < std::tie(other.space, other.number, other.text);
    }
};

// Uses of a text by the wanted instructions of a segment.
struct FoundUse
{
    uint32_t text = 0;
    // The last one before all of the text was there, and the first one since then.
    uint64_t before = Query::no_event, since = Query::no_event;
};

// Looks for the texts that wanted instructions of a segment have used.
class UseScan
{
  public:
    UseScan(const Store &store, const Texts &texts, const Store::Segment &place)
        : store_(store), texts_(texts), place_(place)
    {
        const std::vector<Text> &list = texts.list();
        for (size_t number = 0; number < list.size(); ++number)
        {
            const Text &text = list[number];
            if (text.begun >= place.end() || text.last < place.first)
                continue;
            const uint32_t position = uint32_t(uses_.size());
            uses_.push_back({uint32_t(number)});
            const uint64_t last = (text.address + (text.size - 1)) / line_size;
            for (uint64_t line = text.address / line_size; line <= last; ++line)
                lines_.push_back({text.space, position, line});
        }
        std::sort(lines_.begin(), lines_.end());
    }

    bool empty() const { return uses_.empty(); }

    std::vector<FoundUse> run(size_t segment, const Section &section,
                              const std::vector<uint8_t> &wanted)
    {
        const std::vector<rxt::Event> &events = section.chunk.events();
        const rxt::Forms &forms = store_.lane(place_.lane).forms;
        const History &history = store_.history();
        Setting setting = history.start(segment);
        rxt::Replay replay(section.chunk, forms, store_.recording().config().architecture);
        const auto last = std::find(wanted.rbegin(), wanted.rend(), uint8_t(1));
        const uint32_t count = uint32_t(wanted.rend() - last);
        // What something else wrote belongs to the instruction that comes next, which
        // does not have to use it.
        for (FoundUse &found : uses_)
        {
            const uint64_t first = texts_.list()[found.text].first;
            if (first >= place_.first && first < place_.end() && wanted[first - place_.first])
                found.since = first;
        }
        size_t next = 0;
        for (uint32_t position = 0; position < count; ++position)
        {
            for (; next < events.size() && events[next].position == position &&
                   !events[next].is_transfer();
                 ++next)
                history.apply(place_.lane, events[next], setting);
            const auto visit = [&](bool, uint64_t address, uint64_t size, const uint8_t *bytes)
            {
                if (bytes && size && wanted[position])
                    use(place_.first + position, find_text_space(store_, setting, address), address,
                        bytes, size);
            };
            if (next < events.size() && events[next].position == position)
            {
                replay.prepare();
                next = visit_transfers(events, next, replay, visit);
            }
            rxt::Replay::Step step;
            replay.step(step);
            const rxt::Form &form = forms[section.chunk.forms()[step.local_form]];
            if (wanted[position] && !form.accesses.empty())
                visit_accesses(form, step.values, visit);
        }
        uses_.erase(std::remove_if(
                        uses_.begin(), uses_.end(), [](const FoundUse &use)
                        { return use.before == Query::no_event && use.since == Query::no_event; }),
                    uses_.end());
        return std::move(uses_);
    }

  private:
    void use(uint64_t event, uint32_t space, uint64_t address, const uint8_t *bytes, uint64_t size)
    {
        const uint64_t last = (address + (size - 1)) / line_size;
        auto line =
            std::lower_bound(lines_.begin(), lines_.end(), TextLine{space, 0, address / line_size});
        for (; line != lines_.end() && line->space == space && line->number <= last; ++line)
        {
            FoundUse &found = uses_[line->text];
            const Text &text = texts_.list()[found.text];
            if (found.since != Query::no_event || event < text.begun || event > text.last ||
                !has(text, address, bytes, size))
                continue;
            (event < text.first ? found.before : found.since) = event;
        }
    }

    // Whether the text was there. Another one can have been at its place before.
    bool has(const Text &text, uint64_t address, const uint8_t *bytes, uint64_t size) const
    {
        const uint64_t begin = std::max(address, text.address);
        const uint64_t last = std::min(address + (size - 1), text.address + (text.size - 1));
        if (begin > last)
            return false;
        const uint64_t offset = begin - text.address;
        // Of a long text, only the first bytes are known.
        if (offset >= text.stored)
            return true;
        const uint64_t count = std::min(last - begin + 1, text.stored - offset);
        return !std::memcmp(texts_.bytes(text).data + offset, bytes + (begin - address),
                            size_t(count));
    }

    const Store &store_;
    const Texts &texts_;
    const Store::Segment &place_;
    std::vector<FoundUse> uses_;
    // `TextLine::text` is a position in `uses_`.
    std::vector<TextLine> lines_;
};
} // namespace

TextUses::TextUses(const Store &store, const TextChoice &choice, Progress *progress)
    : choice_(choice)
{
    const Texts &texts = store.texts(progress);
    const Query query(store, choice.filter, progress);
    store.history(progress);
    std::vector<size_t> segments = query.segments();
    const auto is_elsewhere = [&](size_t segment)
    {
        const Store::Segment &place = store.segments()[segment];
        return !choice.parts->meets(place.lane, {place.first, place.end()});
    };
    if (choice.parts)
        segments.erase(std::remove_if(segments.begin(), segments.end(), is_elsewhere),
                       segments.end());

    std::vector<uint64_t> before(texts.list().size(), Query::no_event);
    events_ = before;
    std::mutex mutex;
    for_each_parallel(
        segments.size(),
        [&](size_t number)
        {
            Progress::check(progress);
            const size_t segment = segments[number];
            const Store::Segment &place = store.segments()[segment];
            UseScan scan(store, texts, place);
            if (scan.empty())
                return;
            const std::shared_ptr<const Section> section = store.section(segment, false);
            const std::vector<FoundUse> found =
                scan.run(segment, *section, choose(query, choice_.parts, place, segment, section));
            const std::lock_guard<std::mutex> lock(mutex);
            for (const FoundUse &use : found)
            {
                events_[use.text] = std::min(events_[use.text], use.since);
                uint64_t &last = before[use.text];
                if (use.before != Query::no_event)
                    last = last == Query::no_event ? use.before : std::max(last, use.before);
            }
        });
    for (size_t text = 0; text < events_.size(); ++text)
        if (events_[text] == Query::no_event)
            events_[text] = before[text];
}
} // namespace chernobog::trace
