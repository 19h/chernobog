#include "texts.hpp"
#include "accesses.hpp"
#include "query.hpp"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <optional>

namespace chernobog::trace
{
namespace
{
using Edge = Text::Edge;

// A text with its own bytes.
struct Piece
{
    Text text;
    std::vector<uint8_t> bytes;

    uint64_t end() const { return text.address + text.size; }
};

// ---- Texts that are the same ----

int compare_bytes(const std::vector<uint8_t> &first, const std::vector<uint8_t> &second)
{
    const int order =
        std::memcmp(first.data(), second.data(), std::min(first.size(), second.size()));
    return order ? order : int(first.size() > second.size()) - int(first.size() < second.size());
}

// Texts of the same place follow each other, longer ones first.
bool comes_before(const Piece &first, const Piece &second)
{
    if (first.text.space != second.text.space)
        return first.text.space < second.text.space;
    if (first.text.encoding != second.text.encoding)
        return first.text.encoding < second.text.encoding;
    if (first.text.address != second.text.address)
        return first.text.address < second.text.address;
    if (first.text.size != second.text.size)
        return first.text.size > second.text.size;
    if (const int order = compare_bytes(first.bytes, second.bytes))
        return order < 0;
    return first.text.first < second.text.first;
}

Edge better(Edge first, Edge second)
{
    // They are in the order of what they tell.
    return std::min(first, second);
}

// For the same text at the same place.
void add_uses(Text &text, const Text &other)
{
    text.first = std::min(text.first, other.first);
    text.begun = std::min(text.begun, other.begun);
    text.begin = better(text.begin, other.begin);
    text.end = better(text.end, other.end);
    text.last = std::max(text.last, other.last);
    text.is_read |= other.is_read;
    // Whatever wrote it first.
    text.is_from_outside = text.is_written && other.is_written
                               ? text.is_from_outside && other.is_from_outside
                               : text.is_from_outside || other.is_from_outside;
    text.is_written |= other.is_written;
}

bool is_same(const Piece &first, const Piece &second)
{
    return first.text.space == second.text.space && first.text.encoding == second.text.encoding &&
           first.text.address == second.text.address && first.text.size == second.text.size &&
           first.bytes == second.bytes;
}

// Whether a text can be a part of a longer one of which not everything was
// used.
bool is_part(const Piece &part, const Piece &whole)
{
    if (part.text.space != whole.text.space || part.text.encoding != whole.text.encoding ||
        part.text.address < whole.text.address || part.end() > whole.end())
        return false;
    if ((part.text.begin != Edge::unknown && part.text.address != whole.text.address) ||
        (part.text.end != Edge::unknown && part.end() != whole.end()))
        return false;
    const uint64_t offset = part.text.address - whole.text.address;
    return offset + part.bytes.size() <= whole.bytes.size() &&
           !std::memcmp(whole.bytes.data() + offset, part.bytes.data(), part.bytes.size());
}

// Puts the uses of each text together.
std::vector<Piece> join(std::vector<Piece> pieces)
{
    // Of the texts around an address, only so many are compared.
    constexpr size_t most = 64;
    std::sort(pieces.begin(), pieces.end(), comes_before);
    std::vector<Piece> joined;
    // Positions in `joined` of texts that can go on behind the current address.
    std::vector<size_t> open;
    for (Piece &piece : pieces)
    {
        if (!joined.empty() && is_same(joined.back(), piece))
        {
            add_uses(joined.back().text, piece.text);
            continue;
        }
        const auto is_over = [&](size_t position)
        {
            const Piece &other = joined[position];
            return other.text.space != piece.text.space ||
                   other.text.encoding != piece.text.encoding || other.end() <= piece.text.address;
        };
        open.erase(std::remove_if(open.begin(), open.end(), is_over), open.end());
        const auto first = open.size() > most ? open.end() - most : open.begin();
        const auto whole = std::find_if(first, open.end(), [&](size_t position)
                                        { return is_part(piece, joined[position]); });
        if (whole != open.end())
        {
            // It was not all there when it began, or nobody knows it.
            Text &text = joined[*whole].text;
            text.last = std::max(text.last, piece.text.last);
            continue;
        }
        open.push_back(joined.size());
        joined.push_back(std::move(piece));
    }
    return joined;
}

// ---- Uses of memory ----

// Pages that instructions have used or ran in, in ascending order.
std::vector<uint64_t> find_used_pages(const Store &store)
{
    std::vector<uint64_t> pages;
    for (size_t lane = 0; lane < store.recording().lanes().size(); ++lane)
    {
        const Store::LaneData &data = store.lane(lane);
        for (const rxt::Index &index : data.index)
            for (const rxt::Index::PageEntry &page : index.pages)
                pages.push_back(page.number);
        for (size_t form = 0; form < data.forms.size(); ++form)
            pages.push_back(data.forms[form].address >> rxt::page_bits);
    }
    std::sort(pages.begin(), pages.end());
    pages.erase(std::unique(pages.begin(), pages.end()), pages.end());
    return pages;
}

// Everything that the work on all segments has in common.
struct Survey
{
    const Store &store;
    const History &history;
    std::vector<uint64_t> pages;
    TextFinder::Options options;
    std::atomic<uint64_t> bytes{0};
    std::atomic<bool> is_limited{false};

    Survey(const Store &source, Progress *progress)
        : store(source), history(source.history(progress)), pages(find_used_pages(source))
    {
        const rxt::Architecture &architecture = store.recording().config().architecture;
        options.word = architecture.isa == rxt::Isa::aarch32 ? 4 : 8;
        options.is_address = [this](uint64_t number)
        {
            // Memory is allocated in larger parts, of which not everything is used.
            constexpr uint64_t distance = 256;
            const uint64_t page = number >> rxt::page_bits;
            // The lowest numbers are something else in every program.
            if (!page)
                return false;
            const auto next = std::lower_bound(pages.begin(), pages.end(), page);
            return (next != pages.end() && *next - page <= distance) ||
                   (next != pages.begin() && page - next[-1] <= distance);
        };
    }
};

// Finds the texts that instructions of a segment have begun to use.
class SegmentWalk
{
  public:
    explicit SegmentWalk(Survey &survey)
        : survey_(survey), store_(survey.store),
          finder_(survey.options, [this](FoundText &&text) { add(std::move(text)); })
    {
    }

    std::vector<Piece> run(size_t segment)
    {
        own_end_ = ~TextFinder::Time(0);
        bool goes_on = walk(segment, ~uint32_t(0));
        own_end_ = time_;
        // A text can be used by instructions of this segment and the next ones.
        uint32_t left = TextFinder::recent / TextFinder::step;
        while (goes_on && left)
        {
            const Store::Segment &place = store_.segments()[segment];
            const std::vector<uint32_t> &others = store_.lane(place.lane).segments;
            if (place.chunk + 1 >= others.size())
                break;
            segment = others[place.chunk + 1];
            goes_on = walk(segment, left);
            left -= std::min(left, store_.segments()[segment].instructions);
        }
        finder_.forget_all();
        return join(std::move(pieces_));
    }

  private:
    // Where instructions of a segment begin in the time of the finder.
    struct Part
    {
        TextFinder::Time begin = 0;
        uint64_t event = 0, end = 0;
    };

    // The instruction, or the next one for something that happened before it. Nothing
    // when no instruction followed.
    std::optional<uint64_t> event_at(TextFinder::Time time) const
    {
        ++time;
        const auto after = std::partition_point(
            parts_.begin(), parts_.end(), [time](const Part &part) { return part.begin <= time; });
        const Part &part = after[-1];
        const uint64_t event = part.event + (time - part.begin) / TextFinder::step;
        return event < part.end ? std::optional<uint64_t>(event) : std::nullopt;
    }

    // The last instruction so far. The end of a recording can have only events.
    uint64_t last_event() const
    {
        const auto part = std::find_if(parts_.rbegin(), parts_.rend(),
                                       [](const Part &one) { return one.event < one.end; });
        return part->end - 1;
    }

    void add(FoundText &&found)
    {
        // The next segment finds it itself.
        if (found.seen >= own_end_)
            return;
        const std::optional<uint64_t> first = event_at(found.first);
        if (!first)
            return;
        Piece piece;
        piece.text.space = found.space;
        piece.text.address = found.address;
        piece.text.size = found.size;
        piece.text.encoding = found.encoding;
        piece.text.begin = found.begin;
        piece.text.end = found.end;
        piece.text.is_read = found.is_read;
        piece.text.is_written = found.is_written;
        piece.text.is_from_outside = found.is_from_outside;
        piece.text.first = *first;
        piece.text.begun = event_at(found.begun).value_or(*first);
        piece.text.last = event_at(found.last).value_or(last_event());
        piece.bytes = std::move(found.bytes);
        // The same text can end many times.
        if (pieces_.size() >= next_join_)
        {
            pieces_ = join(std::move(pieces_));
            next_join_ = std::max(2 * pieces_.size(), next_join_);
        }
        if (survey_.bytes.fetch_add(piece.bytes.size() + sizeof(Piece)) > 4 * Texts::max_bytes)
        {
            survey_.is_limited = true;
            return;
        }
        pieces_.push_back(std::move(piece));
    }

    uint32_t space_of(uint64_t address) const { return find_text_space(store_, setting_, address); }

    // Applies an event that is no access. False when memory is unknown behind it.
    bool apply(const rxt::Event &event, uint32_t lane)
    {
        switch (event.code)
        {
        case rxt::EventCode::memory:
            finder_.see(space_of(event.value), TextFinder::Use::outside, event.value,
                        event.bytes.data, event.bytes.size, time_ - 1);
            return true;
        case rxt::EventCode::memory_unknown:
            if (event.length == ~uint64_t(0))
                finder_.forget_all();
            else
                finder_.forget(space_of(event.value), event.value, event.length, time_ - 1);
            return true;
        case rxt::EventCode::window:
        case rxt::EventCode::gap:
            finder_.forget_all();
            return false;
        default:
            survey_.history.apply(lane, event, setting_);
            return true;
        }
    }

    // Follows at most `limit` instructions. False when nothing goes on behind
    // them.
    bool walk(size_t segment, uint32_t limit)
    {
        const Store::Segment &place = store_.segments()[segment];
        const std::shared_ptr<const Section> section = store_.section(segment, false);
        const rxt::Chunk &chunk = section->chunk;
        const std::vector<rxt::Event> &events = chunk.events();
        const rxt::Forms &forms = store_.lane(place.lane).forms;
        const uint32_t count = std::min(place.instructions, limit);
        const bool is_first = parts_.empty();
        parts_.push_back({time_, place.first, place.end()});
        setting_ = survey_.history.start(segment);
        rxt::Replay replay(chunk, forms, store_.recording().config().architecture);

        const auto visit = [&](bool is_write, uint64_t address, uint64_t size, const uint8_t *bytes)
        {
            const uint32_t space = space_of(address);
            if (bytes)
                finder_.see(space, is_write ? TextFinder::Use::write : TextFinder::Use::read,
                            address, bytes, size, time_);
            else if (is_write)
                finder_.forget(space, address, size, time_);
        };
        size_t next = 0;
        for (uint32_t position = 0; position < count; ++position, time_ += TextFinder::step)
        {
            for (; next < events.size() && events[next].position == position &&
                   !events[next].is_transfer();
                 ++next)
                if (!apply(events[next], place.lane) && !is_first)
                    return false;
            if (next < events.size() && events[next].position == position)
            {
                replay.prepare();
                next = visit_transfers(events, next, replay, visit);
            }
            rxt::Replay::Step step;
            replay.step(step);
            const rxt::Form &form = forms[chunk.forms()[step.local_form]];
            if (!form.accesses.empty())
                visit_accesses(form, step.values, visit);
        }
        if (count < place.instructions)
            return true;
        for (; next < events.size(); ++next)
            if (!events[next].is_transfer() && !apply(events[next], place.lane))
                return false;
        return true;
    }

    Survey &survey_;
    const Store &store_;
    TextFinder finder_;
    // Of the next instruction.
    TextFinder::Time time_ = TextFinder::step, own_end_ = 0;
    std::vector<Part> parts_;
    Setting setting_;
    std::vector<Piece> pieces_;
    size_t next_join_ = 4096;
};
} // namespace

uint32_t find_text_space(const Store &store, const Setting &setting, uint64_t address)
{
    // Systems have themselves in the upper half of every address space.
    if (address >> 63 && store.recording().config().has(rxt::Capability::domains))
        return Text::common_space;
    return setting.space.value_or(Text::unknown_space);
}

Texts::Texts(const Store &store, Progress *progress)
{
    const rxt::Config &config = store.recording().config();
    if (!config.has(rxt::Capability::reads) && !config.has(rxt::Capability::writes))
        throw UnavailableError("the recording has no memory accesses");
    Survey survey(store, progress);
    if (progress)
        progress->start(store.events());
    std::vector<std::vector<Piece>> found(store.segments().size());
    for_each_parallel(found.size(),
                      [&](size_t segment)
                      {
                          Progress::check(progress);
                          found[segment] = SegmentWalk(survey).run(segment);
                          Progress::step(progress, store.segments()[segment].instructions);
                      });

    std::vector<Piece> pieces;
    for (std::vector<Piece> &part : found)
        std::move(part.begin(), part.end(), std::back_inserter(pieces));
    pieces = join(std::move(pieces));
    // Those of an address follow each other.
    for (size_t begin = 0, end = 0; begin < pieces.size(); begin = end)
    {
        const Piece &first = pieces[begin];
        while (end < pieces.size() && pieces[end].text.space == first.text.space &&
               pieces[end].text.encoding == first.text.encoding &&
               pieces[end].text.address == first.text.address)
            ++end;
        std::sort(pieces.begin() + ptrdiff_t(begin), pieces.begin() + ptrdiff_t(end),
                  [](const Piece &one, const Piece &other)
                  { return one.text.first < other.text.first; });
        // Until then, characters that a text has, too, belong to an older one.
        uint64_t free = 0;
        for (size_t at = begin; at < end; ++at)
        {
            Text &text = pieces[at].text;
            text.versions = uint32_t(end - begin);
            text.begun = std::max(text.begun, std::min(free, text.first));
            free = std::max(free, text.last + 1);
        }
    }
    std::sort(pieces.begin(), pieces.end(),
              [](const Piece &first, const Piece &second)
              {
                  return std::make_pair(first.text.first, first.text.address) <
                         std::make_pair(second.text.first, second.text.address);
              });
    is_limited_ = survey.is_limited;
    for (Piece &piece : pieces)
    {
        const size_t stored = std::min(piece.bytes.size(), max_text);
        if (bytes_.size() + stored > max_bytes)
        {
            is_limited_ = true;
            break;
        }
        piece.text.offset = bytes_.size();
        piece.text.stored = uint32_t(stored);
        bytes_.insert(bytes_.end(), piece.bytes.begin(), piece.bytes.begin() + stored);
        list_.push_back(piece.text);
    }
}

std::string Texts::read(const Text &text) const
{
    const Bytes stored = bytes(text);
    return to_utf8(text.encoding, stored.data, stored.size);
}
} // namespace chernobog::trace
