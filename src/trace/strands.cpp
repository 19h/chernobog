#include "strands.hpp"
#include <algorithm>

namespace chernobog::trace
{
void Strand::add(size_t segment, uint32_t begin, uint32_t end, bool after_gap)
{
    if (begin >= end)
        return;
    if (!pieces_.empty() && !after_gap && pieces_.back().segment == segment &&
        pieces_.back().end == begin)
        pieces_.back().end = end;
    else
        pieces_.push_back({size(), segment, begin, end, after_gap && !pieces_.empty()});
}

size_t Strand::piece_at(uint64_t position) const
{
    const auto after =
        std::partition_point(pieces_.begin(), pieces_.end(),
                             [position](const Piece &piece) { return piece.first <= position; });
    return size_t(after - pieces_.begin()) - 1;
}

uint64_t Strand::event_at(const Store &store, uint64_t position) const
{
    const Piece &piece = pieces_[piece_at(position)];
    return store.segments()[piece.segment].first + piece.begin + (position - piece.first);
}

uint64_t Strand::position_of(const Store &store, uint64_t event) const
{
    const auto first_of = [&](const Piece &piece)
    { return store.segments()[piece.segment].first + piece.begin; };
    const auto after = std::partition_point(pieces_.begin(), pieces_.end(), [&](const Piece &piece)
                                            { return first_of(piece) <= event; });
    if (after == pieces_.begin())
        return 0;
    const Piece &piece = *(after - 1);
    return std::min(piece.first + (event - first_of(piece)), piece.behind());
}

std::vector<Strand> find_strands(const Store &store, size_t recording, const Filter &filter,
                                 Progress *progress)
{
    const std::vector<Store::Segment> &segments = store.segments();
    std::vector<Spans> spans(segments.size());
    const auto is_wanted = [&](const Store::Segment &segment)
    {
        return (!filter.lane || segment.lane == *filter.lane) && segment.first < filter.end &&
               segment.end() > filter.begin;
    };
    if (progress)
        progress->start(segments.size());
    for_each_parallel(segments.size(),
                      [&](size_t number)
                      {
                          Progress::step(progress, 1);
                          if (is_wanted(segments[number]))
                              spans[number] = find_spans(store.chunk(number));
                      });
    std::vector<Strand> strands;
    // How often execution was left out in each lane, and before the last piece of each
    // strand.
    std::vector<uint64_t> gaps(store.recording().lanes().size()), seen;
    std::map<std::pair<uint32_t, uint64_t>, size_t> numbers;
    for (size_t number = 0; number < segments.size(); ++number)
    {
        const Store::Segment &segment = segments[number];
        for (const Span &span : spans[number].list)
        {
            gaps[segment.lane] += span.after_gap;
            const uint64_t begin = std::max(filter.begin, segment.first + span.begin);
            const uint64_t end = std::min(filter.end, segment.first + span.end);
            if (begin >= end || (filter.context && span.context != *filter.context))
                continue;
            if (filter.window && span.window != *filter.window)
            {
                // The strand has nothing of this.
                if (const auto known = numbers.find({segment.lane, span.context});
                    known != numbers.end())
                    seen[known->second] = ~uint64_t(0);
                continue;
            }
            const auto [found, is_new] =
                numbers.try_emplace({segment.lane, span.context}, strands.size());
            if (is_new)
            {
                Strand &strand = strands.emplace_back();
                strand.recording = recording;
                strand.lane = segment.lane;
                strand.context = span.context;
                seen.push_back(gaps[segment.lane]);
            }
            uint64_t &last = seen[found->second];
            strands[found->second].add(number, uint32_t(begin - segment.first),
                                       uint32_t(end - segment.first), last != gaps[segment.lane]);
            last = gaps[segment.lane];
        }
        gaps[segment.lane] += spans[number].ends_in_gap;
        spans[number] = {};
    }
    return strands;
}

const std::vector<uint32_t> &StrandReader::load(size_t segment)
{
    const auto found = std::find_if(loaded_.begin(), loaded_.end(), [segment](const auto &entry)
                                    { return entry.first == segment; });
    if (found != loaded_.end())
        loaded_.splice(loaded_.begin(), loaded_, found);
    else
    {
        loaded_.emplace_front(
            segment, read_places(places_, strand_.recording, segment, *store_.section(segment)));
        if (loaded_.size() > most_segments)
            loaded_.pop_back();
    }
    return loaded_.front().second;
}

StrandReader::Block StrandReader::read(uint64_t position)
{
    const std::vector<Strand::Piece> &pieces = strand_.pieces();
    const auto has = [&](size_t number)
    {
        return number < pieces.size() && pieces[number].first <= position &&
               position < pieces[number].behind();
    };
    if (!has(piece_))
        piece_ = has(piece_ + 1) ? piece_ + 1 : strand_.piece_at(position);
    const Strand::Piece &piece = pieces[piece_];
    const uint64_t offset = position - piece.first;
    return {load(piece.segment).data() + piece.begin + offset, piece.behind() - position};
}
} // namespace chernobog::trace
