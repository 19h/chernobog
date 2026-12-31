#include "alignment.hpp"
#include "invocations.hpp"
#include <algorithm>
#include <cstring>

namespace chernobog::trace
{
namespace
{
using Relation = AlignedRegion::Kind;

// An instruction that belongs to an invocation itself and not to what it called.
struct Step
{
    uint64_t position = 0;
    uint32_t place = 0;
};
bool is_same(const Step *one, const Step *other)
{
    return one && other && one->place == other->place;
}

// A strand with its calls.
class Thread
{
  public:
    // `calls` can be null.
    Thread(const CommonPlaces &places, const Strand &strand, const Invocations *calls)
        : reader_(places, strand), calls_(calls), size_(strand.size())
    {
        for (uint64_t number = number_at(0); number; number = calls_->get(number).parent)
        {
            const Invocation invocation = calls_->get(number);
            if (!position_of(invocation.first))
                outer_.push_back(number);
        }
    }

    StrandReader &reader() { return reader_; }
    const Invocations *calls() const { return calls_; }
    uint64_t size() const { return size_; }
    uint64_t event_at(uint64_t position) { return reader_.event_at(position); }
    // Zero when nothing tells about calls.
    uint64_t number_at(uint64_t position)
    {
        return calls_ && position < size_ ? calls_->at(event_at(position)) : 0;
    }
    // Nothing when the strand does not have the event.
    std::optional<uint64_t> position_of(const std::optional<uint64_t> &event) const
    {
        if (!event)
            return std::nullopt;
        const uint64_t position = reader_.strand().position_of(reader_.store(), *event);
        return position < size_ && reader_.strand().event_at(reader_.store(), position) == *event
                   ? std::optional<uint64_t>(position)
                   : std::nullopt;
    }
    // Where the context went on in the caller.
    std::optional<uint64_t> resume(const Invocation &invocation) const
    {
        return position_of(calls_->came_back_at(invocation));
    }
    // The next position from this one on before which execution was left out.
    std::optional<uint64_t> next_gap(uint64_t position) const
    {
        const std::vector<Strand::Piece> &pieces = reader_.strand().pieces();
        const auto found = std::find_if(
            std::partition_point(pieces.begin(), pieces.end(), [&](const Strand::Piece &piece)
                                 { return piece.first < position; }),
            pieces.end(), [](const Strand::Piece &piece) { return piece.after_gap; });
        return found == pieces.end() ? std::nullopt : std::optional<uint64_t>(found->first);
    }
    // The invocations that began before the strand and have its first instruction. The
    // innermost one comes first.
    const std::vector<uint64_t> &outer() const { return outer_; }

  private:
    StrandReader reader_;
    const Invocations *const calls_;
    const uint64_t size_;
    std::vector<uint64_t> outer_;
};

// What an invocation runs itself from a position on. The position can be in something that
// it called.
class OwnPath
{
  public:
    // Without a number, everything belongs to the path.
    OwnPath(Thread &thread, uint64_t number, uint64_t position)
        : thread_(thread), number_(number), position_(position)
    {
    }

    // Null when there is no such instruction. The pointer is valid until the next call.
    const Step *at(size_t index)
    {
        while (steps_.size() <= index && !is_over_)
            extend();
        return index < steps_.size() ? &steps_[index] : nullptr;
    }
    // What comes after all instructions, which must have been read.
    struct End
    {
        // Whether something goes on there, and not only the strand ends.
        bool has_more = false;
        uint64_t position = 0;
    };
    // Nothing when that is not known.
    std::optional<End> end()
    {
        if (!has_end_)
        {
            has_end_ = true;
            if (const auto next =
                    number_ ? thread_.resume(thread_.calls()->get(number_)) : std::nullopt)
                end_ = End{true, *next};
            else if (position_ >= thread_.size())
                end_ = End{false, thread_.size()};
        }
        return end_;
    }

  private:
    // Goes on after what the invocation has called. False when it is over.
    bool leave(uint64_t number)
    {
        while (number)
        {
            const Invocation invocation = thread_.calls()->get(number);
            number = invocation.parent;
            if (number != number_)
                continue;
            const std::optional<uint64_t> next = thread_.resume(invocation);
            if (!next)
            {
                // It can still be there when the strand ends.
                if (invocation.end == Invocation::End::unfinished ||
                    !thread_.position_of(invocation.last) || !thread_.position_of(invocation.first))
                    position_ = thread_.size();
                return false;
            }
            if (*next <= position_)
                return false;
            position_ = *next;
            return true;
        }
        return false;
    }
    void extend()
    {
        // Mostly only a few are needed.
        constexpr uint64_t most = 512;
        uint64_t end = thread_.size();
        while (position_ < thread_.size() && number_)
        {
            const Invocations::Stretch stretch =
                thread_.calls()->stretch(thread_.event_at(position_));
            if (stretch.number == number_)
            {
                end = thread_.reader().strand().position_of(thread_.reader().store(), stretch.end);
                break;
            }
            if (!leave(stretch.number))
            {
                is_over_ = true;
                return;
            }
        }
        if (position_ >= thread_.size())
        {
            is_over_ = true;
            return;
        }
        const StrandReader::Block block = thread_.reader().read(position_);
        const uint64_t count = std::min({block.count, end - position_, most});
        for (uint64_t at = 0; at < count; ++at)
            steps_.push_back({position_ + at, block.places[at]});
        position_ += count;
    }

    Thread &thread_;
    const uint64_t number_;
    // The next one to read.
    uint64_t position_;
    std::vector<Step> steps_;
    bool is_over_ = false, has_end_ = false;
    std::optional<End> end_;
};

size_t count_equal(const uint32_t *one, const uint32_t *other, size_t count)
{
    constexpr size_t block = 256;
    size_t at = 0;
    while (at + block <= count && !std::memcmp(one + at, other + at, block * sizeof *one))
        at += block;
    while (at < count && one[at] == other[at])
        ++at;
    return at;
}

std::optional<uint64_t> find_counterpart(const std::vector<AlignedRegion> &regions, size_t side,
                                         uint64_t position)
{
    const auto found =
        std::partition_point(regions.begin(), regions.end(), [&](const AlignedRegion &region)
                             { return region.parts[side].end <= position; });
    if (found == regions.end() || found->kind != Relation::same)
        return std::nullopt;
    return found->parts[1 - side].begin + (position - found->parts[side].begin);
}

class Aligner
{
  public:
    Aligner(const CommonPlaces &places, AlignedPair &pair,
            const std::array<const Invocations *, 2> &calls, const AlignmentLimits &limits,
            Progress *progress)
        : pair_(pair), limits_(limits), progress_(progress),
          first_(places, pair.strands[0], calls[0]), second_(places, pair.strands[1], calls[1]),
          work_(limits.work)
    {
    }

    void run()
    {
        Point point;
        while (point.first < first_.size() || point.second < second_.size())
        {
            const Point begin = point;
            follow(point);
            if (point.first != begin.first)
                add(Relation::same, begin, point);
            if (point.first >= first_.size() && point.second >= second_.size())
                break;
            const Point differs = point;
            Relation kind = Relation::unmatched;
            if (pair_.regions.size() >= limits_.regions)
            {
                pair_.is_limited = true;
                point = {first_.size(), second_.size()};
            }
            else
                kind = go_on(point);
            add(kind, differs, point);
        }
    }

  private:
    // Positions in both strands.
    struct Point
    {
        uint64_t first = 0, second = 0;
    };

    void add(Relation kind, const Point &begin, const Point &end)
    {
        const AlignedRegion::Part first{begin.first, end.first}, second{begin.second, end.second};
        Progress::step(progress_, first.size() + second.size());
        if (kind == Relation::added && first.size() && second.size())
            kind = Relation::changed;
        std::vector<AlignedRegion> &regions = pair_.regions;
        const auto is_joined = [](Relation kind)
        { return kind != Relation::same && kind != Relation::interrupted; };
        if (regions.empty() || !is_joined(kind) || !is_joined(regions.back().kind))
        {
            regions.push_back({kind, {first, second}});
            return;
        }
        AlignedRegion &last = regions.back();
        last.parts[0].end = first.end;
        last.parts[1].end = second.end;
        if (last.kind != Relation::unmatched)
            last.kind = kind == Relation::unmatched                    ? kind
                        : last.parts[0].size() && last.parts[1].size() ? Relation::changed
                                                                       : Relation::added;
    }

    // Goes on as long as both ran the same.
    void follow(Point &point)
    {
        while (point.first < first_.size() && point.second < second_.size())
        {
            Progress::check(progress_);
            const StrandReader::Block first = first_.reader().read(point.first),
                                      second = second_.reader().read(point.second);
            const size_t count = size_t(std::min(first.count, second.count));
            const size_t equal = count_equal(first.places, second.places, count);
            point.first += equal;
            point.second += equal;
            if (equal < count)
                return;
        }
    }

    // Goes from where they differ to where they can agree again. At least one of the
    // positions grows.
    Relation go_on(Point &point)
    {
        Progress::check(progress_);
        const Point end{first_.size(), second_.size()};
        if (point.first >= end.first || point.second >= end.second)
        {
            point = end;
            return Relation::added;
        }
        if (const auto next = skip_handler(first_, point.first))
        {
            point.first = *next;
            return Relation::interrupted;
        }
        if (const auto next = skip_handler(second_, point.second))
        {
            point.second = *next;
            return Relation::interrupted;
        }
        const auto numbers = find_invocations(point);
        if (numbers && agree(numbers->first, numbers->second, point))
            return Relation::added;
        if (numbers && numbers->first)
        {
            // Whatever happened, both came back from there.
            const auto after = first_.resume(first_.calls()->get(numbers->first)),
                       other = second_.resume(second_.calls()->get(numbers->second));
            if (after && other && *after > point.first && *other > point.second)
            {
                point = {*after, *other};
                return Relation::unmatched;
            }
        }
        // Without what is known about calls.
        if ((!numbers || numbers->first) && agree(0, 0, point))
            return Relation::added;
        point = find_gaps(point).value_or(end);
        return Relation::unmatched;
    }

    // Goes to where two invocations run the same again.
    bool agree(uint64_t number, uint64_t other, Point &point)
    {
        OwnPath first(first_, number, point.first), second(second_, other, point.second);
        std::optional<Point> next = compare(first, second);
        if (!next)
            next = search(first, second);
        if (!next || (next->first <= point.first && next->second <= point.second))
            return false;
        point = *next;
        return true;
    }

    // Where both go on after instructions were left out, if possible in the same way.
    // The gaps of a recording concern all its threads, so that a thread can have more of
    // them on one side.
    std::optional<Point> find_gaps(const Point &point)
    {
        const auto list = [](Thread &thread, uint64_t position)
        {
            // MSVC does not find it outside of this function.
            constexpr size_t most = 32;
            std::vector<uint64_t> gaps;
            for (auto gap = thread.next_gap(position); gap && gaps.size() < most;
                 gap = thread.next_gap(*gap + 1))
                gaps.push_back(*gap);
            return gaps;
        };
        const std::vector<uint64_t> gaps = list(first_, point.first),
                                    others = list(second_, point.second);
        std::optional<Point> best, any;
        for (size_t sum = 0; sum + 1 < gaps.size() + others.size() && !best; ++sum)
            for (size_t at = 0; at <= sum && !best; ++at)
            {
                if (at >= gaps.size() || sum - at >= others.size())
                    continue;
                const Point next{gaps[at], others[sum - at]};
                if (next.first == point.first && next.second == point.second)
                    continue;
                if (!any)
                    any = next;
                const StrandReader::Block one = first_.reader().read(next.first),
                                          other = second_.reader().read(next.second);
                const size_t count = size_t(std::min({one.count, other.count, uint64_t(8)}));
                if (count_equal(one.places, other.places, count) == count)
                    best = next;
            }
        return best ? best : any;
    }

    // Where a thread goes on after an interruption that begins at the position.
    static std::optional<uint64_t> skip_handler(Thread &thread, uint64_t position)
    {
        const uint64_t number = thread.number_at(position);
        if (!number)
            return std::nullopt;
        const Invocation invocation = thread.calls()->get(number);
        if (invocation.kind != Invocation::Kind::handler ||
            invocation.first != thread.event_at(position))
            return std::nullopt;
        const std::optional<uint64_t> next = thread.resume(invocation);
        return next && *next > position ? next : std::nullopt;
    }

    // Tells when an invocation began: at a position, or before the strand.
    static std::optional<std::pair<bool, uint64_t>> begin_of(const Thread &thread,
                                                             const Invocation &invocation)
    {
        if (const auto position = thread.position_of(invocation.first))
            return std::pair(true, *position);
        const std::vector<uint64_t> &outer = thread.outer();
        const auto found = std::find(outer.begin(), outer.end(), invocation.number);
        if (found == outer.end())
            return std::nullopt;
        return std::pair(false, uint64_t(found - outer.begin()));
    }

    // The innermost invocations of both sides that began at corresponding instructions.
    // They are zero when nothing tells about calls.
    std::optional<std::pair<uint64_t, uint64_t>> find_invocations(const Point &point)
    {
        // Deeper ones are not worth the time.
        constexpr size_t most = 4096;
        uint64_t number = first_.number_at(point.first), other = second_.number_at(point.second);
        if (!number || !other)
            return std::pair(uint64_t(0), uint64_t(0));
        std::map<std::pair<bool, uint64_t>, uint64_t> others;
        for (size_t count = 0; number && count < most; ++count)
        {
            const Invocation invocation = first_.calls()->get(number);
            auto begin = begin_of(first_, invocation);
            // The strands correspond, whatever they begin with.
            if (begin && begin->first && begin->second)
            {
                const auto position = find_counterpart(pair_.regions, 0, begin->second);
                begin = position ? std::optional(std::pair(true, *position)) : std::nullopt;
            }
            while (begin && other && others.size() < most && !others.count(*begin))
            {
                const Invocation next = second_.calls()->get(other);
                if (const auto key = begin_of(second_, next))
                    others.emplace(*key, other);
                other = next.parent;
            }
            if (begin)
                if (const auto found = others.find(*begin); found != others.end())
                    return std::pair(number, found->second);
            number = invocation.parent;
        }
        // Nobody knows where they began, as after a part that is not recorded. Then these
        // are those in which both were at last.
        const auto innermost = [](Thread &thread, uint64_t position)
        {
            const Invocation invocation = thread.calls()->get(thread.number_at(position));
            return invocation.kind != Invocation::Kind::start &&
                           invocation.first == thread.event_at(position)
                       ? invocation.parent
                       : invocation.number;
        };
        number = innermost(first_, point.first);
        other = innermost(second_, point.second);
        return number && other ? std::optional(std::pair(number, other)) : std::nullopt;
    }

    // How many equal instructions show that both agree again, when so many were left out.
    static size_t needed(size_t edits) { return std::min<size_t>(16, 4 + edits / 2); }

    static uint64_t position_of(OwnPath &path, size_t index)
    {
        const Step *const step = path.at(index);
        return step ? step->position : path.end()->position;
    }
    // Whether both have ended in the same way.
    static bool is_end(OwnPath &first, size_t at, OwnPath &second, size_t other)
    {
        return !first.at(at) && !second.at(other) && first.end() && second.end() &&
               first.end()->has_more == second.end()->has_more;
    }

    // Finds the fewest instructions that can be left out until both agree. This is the
    // greedy algorithm of Myers, which looks at the diagonals of the edit graph.
    std::optional<Point> compare(OwnPath &first, OwnPath &second)
    {
        const int64_t most = work_ ? int64_t(limits_.edits) : 32;
        reached_.assign(size_t(2 * most + 3), -1);
        const auto reached = [&](int64_t diagonal) -> int64_t &
        { return reached_[size_t(diagonal + most + 1)]; };
        for (int64_t edits = 0; edits <= most; ++edits)
        {
            Progress::check(progress_);
            std::optional<std::pair<size_t, size_t>> best;
            bool has_more = false;
            for (int64_t diagonal = -edits; diagonal <= edits; diagonal += 2)
            {
                int64_t at = edits ? -1 : 0;
                if (edits && diagonal < edits)
                    if (const int64_t from = reached(diagonal + 1);
                        from >= 0 && second.at(size_t(from - diagonal - 1)))
                        at = from;
                if (edits && diagonal > -edits)
                    if (const int64_t from = reached(diagonal - 1);
                        from >= 0 && first.at(size_t(from)))
                        at = std::max(at, from + 1);
                reached(diagonal) = at;
                if (at < 0)
                    continue;
                has_more = true;
                size_t begin = size_t(at), other = size_t(at - diagonal), equal = 0;
                while (is_same(first.at(begin + equal), second.at(other + equal)))
                    ++equal;
                spend(equal + 1);
                reached(diagonal) = at + int64_t(equal);
                if (equal < needed(size_t(edits)) &&
                    !is_end(first, begin + equal, second, other + equal))
                    continue;
                if (!best || begin + other < best->first + best->second)
                    best = {begin, other};
            }
            if (best)
                return Point{position_of(first, best->first), position_of(second, best->second)};
            if (!has_more)
                break;
        }
        return std::nullopt;
    }

    // Finds the next time that one of them runs what the other one does now.
    std::optional<Point> search(OwnPath &first, OwnPath &second)
    {
        const auto fits = [](OwnPath &path, size_t at, OwnPath &other)
        {
            for (size_t equal = 0; equal < needed(~size_t(0) / 2); ++equal)
                if (!is_same(path.at(at + equal), other.at(equal)))
                    return is_end(path, at + equal, other, equal);
            return true;
        };
        for (size_t at = 1; at < limits_.reach && work_; ++at)
        {
            const bool has_first = first.at(at - 1), has_second = second.at(at - 1);
            if (!has_first && !has_second)
                break;
            if (has_first && fits(first, at, second))
                return Point{position_of(first, at), position_of(second, 0)};
            if (has_second && fits(second, at, first))
                return Point{position_of(first, 0), position_of(second, at)};
            spend(2);
            if (!(at % 4096))
                Progress::check(progress_);
        }
        return std::nullopt;
    }

    void spend(uint64_t work)
    {
        work_ -= std::min(work_, work);
        pair_.is_limited |= !work_;
    }

    AlignedPair &pair_;
    const AlignmentLimits &limits_;
    Progress *const progress_;
    Thread first_, second_;
    uint64_t work_;
    std::vector<int64_t> reached_;
};
} // namespace

const char *name_of(AlignedRegion::Kind kind)
{
    constexpr const char *names[] = {"same", "added", "changed", "interrupted", "unmatched"};
    return names[size_t(kind)];
}

uint64_t AlignedPair::same() const
{
    uint64_t count = 0;
    for (const AlignedRegion &region : regions)
        if (region.kind == Relation::same)
            count += region.parts[0].size();
    return count;
}

std::vector<AlignedRegion>::const_iterator AlignedPair::divergence() const
{
    return std::find_if(
        regions.begin(), regions.end(), [](const AlignedRegion &region)
        { return region.kind != Relation::same && region.kind != Relation::interrupted; });
}

std::optional<uint64_t> AlignedPair::find_other(size_t side, uint64_t position) const
{
    return find_counterpart(regions, side, position);
}

Alignment align(const CommonPlaces &places, const std::array<ComparedPart, 2> &sides,
                const AlignmentLimits &limits, Progress *progress)
{
    Alignment result;
    std::array<std::vector<Strand>, 2> strands;
    std::array<const Invocations *, 2> calls = {};
    bool is_machine = true;
    for (size_t side = 0; side < 2; ++side)
    {
        const Store &store = places.store(sides[side].recording);
        strands[side] = find_strands(store, sides[side].recording, sides[side].filter, progress);
        is_machine &= store.recording().config().has(rxt::Capability::domains);
        if (store.recording().config().has(rxt::Capability::transitions))
            calls[side] = &store.invocations(progress);
    }
    // Without the calls of both sides, those of one do not help.
    if (!calls[0] || !calls[1])
        calls = {};
    const bool is_chosen = strands[0].size() == 1 && strands[1].size() == 1;
    std::vector<uint32_t> starts;
    for (const Strand &strand : strands[1])
        starts.push_back(*StrandReader(places, strand).read(0).places);
    std::vector<bool> is_paired(strands[1].size());
    for (Strand &strand : strands[0])
    {
        const uint32_t start = *StrandReader(places, strand).read(0).places;
        size_t other = 0;
        while (other < strands[1].size() &&
               (is_paired[other] ||
                !(is_chosen || (is_machine ? strand.context == strands[1][other].context
                                           : start == starts[other]))))
            ++other;
        if (other == strands[1].size())
        {
            result.unpaired[0].push_back(std::move(strand));
            continue;
        }
        is_paired[other] = true;
        AlignedPair &pair = result.pairs.emplace_back();
        pair.strands = {std::move(strand), std::move(strands[1][other])};
    }
    for (size_t other = 0; other < is_paired.size(); ++other)
        if (!is_paired[other])
            result.unpaired[1].push_back(std::move(strands[1][other]));
    if (progress)
    {
        uint64_t total = 0;
        for (const AlignedPair &pair : result.pairs)
            total += pair.strands[0].size() + pair.strands[1].size();
        progress->start(total);
    }
    for_each_parallel(result.pairs.size(), [&](size_t number)
                      { Aligner(places, result.pairs[number], calls, limits, progress).run(); });
    return result;
}
} // namespace chernobog::trace
