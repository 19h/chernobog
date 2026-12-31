#include "invocations.hpp"
#include "call_walk.hpp"
#include "query.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::trace
{
struct Invocations::Segment : CallWalk::Saved
{
    explicit Segment(CallWalk::Saved &&saved) : CallWalk::Saved(std::move(saved)) {}
};

// The invocations that began in a chunk, and which one contexts were in.
struct Invocations::Expansion
{
    std::vector<Invocation> invocations;
    // In ascending order of contexts and positions. The last one at a position
    // counts.
    std::vector<CallWalk::Change> changes;
};

namespace
{
// Chunks that are read before the walk goes on with them.
constexpr size_t batch = 48;
} // namespace

const char *name_of(Invocation::Kind kind)
{
    constexpr const char *names[] = {"start", "call", "system", "handler"};
    return names[size_t(kind)];
}

const char *name_of(Invocation::End end)
{
    constexpr const char *names[] = {"returned", "left", "left-out", "ended", "unfinished"};
    return names[size_t(end)];
}

const char *describe(Invocation::Doubt doubt)
{
    constexpr const char *reasons[] = {
        "", "execution came back with a jump", "execution came back with another stack pointer",
        "another call of the same place had not returned either",
        "the CPU can have run another thread of the system in between"};
    return reasons[size_t(doubt)];
}

size_t CallCounter::Hash::operator()(const Key &key) const
{
    const auto &[space, origin, site, target, reached] = key;
    uint64_t hash = site * 0x9e3779b97f4a7c15u;
    for (const uint64_t part : {origin.value_or(1), target.value_or(1), reached.value_or(1),
                                uint64_t(space.value_or(~uint32_t(0)))})
        hash = (hash ^ hash >> 32 ^ part) * 0xd6e8feb86659fd93u;
    return size_t(hash ^ hash >> 32);
}

void CallCounter::add(const Invocation &call)
{
    CallEdge &edge = edges_[{call.space, call.origin, *call.site, call.target, call.reached}];
    edge.first = edge.count++ ? std::min(edge.first, *call.caller) : *call.caller;
    edge.last = std::max(edge.last, *call.caller);
    edge.is_indirect |= call.is_indirect;
}

std::vector<CallEdge> CallCounter::take()
{
    std::vector<CallEdge> edges;
    edges.reserve(edges_.size());
    for (auto &[key, edge] : edges_)
    {
        std::tie(edge.space, edge.origin, edge.site, edge.target, edge.reached) = key;
        edges.push_back(edge);
    }
    edges_.clear();
    const auto key_of = [](const CallEdge &edge)
    { return std::tie(edge.space, edge.origin, edge.site, edge.target, edge.reached); };
    std::sort(edges.begin(), edges.end(), [&](const CallEdge &one, const CallEdge &other)
              { return key_of(one) < key_of(other); });
    return edges;
}

Invocations::Invocations(const Store &store, Progress *progress)
    : store_(store), scanner_(std::make_unique<CallScanner>(store, progress))
{
    const std::vector<Store::Segment> &segments = store.segments();
    std::vector<size_t> remaining(store.recording().lanes().size());
    for (const Store::Segment &segment : segments)
        ++remaining[segment.lane];
    if (progress)
        progress->start(segments.size());
    CallWalk walk(*scanner_);
    segments_.reserve(segments.size());
    for (size_t first = 0; first < segments.size(); first += batch)
    {
        std::vector<CallMarks> marks(std::min(batch, segments.size() - first));
        for_each_parallel(marks.size(),
                          [&](size_t number)
                          {
                              Progress::step(progress, 1);
                              marks[number] = scanner_->scan(first + number);
                          });
        for (size_t number = 0; number < marks.size(); ++number)
        {
            const uint32_t lane = segments[first + number].lane;
            walk.walk(first + number, marks[number]);
            marks[number] = {};
            segments_.emplace_back(walk.take_saved());
            if (!--remaining[lane])
                walk.finish_lane(lane);
        }
    }
    size_ = walk.size();
    edges_ = walk.take_edges();
    kept_ = walk.take_kept();
    std::sort(kept_.begin(), kept_.end(), [](const Invocation &one, const Invocation &other)
              { return one.number < other.number; });
    kept_.shrink_to_fit();
    for (size_t at = 0; at < kept_.size(); ++at)
    {
        if (!kept_[at].parent)
            without_caller_.push_back(uint32_t(at));
        by_last_.push_back(uint32_t(at));
    }
    std::stable_sort(by_last_.begin(), by_last_.end(), [this](uint32_t one, uint32_t other)
                     { return kept_[one].last.value_or(0) < kept_[other].last.value_or(0); });
}

Invocations::~Invocations() = default;

const Invocation *Invocations::find_kept(uint64_t number) const
{
    const auto found = std::lower_bound(kept_.begin(), kept_.end(), number,
                                        [](const Invocation &entry, uint64_t wanted)
                                        { return entry.number < wanted; });
    return found != kept_.end() && found->number == number ? &*found : nullptr;
}

size_t Invocations::segment_with(uint64_t number) const
{
    if (!number || number > size_)
        throw std::invalid_argument("there is no invocation " + std::to_string(number));
    const auto after = std::lower_bound(segments_.begin(), segments_.end(), number,
                                        [](const Segment &segment, uint64_t wanted)
                                        { return segment.base + segment.count < wanted; });
    return size_t(after - segments_.begin());
}

std::shared_ptr<const Invocations::Expansion> Invocations::expand(size_t segment) const
{
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (auto entry = expansions_.begin(); entry != expansions_.end(); ++entry)
            if (entry->first == segment)
            {
                expansions_.splice(expansions_.begin(), expansions_, entry);
                return entry->second;
            }
    }
    std::shared_ptr<const Expansion> expansion = walk_again(segment);
    const std::lock_guard<std::mutex> lock(mutex_);
    expansions_.emplace_front(segment, expansion);
    if (expansions_.size() > most_expansions)
        expansions_.pop_back();
    return expansion;
}

std::shared_ptr<const Invocations::Expansion> Invocations::walk_again(size_t segment) const
{
    const Segment &saved = segments_[segment];
    CallWalk walk(*scanner_, saved, *this);
    walk.walk(segment, scanner_->scan(segment));
    const auto expansion = std::make_shared<Expansion>();
    expansion->invocations = walk.take_invocations();
    expansion->changes = walk.take_changes();
    std::stable_sort(
        expansion->changes.begin(), expansion->changes.end(),
        [](const CallWalk::Change &one, const CallWalk::Change &other)
        { return std::tie(one.context, one.position) < std::tie(other.context, other.position); });
    if (expansion->invocations.size() != saved.count)
        throw std::logic_error("invocations of a chunk were not found again");
    for (auto kept = std::lower_bound(kept_.begin(), kept_.end(), saved.base + 1,
                                      [](const Invocation &entry, uint64_t wanted)
                                      { return entry.number < wanted; });
         kept != kept_.end() && kept->number <= saved.base + saved.count; ++kept)
        expansion->invocations[size_t(kept->number - saved.base - 1)] = *kept;
    return expansion;
}

std::vector<CallEdge> Invocations::edges(const Filter &filter, Progress *progress) const
{
    const bool has_choice = filter.lane || filter.context || filter.window;
    if (!has_choice && !filter.begin && filter.end >= store_.events())
        return edges_;
    std::mutex mutex;
    CallCounter counter;
    visit(
        filter,
        [&](const std::vector<const Invocation *> &calls)
        {
            const std::lock_guard<std::mutex> lock(mutex);
            for (const Invocation *call : calls)
                if (call->kind == Invocation::Kind::call)
                    counter.add(*call);
        },
        progress);
    return counter.take();
}

void Invocations::visit(const Filter &filter,
                        const std::function<void(const std::vector<const Invocation *> &)> &take,
                        Progress *progress) const
{
    const std::vector<Store::Segment> &segments = store_.segments();
    std::vector<size_t> wanted;
    for (size_t number = 0; number < segments.size(); ++number)
    {
        const Store::Segment &segment = segments[number];
        if (segment.first < filter.end && segment.end() > filter.begin && segments_[number].count &&
            (!filter.lane || segment.lane == *filter.lane))
            wanted.push_back(number);
    }
    if (progress)
        progress->start(wanted.size());
    for_each_parallel(wanted.size(),
                      [&](size_t at)
                      {
                          Progress::step(progress, 1);
                          const Store::Segment &segment = segments[wanted[at]];
                          const std::shared_ptr<const Section> section =
                              filter.window ? store_.section(wanted[at]) : nullptr;
                          const std::shared_ptr<const Expansion> expansion =
                              wanted.size() > most_expansions ? walk_again(wanted[at])
                                                              : expand(wanted[at]);
                          const auto window_at = [&](uint64_t event)
                          {
                              // The first instruction of a handler can be in the next chunk.
                              return event < segment.end()
                                         ? section->span_at(uint32_t(event - segment.first)).window
                                         : store_.execution(event).window;
                          };
                          const auto is_wanted = [&](const Invocation &invocation)
                          {
                              const std::optional<uint64_t> &event =
                                  invocation.kind == Invocation::Kind::call ? invocation.caller
                                                                            : invocation.first;
                              return event && *event >= filter.begin && *event < filter.end &&
                                     (!filter.context || invocation.context == *filter.context) &&
                                     (!section || window_at(*event) == *filter.window);
                          };
                          std::vector<const Invocation *> found;
                          for (const Invocation &invocation : expansion->invocations)
                              if (is_wanted(invocation))
                                  found.push_back(&invocation);
                          if (!found.empty())
                              take(found);
                      });
}

Invocation Invocations::get(uint64_t number) const
{
    const size_t segment = segment_with(number);
    if (const Invocation *kept = find_kept(number))
        return *kept;
    return expand(segment)->invocations[size_t(number - segments_[segment].base - 1)];
}

Invocations::Stretch Invocations::stretch(uint64_t event) const
{
    const size_t segment = store_.segment_of(event);
    const uint64_t first = store_.segments()[segment].first;
    const uint32_t position = uint32_t(event - first);
    const uint64_t context = store_.section(segment)->span_at(position).context;
    const std::shared_ptr<const Expansion> expansion = expand(segment);
    const std::vector<CallWalk::Change> &changes = expansion->changes;
    const auto after =
        std::upper_bound(changes.begin(), changes.end(), std::pair(context, position),
                         [](const auto &wanted, const CallWalk::Change &change)
                         { return wanted < std::pair(change.context, change.position); });
    Stretch stretch;
    if (after != changes.begin() && std::prev(after)->context == context)
        stretch.number = std::prev(after)->number;
    stretch.end = after != changes.end() && after->context == context
                      ? first + after->position
                      : store_.segments()[segment].end();
    return stretch;
}

std::optional<uint64_t> Invocations::begun_by(uint64_t event) const
{
    const std::shared_ptr<const Expansion> expansion = expand(store_.segment_of(event));
    for (const Invocation &invocation : expansion->invocations)
        if (invocation.kind == Invocation::Kind::call && invocation.caller == event)
            return invocation.number;
    return std::nullopt;
}

std::optional<uint64_t> Invocations::ended_by(uint64_t event) const
{
    const auto is_ended = [event](const Invocation &invocation)
    { return invocation.end == Invocation::End::returned && invocation.last == event; };
    const auto kept =
        std::lower_bound(by_last_.begin(), by_last_.end(), event, [&](uint32_t at, uint64_t wanted)
                         { return kept_[at].last.value_or(0) < wanted; });
    for (auto at = kept; at != by_last_.end() && kept_[*at].last.value_or(0) == event; ++at)
        if (is_ended(kept_[*at]))
            return kept_[*at].number;
    const std::shared_ptr<const Expansion> expansion = expand(store_.segment_of(event));
    const auto found =
        std::find_if(expansion->invocations.begin(), expansion->invocations.end(), is_ended);
    return found == expansion->invocations.end() ? std::nullopt
                                                 : std::optional<uint64_t>(found->number);
}

std::optional<uint64_t> Invocations::came_back_at(const Invocation &invocation) const
{
    if (invocation.next || invocation.end != Invocation::End::returned)
        return invocation.next;
    Filter filter;
    filter.lane = invocation.lane;
    filter.context = invocation.context;
    const Query query(store_, filter);
    std::optional<uint64_t> last = invocation.first ? invocation.last : invocation.caller;
    // Of a start, the first handler tells it.
    std::optional<uint64_t> address = invocation.return_address;
    while (last)
    {
        // The handler that ran before the thread could go on.
        const std::optional<uint64_t> inside = query.next(*last + 1);
        std::optional<Invocation> handler;
        for (uint64_t number = inside ? at(*inside) : 0; number; number = handler->parent)
        {
            handler = get(number);
            if (handler->kind == Invocation::Kind::handler && handler->caller == last)
                break;
        }
        if (!handler || handler->kind != Invocation::Kind::handler || handler->caller != last ||
            handler->end != Invocation::End::returned ||
            (address && handler->return_address != address))
            return std::nullopt;
        address = handler->return_address;
        if (handler->next)
            return store_.execution(*handler->next).form->address == address ? handler->next
                                                                             : std::nullopt;
        last = handler->last;
    }
    return std::nullopt;
}

std::vector<Invocation> Invocations::called_by(uint64_t number, uint64_t skip, size_t limit,
                                               Progress *progress) const
{
    std::vector<Invocation> result;
    const Invocation caller = get(number);
    const uint64_t end = std::min(caller.calls, skip + std::min<uint64_t>(limit, caller.calls));
    const bool is_kept = find_kept(number);
    uint64_t at = 0;
    for (size_t segment = segment_with(number); at < end; ++segment)
    {
        Progress::check(progress);
        const Segment &saved = segments_[segment];
        uint64_t count = caller.calls;
        if (is_kept)
        {
            const auto found =
                std::lower_bound(saved.calls.begin(), saved.calls.end(), number,
                                 [](const std::pair<uint64_t, uint32_t> &entry, uint64_t wanted)
                                 { return entry.first < wanted; });
            count = found != saved.calls.end() && found->first == number ? found->second : 0;
        }
        if (at + count <= skip)
        {
            at += count;
            continue;
        }
        const std::shared_ptr<const Expansion> expansion = expand(segment);
        for (const Invocation &invocation : expansion->invocations)
            if (invocation.parent == number)
            {
                if (at >= skip && at < end)
                    result.push_back(invocation);
                ++at;
            }
    }
    return result;
}

std::vector<Invocation> Invocations::without_caller(std::optional<uint32_t> lane,
                                                    std::optional<uint64_t> context) const
{
    std::vector<Invocation> result;
    for (const uint32_t position : without_caller_)
        if (const Invocation &invocation = kept_[position];
            (!lane || invocation.lane == *lane) && (!context || invocation.context == *context))
            result.push_back(invocation);
    return result;
}
} // namespace chernobog::trace
