#include "translations.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Physical pages that a change can have before it counts as a large one.
constexpr uint64_t most_listed = 256;
// The numbers of pages have so many bits.
constexpr uint64_t largest_number = ~uint64_t(0) >> rxt::page_bits;

// The table on which pages of a kind depend.
uint64_t table_of(const std::optional<rxt::Tables> &tables, rxt::Reach reach)
{
    switch (reach)
    {
    case rxt::Reach::root:
        // No tables have such a root.
        return tables ? tables->root : ~uint64_t(0);
    case rxt::Reach::upper:
        return tables ? tables->upper : 0;
    case rxt::Reach::everywhere:
        break;
    }
    return 0;
}

bool is_clear(const rxt::Event &event)
{
    return event.code == rxt::EventCode::window || event.code == rxt::EventCode::gap ||
           (event.code == rxt::EventCode::memory_unknown && event.length == ~uint64_t(0));
}

template <typename Item> void append(std::vector<Item> &list, const std::vector<Item> &more)
{
    list.insert(list.end(), more.begin(), more.end());
}
} // namespace

Translations::Translations(const Store &store, Progress *progress)
{
    lanes_.resize(store.recording().lanes().size());
    if (!store.recording().config().has(rxt::Capability::translations))
        return;
    const History &history = store.history(progress);
    std::vector<Facts> facts(store.segments().size());
    if (progress)
        progress->start(facts.size());
    for_each_parallel(facts.size(),
                      [&](size_t segment)
                      {
                          Progress::step(progress, 1);
                          facts[segment] = read(store, history, segment);
                      });
    for (size_t lane = 0; lane < lanes_.size(); ++lane)
    {
        Facts &all = lanes_[lane];
        for (const uint32_t segment : store.lane(lane).segments)
        {
            append(all.entries, facts[segment].entries);
            append(all.clears, facts[segment].clears);
            append(all.stored, facts[segment].stored);
            append(all.widely_stored, facts[segment].widely_stored);
        }
        finish(all);
    }
}

Translations::Facts Translations::read(const Store &store, const History &history, size_t segment)
{
    const Store::Segment &place = store.segments()[segment];
    const rxt::Chunk chunk = store.chunk(segment);
    const std::vector<rxt::Event> &events = chunk.events();
    Setting setting = history.start(segment);
    Facts facts;
    for (size_t at = 0; at < events.size(); ++at)
    {
        const rxt::Event &event = events[at];
        history.apply(place.lane, event, setting);
        const Time time = time_at(place.chunk, at);
        if (is_clear(event))
            facts.clears.push_back(time);
        else if (uint16_t(event.code) == rxt::system_code::page)
        {
            const auto page = std::get<rxt::PageEvent>(*rxt::decode_system_event(event));
            facts.entries.push_back({page.number, page.reach,
                                     table_of(history.tables(setting), page.reach), time,
                                     page.place});
        }
        else if (uint16_t(event.code) == rxt::system_code::stored)
        {
            const auto store_event = std::get<rxt::StoreEvent>(*rxt::decode_system_event(event));
            if (!store_event.length)
                continue;
            const uint64_t first = store_event.address >> rxt::page_bits;
            const uint64_t last =
                store_event.length - 1 > ~store_event.address
                    ? largest_number
                    : (store_event.address + (store_event.length - 1)) >> rxt::page_bits;
            if (last - first >= most_listed)
            {
                if (facts.widely_stored.empty())
                    facts.widely_stored.push_back(place.chunk);
                continue;
            }
            for (uint64_t frame = first; frame <= last; ++frame)
                facts.stored.push_back({frame, place.chunk});
        }
    }
    return facts;
}

bool Translations::is_before(const Entry &first, const Entry &second)
{
    return std::tie(first.number, first.reach, first.table, first.time) <
           std::tie(second.number, second.reach, second.table, second.time);
}

bool Translations::is_before(const Use &first, const Use &second)
{
    return std::tie(first.frame, first.begin, first.number) <
           std::tie(second.frame, second.begin, second.number);
}

bool Translations::is_before(const Stored &first, const Stored &second)
{
    return std::tie(first.frame, first.chunk) < std::tie(second.frame, second.chunk);
}

void Translations::finish(Facts &facts)
{
    const auto order = [](const auto &first, const auto &second)
    { return is_before(first, second); };
    std::vector<Entry> &entries = facts.entries;
    std::sort(entries.begin(), entries.end(), order);
    for (size_t at = 0; at < entries.size(); ++at)
    {
        const Entry &entry = entries[at];
        if (!entry.place || entry.place->is_device || entry.number > largest_number)
            continue;
        Use use{entry.place->frame & largest_number, entry.number, entry.time, ~uint64_t(0)};
        const auto clear = std::upper_bound(facts.clears.begin(), facts.clears.end(), entry.time);
        if (clear != facts.clears.end())
            use.end = *clear;
        if (at + 1 < entries.size())
        {
            const Entry &next = entries[at + 1];
            if (std::tie(next.number, next.reach, next.table) ==
                std::tie(entry.number, entry.reach, entry.table))
                use.end = std::min(use.end, next.time);
        }
        facts.uses.push_back(use);
    }
    std::sort(facts.uses.begin(), facts.uses.end(), order);
    std::sort(facts.stored.begin(), facts.stored.end(), order);
    const auto is_same = [](const Stored &first, const Stored &second)
    { return first.frame == second.frame && first.chunk == second.chunk; };
    facts.stored.erase(std::unique(facts.stored.begin(), facts.stored.end(), is_same),
                       facts.stored.end());
}

std::optional<rxt::Place> Translations::find(uint32_t lane,
                                             const std::optional<rxt::Tables> &tables,
                                             uint64_t number, Time time) const
{
    const Facts &facts = lanes_[lane];
    for (const rxt::Reach reach : {rxt::Reach::root, rxt::Reach::upper, rxt::Reach::everywhere})
    {
        Entry wanted;
        wanted.number = number;
        wanted.reach = reach;
        wanted.table = table_of(tables, reach);
        wanted.time = time;
        const auto after = std::lower_bound(facts.entries.begin(), facts.entries.end(), wanted,
                                            [](const Entry &first, const Entry &second)
                                            { return is_before(first, second); });
        if (after == facts.entries.begin())
            continue;
        const Entry &entry = *(after - 1);
        if (entry.number != number || entry.reach != reach || entry.table != wanted.table ||
            !entry.place)
            continue;
        const auto clear = std::upper_bound(facts.clears.begin(), facts.clears.end(), entry.time);
        if (clear == facts.clears.end() || *clear >= time)
            return entry.place;
    }
    return std::nullopt;
}

Translations::Uses Translations::uses(uint32_t lane, uint64_t frame) const
{
    const std::vector<Use> &all = lanes_[lane].uses;
    const auto first =
        std::lower_bound(all.begin(), all.end(), frame,
                         [](const Use &use, uint64_t wanted) { return use.frame < wanted; });
    const auto last = std::upper_bound(first, all.end(), frame, [](uint64_t wanted, const Use &use)
                                       { return wanted < use.frame; });
    return {all.data() + (first - all.begin()), all.data() + (last - all.begin())};
}

bool Translations::has_store(uint32_t lane, uint64_t frame, uint32_t chunk) const
{
    const Facts &facts = lanes_[lane];
    return std::binary_search(facts.stored.begin(), facts.stored.end(), Stored{frame, chunk},
                              [](const Stored &first, const Stored &second)
                              { return is_before(first, second); }) ||
           std::binary_search(facts.widely_stored.begin(), facts.widely_stored.end(), chunk);
}
} // namespace chernobog::trace
