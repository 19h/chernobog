#include "note_sites.hpp"
#include "value_mapper.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
ValuePlace next_place()
{
    ValuePlace place;
    place.kind = ValuePlace::Kind::next;
    return place;
}

// Joins ranges that touch each other.
std::vector<AddressRange> join_ranges(std::vector<AddressRange> ranges)
{
    std::sort(ranges.begin(), ranges.end(), [](const AddressRange &left, const AddressRange &right)
              { return left.first < right.first; });
    std::vector<AddressRange> joined;
    for (const AddressRange &range : ranges)
        if (!joined.empty() && range.first <= joined.back().last + 1)
            joined.back().last = std::max(joined.back().last, range.last);
        else
            joined.push_back(range);
    return joined;
}
} // namespace

std::map<uint64_t, DatabaseCode> read_code(const FunctionText &text, DatabaseReader &database)
{
    std::map<uint64_t, DatabaseCode> code;
    const auto read = [&](uint64_t address)
    {
        if (!code.count(address))
            code.emplace(address, database.read(address, longest_instruction));
    };
    for (const Site &site : text.sites)
    {
        read(site.address);
        for (const Site::Way &way : site.ways)
            read(way.jump);
    }
    return code;
}

SiteProbes::SiteProbes(const NoteOrder &order, const LoadedRecording &recording)
    : order_(order), recording_(recording), obstacles_(order.text->sites.size())
{
    const std::vector<Site> &sites = order.text->sites;
    for (size_t number = 0; number < sites.size(); ++number)
    {
        if (order.mode == NoteMode::minimal ||
            (sites[number].is_detail && order.mode != NoteMode::detailed))
            continue;
        const size_t begin = probes_.size();
        add(number, sites[number]);
        if (probes_.size() > begin)
            groups_.push_back({number, begin, probes_.size()});
    }
    // Each group gets its own number.
    for (size_t group = 0; group < groups_.size(); ++group)
        for (size_t probe = groups_[group].begin; probe < groups_[group].end; ++probe)
            probes_[probe].group = uint32_t(group);
}

void SiteProbes::add(size_t number, const Site &site)
{
    if (site.kind == Site::Kind::value)
        add_place(number, site);
    else if (site.kind == Site::Kind::call)
    {
        // Other calls only need to be counted.
        if (site.is_indirect || order_.mode == NoteMode::historical)
            add_probe(number, site.address, next_place());
    }
    else
        for (size_t way = 0; way < site.ways.size(); ++way)
        {
            const uint64_t jump = site.ways[way].jump;
            const auto same = [&](const Site::Way &other) { return other.jump == jump; };
            if (std::none_of(site.ways.begin(), site.ways.begin() + ptrdiff_t(way), same))
                add_probe(number, jump, next_place());
        }
}

void SiteProbes::add_place(size_t number, const Site &site)
{
    try
    {
        add_probe(number, site.address,
                  parse_place(recording_.store().recording().config().architecture, site.place));
    }
    catch (const UnavailableError &error)
    {
        obstacles_[number] = error.what();
    }
    catch (const std::invalid_argument &error)
    {
        obstacles_[number] = error.what();
    }
}

void SiteProbes::add_probe(size_t number, uint64_t address, ValuePlace place)
{
    std::string &obstacle = obstacles_[number];
    obstacle = find_obstacle(recording_.store().recording().config(), place);
    const std::optional<Filter> where = recording_.mapping.filter(address, address);
    if (obstacle.empty() && !where)
        obstacle = "the program does not have this address";
    if (!obstacle.empty())
        return;
    Probe &probe = probes_.emplace_back();
    probe.address = where->addresses.front().first;
    probe.place = std::move(place);
    const auto code = order_.code.find(address);
    if (code != order_.code.end())
        probe.code = code->second;
}

std::vector<CoveredCode> find_coverage(const FunctionText &text, const LoadedRecording &recording,
                                       const FilterOrder &filter, Progress *progress)
{
    FilterOrder order = filter;
    order.addresses = {{text.address, text.address}};
    for (const FunctionText::Line &line : text.lines)
        order.addresses.insert(order.addresses.end(), line.code.begin(), line.code.end());
    for (const Site &site : text.sites)
        if (site.kind == Site::Kind::call)
            order.addresses.push_back({site.address, site.address});
    order.addresses = join_ranges(std::move(order.addresses));
    const Store &store = recording.store();
    CoverageDetails details;
    details.failures = store.recording().config().has(rxt::Capability::outcomes);
    std::vector<CoveredCode> coverage =
        find_code(store, make_filter(order, recording, progress), details, progress);
    for (CoveredCode &code : coverage)
        code.address = recording.mapping.address_of(code.address);
    return coverage;
}

std::optional<bool> find_result(const Site &site, const std::optional<uint64_t> &target)
{
    const auto way = std::find_if(site.ways.begin(), site.ways.end(),
                                  [&](const Site::Way &wanted) { return wanted.target == target; });
    return way == site.ways.end() ? std::nullopt : std::optional(way->is_true);
}
} // namespace chernobog::trace
