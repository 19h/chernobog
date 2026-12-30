#include "notes.hpp"
#include "value_mapper.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// How many of the different values have details.
constexpr size_t detailed_values = 16;
// How far to look back for an execution that tells something. Others are those
// that faulted, or of a part of a condition that does not decide it.
constexpr size_t most_attempts = 16;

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

class FactFinder
{
  public:
    FactFinder(const NoteOrder &order, Progress *progress)
        : order_(order), recording_(*order.recording), store_(recording_.store()),
          progress_(progress), filter_(make_filter(order.filter, recording_, progress)),
          mapper_(recording_, filter_, true, progress)
    {
        facts_.sites.resize(order.text->sites.size());
        make_probes();
    }

    NoteFacts find()
    {
        if (order_.mode == NoteMode::historical)
            look_back();
        else
        {
            find_coverage();
            count();
        }
        return std::move(facts_);
    }

  private:
    // Probes whose values belong together.
    struct Group
    {
        // Position in the text.
        size_t site;
        // Positions of the first probe and behind the last one.
        size_t begin, end;
    };

    bool is_wanted(const Site &site) const
    {
        return order_.mode != NoteMode::minimal &&
               (!site.is_detail || order_.mode == NoteMode::detailed);
    }

    void make_probes()
    {
        const std::vector<Site> &sites = order_.text->sites;
        for (size_t number = 0; number < sites.size(); ++number)
        {
            const Site &site = sites[number];
            if (!is_wanted(site))
                continue;
            const size_t begin = probes_.size();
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
            if (probes_.size() > begin)
                groups_.push_back({number, begin, probes_.size()});
        }
        // Each group gets its own number.
        for (size_t group = 0; group < groups_.size(); ++group)
            for (size_t probe = groups_[group].begin; probe < groups_[group].end; ++probe)
                probes_[probe].group = uint32_t(group);
    }

    void add_place(size_t number, const Site &site)
    {
        try
        {
            add_probe(number, site.address,
                      parse_place(store_.recording().config().architecture, site.place));
        }
        catch (const UnavailableError &error)
        {
            facts_.sites[number].obstacle = error.what();
        }
        catch (const std::invalid_argument &error)
        {
            facts_.sites[number].obstacle = error.what();
        }
    }

    void add_probe(size_t number, uint64_t address, ValuePlace place)
    {
        std::string &obstacle = facts_.sites[number].obstacle;
        obstacle = find_obstacle(store_.recording().config(), place);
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

    void find_coverage()
    {
        const FunctionText &text = *order_.text;
        FilterOrder order = order_.filter;
        order.addresses = {{text.address, text.address}};
        for (const FunctionText::Line &line : text.lines)
            order.addresses.insert(order.addresses.end(), line.code.begin(), line.code.end());
        for (const Site &site : text.sites)
            if (site.kind == Site::Kind::call)
                order.addresses.push_back({site.address, site.address});
        order.addresses = join_ranges(std::move(order.addresses));
        CoverageDetails details;
        details.failures = facts_.has_failures =
            store_.recording().config().has(rxt::Capability::outcomes);
        facts_.coverage =
            find_code(store_, make_filter(order, recording_, progress_), details, progress_);
        for (CoveredCode &code : facts_.coverage)
            code.address = recording_.mapping.address_of(code.address);
    }

    void count()
    {
        if (probes_.empty())
            return;
        const std::vector<ValueStatistics> all =
            count_values(store_, filter_, probes_, groups_.size(), most_noted_values, progress_);
        for (size_t group = 0; group < groups_.size(); ++group)
        {
            const Site &site = order_.text->sites[groups_[group].site];
            SiteFacts &facts = facts_.sites[groups_[group].site];
            facts.statistics = all[group];
            const std::optional<std::vector<ValueCount>> values =
                std::move(facts.statistics.values);
            facts.statistics.values.reset();
            if (site.kind == Site::Kind::branch)
            {
                facts.unclear = facts.statistics.unknown;
                if (values)
                    count_results(site, *values, facts);
                continue;
            }
            if (!values)
                continue;
            facts.distinct = values->size();
            for (size_t at = 0; at < std::min(values->size(), detailed_values); ++at)
            {
                const ValueCount &entry = (*values)[at];
                facts.values.push_back({entry.value, entry.count, entry.first,
                                        mapper_.find(entry.value, entry.first)});
            }
        }
    }

    void count_results(const Site &site, const std::vector<ValueCount> &targets, SiteFacts &facts)
    {
        for (const ValueCount &entry : targets)
        {
            const std::optional<uint64_t> address = mapper_.find(entry.value, entry.first);
            for (const Site::Way &way : site.ways)
                if (way.target == address)
                {
                    (way.is_true ? facts.when_true : facts.when_false) += entry.count;
                    break;
                }
        }
    }

    // What there was last at the event, since its thread or CPU has entered the
    // function.
    void look_back()
    {
        check_event(store_, order_.event);
        const Execution execution = store_.execution(order_.event);
        filter_.lane = execution.lane;
        filter_.context = execution.context;
        FilterOrder start = order_.filter;
        start.addresses = {{order_.text->address, order_.text->address}};
        Filter entries = make_filter(start, recording_, progress_);
        entries.lane = filter_.lane;
        entries.context = filter_.context;
        facts_.entry = Query(store_, entries, progress_).previous(order_.event + 1, progress_);
        if (facts_.entry)
            filter_.begin = std::max(filter_.begin, *facts_.entry);
        if (progress_)
            progress_->start(groups_.size());
        for (const Group &group : groups_)
        {
            look_back(group);
            Progress::step(progress_, 1);
        }
    }

    void look_back(const Group &group)
    {
        const Site &site = order_.text->sites[group.site];
        SiteFacts &facts = facts_.sites[group.site];
        const std::vector<Probe> probes(probes_.begin() + ptrdiff_t(group.begin),
                                        probes_.begin() + ptrdiff_t(group.end));
        const ValueList list =
            list_values_before(store_, filter_, probes, order_.event + 1, most_attempts, progress_);
        for (auto entry = list.values.rbegin(); entry != list.values.rend(); ++entry)
        {
            const bool is_known = entry->state == ValueState::known;
            if (!is_known && entry->state != ValueState::unknown)
                continue;
            std::optional<uint64_t> address;
            if (is_known)
                address = mapper_.find(entry->value, entry->event);
            if (site.kind == Site::Kind::branch)
            {
                // An older result would look like the last one.
                if (!is_known)
                    return;
                const auto way =
                    std::find_if(site.ways.begin(), site.ways.end(),
                                 [&](const Site::Way &wanted) { return wanted.target == address; });
                // It went to the next part of the condition.
                if (way == site.ways.end())
                    continue;
                facts.last_result = way->is_true;
            }
            facts.last = entry->event;
            if (is_known)
                facts.last_value = SeenValue{entry->value, 1, entry->event, address};
            return;
        }
    }

    const NoteOrder &order_;
    const LoadedRecording &recording_;
    const Store &store_;
    Progress *const progress_;
    Filter filter_;
    ValueMapper mapper_;
    std::vector<Probe> probes_;
    std::vector<Group> groups_;
    NoteFacts facts_;
};
} // namespace

NoteOrder make_note_order(NoteMode mode, uint64_t event,
                          std::shared_ptr<const LoadedRecording> recording, FilterOrder filter,
                          std::shared_ptr<const FunctionText> text, DatabaseReader &database)
{
    NoteOrder order;
    order.mode = mode;
    order.event = event;
    order.recording = std::move(recording);
    order.filter = std::move(filter);
    order.filter.is_program = true;
    order.text = std::move(text);
    const auto read = [&](uint64_t address)
    {
        if (!order.code.count(address))
            order.code.emplace(address, database.read(address, longest_instruction));
    };
    for (const Site &site : order.text->sites)
    {
        read(site.address);
        for (const Site::Way &way : site.ways)
            read(way.jump);
    }
    return order;
}

NoteFacts find_facts(const NoteOrder &order, Progress *progress)
{
    return FactFinder(order, progress).find();
}
} // namespace chernobog::trace
