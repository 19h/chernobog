#include "note_differences.hpp"
#include "note_sites.hpp"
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

class FactFinder
{
  public:
    FactFinder(const NoteOrder &order, Progress *progress)
        : order_(order), recording_(*order.recording), store_(recording_.store()),
          progress_(progress), filter_(make_filter(order.filter, recording_, progress)),
          mapper_(recording_, filter_, true, progress), sites_(order, recording_)
    {
        for (const std::string &obstacle : sites_.obstacles())
            facts_.sites.emplace_back().obstacle = obstacle;
    }

    NoteFacts find()
    {
        if (order_.mode == NoteMode::historical)
            look_back();
        else
        {
            facts_.has_failures = store_.recording().config().has(rxt::Capability::outcomes);
            facts_.coverage = find_coverage(*order_.text, recording_, order_.filter, progress_);
            count();
        }
        return std::move(facts_);
    }

  private:
    void count()
    {
        const std::vector<SiteProbes::Group> &groups = sites_.groups();
        if (groups.empty())
            return;
        const std::vector<ValueStatistics> all = count_values(
            store_, filter_, sites_.probes(), groups.size(), most_noted_values, progress_);
        for (size_t group = 0; group < groups.size(); ++group)
        {
            const Site &site = order_.text->sites[groups[group].site];
            SiteFacts &facts = facts_.sites[groups[group].site];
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
            if (const auto result = find_result(site, mapper_.find(entry.value, entry.first)))
                (*result ? facts.when_true : facts.when_false) += entry.count;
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
            progress_->start(sites_.groups().size());
        for (const SiteProbes::Group &group : sites_.groups())
        {
            look_back(group);
            Progress::step(progress_, 1);
        }
    }

    void look_back(const SiteProbes::Group &group)
    {
        const Site &site = order_.text->sites[group.site];
        SiteFacts &facts = facts_.sites[group.site];
        const std::vector<Probe> &all = sites_.probes();
        const std::vector<Probe> probes(all.begin() + ptrdiff_t(group.begin),
                                        all.begin() + ptrdiff_t(group.end));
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
                const std::optional<bool> result = find_result(site, address);
                // It went to the next part of the condition.
                if (!result)
                    continue;
                facts.last_result = *result;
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
    const SiteProbes sites_;
    NoteFacts facts_;
};
} // namespace

NoteFacts find_facts(const NoteOrder &order, Progress *progress)
{
    if (order.mode != NoteMode::differential)
        return FactFinder(order, progress).find();
    NoteFacts facts;
    facts.differences = std::make_shared<const DifferenceFacts>(find_differences(order, progress));
    return facts;
}
} // namespace chernobog::trace
