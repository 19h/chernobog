#include "priorities.hpp"
#include "claim_checks.hpp"
#include "coverage.hpp"
#include "value_text.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
constexpr const char *mode_names[] = {"off", "observed", "disagreements"};
constexpr const char *reason_names[] = {"disputed", "near-dispute", "observed", "usual"};
constexpr const char *result_names[] = {"proved", "unchanged", "unresolved"};

void find_executed(const NumberedRecording &entry, const std::vector<AddressRange> &ranges,
                   std::vector<PriorityEvidence::Code> &executed, Progress *progress)
{
    const Mapping &mapping = entry.recording->mapping;
    std::optional<Filter> filter;
    for (const AddressRange &range : ranges)
    {
        std::optional<Filter> part = mapping.filter(range.first, range.last);
        if (!part)
            continue;
        if (!filter)
            filter = std::move(part);
        else
            filter->addresses.insert(filter->addresses.end(), part->addresses.begin(),
                                     part->addresses.end());
    }
    if (!filter)
        return;
    for (const CoveredCode &code :
         find_code(entry.recording->store(), *filter, CoverageDetails{false, true}, progress))
    {
        PriorityEvidence::Code &found = executed.emplace_back();
        found.cause.reason = PriorityReason::observed;
        found.cause.recording = entry.number;
        found.cause.event = code.first;
        found.cause.address = mapping.address_of(code.address);
        found.form = code.form;
    }
}

void find_disputes(const NumberedRecording &entry, const std::vector<Claim> &claims,
                   const std::vector<std::string> &texts, std::vector<PriorityCause> &disputes,
                   Progress *progress)
{
    const std::vector<ClaimCheck> checks =
        check_claims(*entry.recording, Filter(), claims, progress);
    for (size_t at = 0; at < checks.size(); ++at)
    {
        if (checks[at].verdict != Verdict::disagreed || !checks[at].event)
            continue;
        const Claim &claim = claims[at];
        const auto add = [&](uint64_t address, const std::string &text)
        {
            disputes.push_back(
                {PriorityReason::disputed, entry.number, *checks[at].event, address, text});
        };
        if (claim.kind != Claim::Kind::memory)
            add(*claim.address, texts[at]);
        // Something else can have found other contents, but these instructions rely on them.
        for (const uint64_t use : claim.uses)
            add(use, "memory at " + hexadecimal(*claim.address) + ": " + texts[at]);
    }
}
} // namespace

const char *name_of(PriorityMode mode) { return mode_names[size_t(mode)]; }
const char *name_of(PriorityReason reason) { return reason_names[size_t(reason)]; }
const char *name_of(CheckResult result) { return result_names[size_t(result)]; }

std::optional<PriorityMode> find_priority_mode(const std::string &name)
{
    for (size_t at = 0; at < std::size(mode_names); ++at)
        if (name == mode_names[at])
            return PriorityMode(at);
    return std::nullopt;
}

bool is_quick(const Claim &claim)
{
    return claim.kind != Claim::Kind::text && claim.kind != Claim::Kind::no_return;
}

PriorityEvidence find_evidence(PriorityMode mode, std::vector<NumberedRecording> recordings,
                               const std::vector<AddressRange> &ranges,
                               const std::vector<Claim> &claims,
                               const std::vector<std::string> &texts, Progress *progress)
{
    PriorityEvidence evidence;
    evidence.recordings = std::move(recordings);
    for (const NumberedRecording &entry : evidence.recordings)
        if (mode == PriorityMode::observed)
            find_executed(entry, ranges, evidence.executed, progress);
        else if (mode == PriorityMode::disagreements)
            find_disputes(entry, claims, texts, evidence.disputes, progress);
    return evidence;
}

// ---- The order ----

SiteOrder::SiteOrder(const PriorityEvidence &evidence, CodeComparer &comparer)
{
    // The first recording that has a reason is the one that is named.
    for (const PriorityCause &cause : evidence.disputes)
        places_.emplace(cause.address, cause);
    for (const PriorityEvidence::Code &code : evidence.executed)
        if (comparer.compare(code.cause.address, *code.form) != CodeMatch::different)
            places_.emplace(code.cause.address, code.cause);
}

PriorityCause SiteOrder::find(uint64_t address, const AddressRange &block) const
{
    const auto exact = places_.find(address);
    if (exact != places_.end())
        return exact->second;
    for (auto place = places_.lower_bound(block.first);
         place != places_.end() && place->first <= block.last; ++place)
        if (place->second.reason == PriorityReason::disputed)
        {
            PriorityCause cause = place->second;
            cause.reason = PriorityReason::near_dispute;
            return cause;
        }
    return {};
}

// ---- What became of it ----

void Schedule::add(uint64_t address, const AddressRange &block, CheckResult result,
                   uint64_t elapsed_ns)
{
    const auto known = positions_.find(address);
    if (known == positions_.end() && checks_.size() >= most_checks)
    {
        is_complete_ = false;
        return;
    }
    const size_t at = known != positions_.end() ? known->second : checks_.size();
    if (known == positions_.end())
    {
        positions_.emplace(address, at);
        SiteCheck &check = checks_.emplace_back();
        check.address = address;
        check.cause = order_.find(address, block);
        check.result = result;
    }
    SiteCheck &check = checks_[at];
    ++check.times;
    check.result = std::min(check.result, result);
    check.elapsed_ns += elapsed_ns;
}

void Priorities::begin(uint64_t function, std::shared_ptr<Schedule> schedule)
{
    if (schedule)
        schedules_[function] = std::move(schedule);
    else
        schedules_.erase(function);
}
} // namespace chernobog::trace
