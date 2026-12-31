#pragma once
#include "claim_checks.hpp"
#include "consensus.hpp"
#include "state_report.hpp"

// Claims and what recordings tell about them, as results of queries, see report.hpp.
namespace chernobog::trace
{
// What one recording tells about each claim.
struct RecordedChecks
{
    std::shared_ptr<const LoadedRecording> recording;
    // Of the attachment. Zero without a database.
    uint32_t number = 0;
    std::vector<ClaimCheck> checks;
};
// What all of them tell together. Something disagrees as soon as one of them does.
Verdict join_verdicts(const std::vector<RecordedChecks> &recordings, size_t claim);
// Whether a claim is proven does not depend on recordings, but one of them can refute what the
// proof assumes.
Standing find_standing(const Claim &claim, const std::vector<RecordedChecks> &recordings,
                       size_t number);

struct ClaimOrder
{
    // Everything is wanted when it is empty.
    std::vector<Verdict> verdicts;
    // What each claim says, for people.
    std::vector<std::string> texts;
    // Position among the claims with a wanted result, and the most rows.
    uint64_t from = 0;
    size_t limit = 0;
};
constexpr uint64_t default_claims = 100;

// One row for each claim with a wanted result, in their order. It has the observation that
// decides, of the first recording that has one. The facts tell how many claims have each
// result, and "count" tells how many have a wanted one.
StateReport describe_checks(const ChosenClaims &claims,
                            const std::vector<RecordedChecks> &recordings, const ClaimOrder &order,
                            Progress *progress = nullptr);
} // namespace chernobog::trace
