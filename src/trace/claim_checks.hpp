#pragma once
#include "claims.hpp"
#include "session.hpp"
#include "values.hpp"

// Compares claims about a program with what a recording has. The result says something about
// this recording only: a claim with which everything agrees is no more proven than before.
namespace chernobog::trace
{
enum class Verdict : uint8_t
{
    // At least one observation agrees, and none disagrees.
    corroborated,
    // At least one observation is not what the claim says.
    disagreed,
    // Nothing that the recording has decides it.
    incomplete,
    // The claim and the recording are not about the same thing, or the recording has nothing
    // of this kind.
    incomparable
};
const char *name_of(Verdict verdict);
std::optional<Verdict> find_verdict(const std::string &name);

struct ClaimCheck
{
    Verdict verdict = Verdict::incomplete;
    // Why nothing was decided, for people. Empty otherwise.
    std::string reason;
    // Observations by their result: executions, reads of memory or texts. An instruction can
    // also have done nothing of this kind, and other code can have run at its address.
    uint64_t agreeing = 0, disagreeing = 0, unknown = 0, absent = 0, other_code = 0;
    // Whether there are more observations than those that were counted.
    bool is_limited = false;
    // The first event that disagrees, or otherwise the first one that agrees.
    std::optional<uint64_t> event;
    // What this event had: a value and the address of the database that it is, or a text.
    std::optional<ObservedValue> value;
    std::optional<uint64_t> address;
    std::optional<std::string> text;
    // The result of the term there, and the values from which it was calculated.
    std::optional<uint64_t> expected;
    std::vector<uint64_t> inputs;
};

// One result for each claim. The scope can choose events, a lane, a context and a window.
// Throws FormatError and Cancelled.
std::vector<ClaimCheck> check_claims(const LoadedRecording &recording, const Filter &scope,
                                     const std::vector<Claim> &claims,
                                     Progress *progress = nullptr);
} // namespace chernobog::trace
