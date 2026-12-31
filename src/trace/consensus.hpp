#pragma once
#include "comparison.hpp"

// What several recordings tell about the same places, and whether they agree. However many
// of them do, this is no proof: another execution can differ.
namespace chernobog::trace
{
enum class Standing : uint8_t
{
    // No recording tells it.
    unknown,
    // Only one does, so that nothing can agree or disagree.
    observed,
    // All that tell it agree.
    consensus,
    variable,
    // Only for claims, see claims.hpp: a proof procedure has established it, without
    // recordings.
    proven,
    // A recording has refuted it.
    contradicted
};
const char *name_of(Standing standing);
Standing find_standing(const Agreement &agreement);

struct SharedFact
{
    enum class What : uint8_t
    {
        // Whether a conditional jump was taken: 1, 0 or both.
        branch,
        // Which places an instruction called.
        target,
        // Which values a function was given, and which ones it gave back.
        argument,
        result
    };
    What what = What::branch;
    // Of the instruction or the function.
    CommonAddress address;
    // For an argument, starting at zero.
    uint32_t number = 0;
    // The register that has an argument or a result, or empty for the stack. Missing for
    // something else.
    std::optional<std::string> place;
    // Among the parts of both sides.
    Agreement agreement;
};
const char *name_of(SharedFact::What what);

// All facts that the recordings of a comparison can tell, by address. Those that a kind of
// recording lacks are missing. Throws UnavailableError when nothing is left, and Cancelled.
std::vector<SharedFact> find_shared_facts(const Comparison &comparison,
                                          const Prototypes &prototypes,
                                          Progress *progress = nullptr);
} // namespace chernobog::trace
