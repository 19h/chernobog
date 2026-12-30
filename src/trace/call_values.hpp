#pragma once
#include "invocations.hpp"
#include "values.hpp"

namespace chernobog::trace
{
// What a call was given and what it gave back.
struct CallValues
{
    // One for each argument of the prototype. Values that the recording does not
    // have are missing.
    std::vector<std::optional<ObservedValue>> arguments;
    std::optional<ObservedValue> result;
};
// Has one element for each call. The prototypes belong to them, and are null when
// nothing is known. Calls that did not return, or of which that is not certain,
// have no result. Throws FormatError and Cancelled.
std::vector<CallValues> read_call_values(const Store &store, const std::vector<Invocation> &calls,
                                         const std::vector<const Prototype *> &prototypes,
                                         Progress *progress = nullptr);
} // namespace chernobog::trace
