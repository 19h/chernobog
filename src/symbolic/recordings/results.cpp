#include "results.hpp"
#include <utility>

namespace chernobog::symbolic
{
const char *name_of(Label label)
{
    switch (label)
    {
    case Label::recorded:
        return "recorded";
    case Label::proved:
        return "proved";
    case Label::unknown:
        return "unknown";
    case Label::impossible:
        return "impossible";
    }
    return "";
}

Labelled join_labels(const std::vector<const Labelled *> &ways)
{
    Labelled result;
    result.label = Label::impossible;
    bool is_exact = true, is_uncertain = false;
    for (const Labelled *each : ways)
    {
        if (each->label == Label::recorded)
        {
            if (result.count == 0 ||
                std::pair(each->recording, each->event) < std::pair(result.recording, result.event))
            {
                result.recording = each->recording;
                result.event = each->event;
            }
            result.count += each->count;
            is_exact &= each->is_exact;
        }
        is_exact &= !each->is_uncertain;
        is_uncertain |= each->is_uncertain;
        // Of two inputs, the better one needs nothing from elsewhere.
        const bool is_better = each->label == Label::proved && result.witness &&
                               !result.witness->given.empty() &&
                               (!each->witness || each->witness->given.empty());
        if (each->label < result.label || (each->label == result.label && is_better))
        {
            result.label = each->label;
            result.witness = each->witness;
            result.reason = each->reason;
        }
    }
    const bool is_recorded = result.label == Label::recorded;
    result.is_exact = is_recorded && is_exact;
    result.is_uncertain = !is_recorded && is_uncertain;
    return result;
}
} // namespace chernobog::symbolic
