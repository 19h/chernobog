#pragma once
#include "function_check.hpp"
#include "symbolic/work/label_job.hpp"
#include "trace/priorities.hpp"

// Labels for the view of a function, from the recordings that somebody has attached.
namespace chernobog::symbolic
{
struct ViewLabelOptions
{
    FunctionCheckOptions check;
    WitnessOptions search;
};

// First come the ways that addresses show, for all recordings. Then it follows recorded calls, and
// in the end it searches inputs for the rest. A recording that cannot be used has a problem, and
// the others go on.
LabelJob::Work label_view(std::vector<trace::NumberedRecording> recordings,
                          const ViewLabelOptions &options = {});
} // namespace chernobog::symbolic
