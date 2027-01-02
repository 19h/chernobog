#pragma once
#include "symbolic/explore/describe.hpp"
#include "writer.hpp"
#include <optional>

// Everything from the code of a function to the outline of its text, for somebody who waits.
namespace chernobog::symbolic
{
struct ViewOptions
{
    // After this time, a simpler result takes the place of one that is not there yet. Another
    // quarter of it is for making the text shorter.
    std::chrono::milliseconds most{20000};
    // To cancel the work. Its end counts, too, but there is a result in any case.
    Deadline deadline;
    // Without the deadlines in them.
    DescribeOptions describe;
    OutlineOptions outline;
    // For tests: when the description ends, instead of after half of the time.
    std::optional<Deadline> describing;
};

struct View
{
    enum class Detail : uint8_t
    {
        // No stage has come to its deadline.
        complete,
        // What was there at the deadline. More ways can be impossible, more loops could be split,
        // and the text could be shorter.
        partial,
        // From a model with new variables wherever ways meet. Nobody has asked Z3.
        quick
    };

    Description description;
    Outline outline;
    Detail detail = Detail::complete;
};
const char *name_of(View::Detail detail);
// What a reader has to know about a view that is not complete.
std::vector<Line> write_detail(View::Detail detail);

// All of these views are right for every input with the values of `Code::fixed`. They tell more or
// less. The functions throw `OutOfTime` only when somebody has cancelled the work, and
// std::invalid_argument when the function can change a value that should always be the same.

// Nothing when the time was over before there was a model and a text.
std::optional<View> make_full_view(const Code &code, const Signature &signature,
                                   const ViewOptions &options = {});
// Takes as long as it needs.
View make_quick_view(const Code &code, const Signature &signature, const ViewOptions &options = {});
// A quick one only when there is no full one.
View make_view(const Code &code, const Signature &signature, const ViewOptions &options = {});
} // namespace chernobog::symbolic
