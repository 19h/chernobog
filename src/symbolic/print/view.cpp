#include "view.hpp"
#include "tidy.hpp"
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
Description describe_quickly(const Code &code, const ViewOptions &options)
{
    Description result;
    result.code = std::make_unique<const Code>(code);
    ExploreOptions explore = options.describe.explore;
    explore.is_quick = true;
    explore.deadline = options.deadline.without_end();
    result.model = symbolic::explore(*result.code, explore);
    for (uint32_t block = 0; block < code.blocks.size(); ++block)
        result.origins.push_back(block);
    result.is_complete = false;
    return result;
}

// Nothing would show that the text is wrong.
void check_fixed(const Model &model)
{
    if (!model.overwritten)
        return;
    const auto &[node, step, place] = *model.overwritten;
    const auto at = find_instruction(model.code->blocks[node], step);
    throw std::invalid_argument("the function itself can change the value at 0x" +
                                to_hexadecimal(place) +
                                (at ? ", at 0x" + to_hexadecimal(*at) : std::string()) +
                                ", so it can only be fixed at the start");
}

// The text of a large function has half as many lines after that, so it gets this time even when
// nothing else is left.
bool tidy_up(View &view, const ViewOptions &options)
{
    return tidy(view.outline, options.deadline.within(options.most / 4));
}

// Whoever gets the view can go on with its terms.
View finish(View view, View::Detail detail, const ViewOptions &options)
{
    view.detail = detail;
    view.description.model->terms.deadline = options.deadline.without_end();
    return view;
}
} // namespace

const char *name_of(View::Detail detail)
{
    switch (detail)
    {
    case View::Detail::complete:
        return "complete";
    case View::Detail::partial:
        return "partial";
    default:
        return "quick";
    }
}

std::vector<Line> write_detail(View::Detail detail)
{
    if (detail == View::Detail::complete)
        return {};
    std::vector<Line> lines(1);
    lines[0].tokens.push_back(
        {Token::Kind::comment,
         detail == View::Detail::partial
             ? "// Not complete: the time was over. Some of this can be impossible or shorter."
             : "// Only a quick look: the time was over. Nobody has checked what is impossible."});
    return lines;
}

std::optional<View> make_full_view(const Code &code, const Signature &signature,
                                   const ViewOptions &options)
{
    const Deadline everything = options.deadline.within(options.most);
    DescribeOptions describe = options.describe;
    // The outline needs the other half.
    describe.deadline = options.describing.value_or(everything.within(options.most / 2));
    OutlineOptions outline = options.outline;
    outline.deadline = everything;
    try
    {
        View view;
        view.description = symbolic::describe(code, describe);
        check_fixed(*view.description.model);
        view.outline = make_outline(*view.description.model, signature, outline);
        const bool is_complete = tidy_up(view, options) && view.description.is_complete;
        return finish(std::move(view), is_complete ? View::Detail::complete : View::Detail::partial,
                      options);
    }
    catch (const OutOfTime &stop)
    {
        if (stop.is_cancelled)
            throw;
        return std::nullopt;
    }
}

View make_quick_view(const Code &code, const Signature &signature, const ViewOptions &options)
{
    View view;
    view.description = describe_quickly(code, options);
    check_fixed(*view.description.model);
    OutlineOptions outline = options.outline;
    outline.patience = 0;
    outline.deadline = options.deadline.without_end();
    view.outline = make_outline(*view.description.model, signature, outline);
    tidy_up(view, options);
    return finish(std::move(view), View::Detail::quick, options);
}

View make_view(const Code &code, const Signature &signature, const ViewOptions &options)
{
    if (std::optional<View> view = make_full_view(code, signature, options))
        return std::move(*view);
    return make_quick_view(code, signature, options);
}
} // namespace chernobog::symbolic
