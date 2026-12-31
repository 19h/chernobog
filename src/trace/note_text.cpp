#include "note_text.hpp"
#include "value_text.hpp"

namespace chernobog::trace
{
namespace note_text
{
const std::string separator = u8" \u00b7 ", times = u8" \u00d7 ", dash = u8"\u2013",
                  arrow = u8"\u2192 ", ellipsis = u8"\u2026";
} // namespace note_text

std::string count_text(uint64_t count)
{
    std::string text = std::to_string(count);
    for (size_t at = text.size(); at > 3; at -= 3)
        text.insert(at - 3, 1, ',');
    return text;
}

std::string count_text(uint64_t count, const std::string &one, const std::string &several)
{
    return count_text(count) + ' ' + (count == 1 ? one : several);
}

std::string event_text(uint64_t event) { return '#' + count_text(event); }

std::string join_parts(const std::vector<std::string> &parts, const std::string &between)
{
    std::string text;
    for (const std::string &part : parts)
        if (!part.empty())
            text += (text.empty() ? "" : between) + part;
    return text;
}

std::string title_of(const Site &site)
{
    const std::string where = " at " + hexadecimal(site.address);
    if (site.kind == Site::Kind::branch)
        return "condition" + where;
    const std::string name = site.label.empty() ? "" : site.label + ", ";
    if (site.kind == Site::Kind::call)
        return name + "call" + where;
    const size_t colon = site.place.find(':');
    const std::string what = site.place.substr(0, colon);
    const std::string moment = colon == std::string::npos ? "" : site.place.substr(colon + 1);
    if (what == "read" || what == "write")
        return name + "memory " + (what == "read" ? "that is read" : "that is written") + where;
    return name + what +
           (moment == "after"      ? " after the instruction"
            : moment == "returned" ? " when the call has returned"
                                   : " before the instruction") +
           where;
}

Note::Kind kind_of(const Site &site)
{
    return site.kind == Site::Kind::branch ? Note::Kind::branch
           : site.kind == Site::Kind::call ? Note::Kind::call
                                           : Note::Kind::value;
}

std::string labelled(const Site &site, const std::string &text)
{
    return site.is_obvious || site.label.empty() ? text : site.label + ' ' + text;
}

std::string range_text(const std::optional<ValueStatistics::Range> &range, const NumberLook &look)
{
    if (!range || look.kind == NumberLook::Kind::address || look.kind == NumberLook::Kind::floating)
        return "";
    if (look.is_signed)
        return signed_text(range->lowest_signed) + note_text::dash +
               signed_text(range->highest_signed);
    const bool is_large = range->highest >> 32;
    const auto show = [&](uint64_t number)
    { return is_large ? hexadecimal(number) : std::to_string(number); };
    return show(range->lowest) + note_text::dash + show(range->highest);
}
} // namespace chernobog::trace
