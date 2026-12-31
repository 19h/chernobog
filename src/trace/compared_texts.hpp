#pragma once
#include "common_places.hpp"
#include "side_count.hpp"
#include "text_rules.hpp"

namespace chernobog::trace
{
// A text that instructions of a side have used, wherever it was.
struct ComparedText
{
    // In UTF-8. A long text can be cut.
    std::string text;
    TextEncoding encoding = TextEncoding::utf8;
    // In bytes of its encoding.
    uint64_t size = 0;
    // The places where it was, and the texts that replaced each other there. The event is
    // the first one that used it.
    std::array<SideCount, 2> sides;
};
struct TextComparison
{
    // In the order of the texts.
    std::vector<ComparedText> texts;
    // Whether a recording has more texts than can be kept.
    std::array<bool, 2> is_limited = {false, false};
};
// The texts that the wanted instructions have used. Throws UnavailableError when a
// recording does not have the contents of memory, and Cancelled.
TextComparison compare_texts(const CommonPlaces &places,
                             const std::array<std::vector<ComparedPart>, 2> &sides,
                             Progress *progress = nullptr);
} // namespace chernobog::trace
