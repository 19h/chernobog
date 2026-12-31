#pragma once
#include "notes.hpp"

// Texts that all notes have in common.
namespace chernobog::trace
{
namespace note_text
{
extern const std::string separator, times, dash, arrow, ellipsis;
} // namespace note_text

// With a comma after each three digits.
std::string count_text(uint64_t count);
std::string count_text(uint64_t count, const std::string &one, const std::string &several);
std::string event_text(uint64_t event);
// Those that are not empty, with the separator between them.
std::string join_parts(const std::vector<std::string> &parts,
                       const std::string &between = note_text::separator);

// What a site is, for people who see it without the line.
std::string title_of(const Site &site);
Note::Kind kind_of(const Site &site);
// With the name of the value, unless the line tells it already.
std::string labelled(const Site &site, const std::string &text);
// Such as "0-255". Nothing when numbers do not have this look.
std::string range_text(const std::optional<ValueStatistics::Range> &range, const NumberLook &look);
} // namespace chernobog::trace
