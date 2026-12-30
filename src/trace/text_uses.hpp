#pragma once
#include "context_ranges.hpp"
#include "texts.hpp"

namespace chernobog::trace
{
// Which instructions are wanted.
struct TextChoice
{
    Filter filter;
    // They must also be in one of these parts, if there are any wishes.
    std::optional<ContextRanges> parts;

    bool operator==(const TextChoice &other) const
    {
        return filter == other.filter && parts == other.parts;
    }
};

// Which texts of a recording the wanted instructions have used.
class TextUses
{
  public:
    // Throws UnavailableError when the recording cannot tell which instructions are
    // wanted, and Cancelled.
    TextUses(const Store &store, const TextChoice &choice, Progress *progress = nullptr);

    const TextChoice &choice() const { return choice_; }
    // The first of these instructions that used some of a text since all of it was
    // there, or the last one before. The number is the position in `Texts::list`.
    // Nothing when none of them did. `Text::first` counts, even if something else has
    // written the text before it.
    std::optional<uint64_t> event(size_t text) const
    {
        return events_[text] == Query::no_event ? std::nullopt
                                                : std::optional<uint64_t>(events_[text]);
    }

  private:
    TextChoice choice_;
    std::vector<uint64_t> events_;
};
} // namespace chernobog::trace
