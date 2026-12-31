#pragma once
#include "report.hpp"
#include "text_uses.hpp"

// Texts as results of queries, see report.hpp.
namespace chernobog::trace
{
// Which texts are wanted, and what about them.
struct TextOrder
{
    // One of these instructions has used some of it.
    TextChoice uses;
    // A byte of the text is in one of these ranges, if there are any.
    std::vector<AddressRange> memory;
    std::vector<TextEncoding> encodings;
    // In UTF-8. The text contains it, where capital letters of ASCII are the same as
    // small ones.
    std::string part;
    // Fewest characters.
    uint64_t least = 0;
    // See `Text::is_complete`.
    bool is_complete = false;
    // Another condition. It gets the event of the text and the address space of this
    // one, as a position in `History::spaces`. The space can be missing.
    std::function<bool(const Text &, uint64_t, const std::optional<uint32_t> &)> is_wanted;
    // Whether to look for what became of their memory. This takes longer.
    bool has_lifetime = false;
    // Position in the list of what is wanted, and the most rows.
    uint64_t from = 0;
    size_t limit = 0;
};

struct TextRows
{
    // "next" is a position in the list.
    Table table;
    // They live as long as the store.
    const Texts *all = nullptr;
    // The text of each row, the instruction that the row names for it, and the
    // address space of this one.
    std::vector<const Text *> texts;
    std::vector<uint64_t> events;
    std::vector<std::optional<uint32_t>> spaces;
    // How many are wanted.
    uint64_t count = 0;
    // Whether some are missing because there were too many.
    bool is_limited = false;
};

// Texts in the order of their first events. "event" is the instruction that made a
// text complete. When only some instructions are wanted, it is the first of them
// that used some of the text since then, or otherwise the last one before. Throws
// UnavailableError when the recording does not have the contents of memory, and
// Cancelled.
TextRows describe_texts(const Store &store, const TextOrder &order, Progress *progress = nullptr);
// Adds what is known about all rows.
void set_facts(Value &result, const TextRows &rows);
constexpr size_t default_texts = 100;
} // namespace chernobog::trace
