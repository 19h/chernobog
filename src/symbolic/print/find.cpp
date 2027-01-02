#include "find.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Names can have other letters, too. They stay as they are.
std::string make_small(std::string words)
{
    for (char &each : words)
        if (each >= 'A' && each <= 'Z')
            each = char(each - 'A' + 'a');
    return words;
}
} // namespace

std::optional<size_t> find_line(const Text &text, uint64_t address)
{
    std::optional<size_t> best;
    for (size_t at = 0; at < text.lines.size(); ++at)
    {
        const std::optional<uint64_t> &here = text.lines[at].address;
        if (here && *here <= address && (!best || *here > *text.lines[*best].address))
            best = at;
    }
    return best;
}

std::optional<size_t> find_line(const Text &text, const std::string &words, size_t from,
                                bool is_backward)
{
    const size_t count = text.lines.size();
    if (words.empty() || count == 0 || (!is_backward && from >= count))
        return std::nullopt;
    const std::string wanted = make_small(words);
    for (size_t at = std::min(from, count - 1);; is_backward ? --at : ++at)
    {
        std::string line;
        for (const Token &token : text.lines[at].tokens)
            line += token.text;
        if (make_small(std::move(line)).find(wanted) != std::string::npos)
            return at;
        if (at == (is_backward ? 0 : count - 1))
            return std::nullopt;
    }
}
} // namespace chernobog::symbolic
