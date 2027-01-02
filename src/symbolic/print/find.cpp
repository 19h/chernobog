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

bool ends_with(const std::string &text, const char *letters)
{
    return !text.empty() && std::string(letters).find(text.back()) != std::string::npos;
}

// The line with the name of the function and its parameters, or one like `u32 v1, v2;`. Only
// declarations have types with something behind the name.
bool is_declaration(const Line &line)
{
    return line.is_start || (!line.tokens.empty() && line.tokens[0].kind == Token::Kind::type &&
                             ends_with(line.tokens[0].text, " *"));
}

// Whether a variable is in front of `=`, alone or in a list. In `*v1 = 0` it is only an address.
bool gets_value(const std::vector<Token> &tokens, size_t at)
{
    const auto is_listed = [&](size_t comma, size_t other)
    { return tokens[comma].text == ", " && tokens[other].kind == Token::Kind::variable; };
    size_t first = at, last = at;
    while (first >= 2 && is_listed(first - 1, first - 2))
        first -= 2;
    while (last + 2 < tokens.size() && is_listed(last + 1, last + 2))
        last += 2;
    // The start and the end of a round in `for`.
    const bool is_begin =
        first == 0 || tokens[first - 1].text == " (" || tokens[first - 1].text == "; ";
    return is_begin && last + 1 < tokens.size() && tokens[last + 1].text == " = ";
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

std::optional<VariableLines> find_variable(const Text &text, const std::string &name)
{
    VariableLines result;
    bool is_known = false;
    for (size_t at = 0; at < text.lines.size(); ++at)
    {
        const std::vector<Token> &tokens = text.lines[at].tokens;
        const bool declares = is_declaration(text.lines[at]);
        bool is_set = false, is_used = false;
        const std::string *type = nullptr;
        for (size_t token = 0; token < tokens.size(); ++token)
        {
            if (tokens[token].kind == Token::Kind::type)
                type = &tokens[token].text;
            if (tokens[token].kind != Token::Kind::variable || tokens[token].text != name)
                continue;
            is_known = true;
            if (declares)
                result.type = type ? *type : std::string();
            else if (gets_value(tokens, token))
                is_set = true;
            else
                is_used = true;
        }
        if (is_set)
            result.set.push_back(at);
        if (is_used)
            result.used.push_back(at);
    }
    return is_known ? std::optional<VariableLines>(std::move(result)) : std::nullopt;
}
} // namespace chernobog::symbolic
