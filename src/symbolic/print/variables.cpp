#include "variables.hpp"
#include <algorithm>
#include <unordered_map>

namespace chernobog::symbolic
{
namespace
{
// The largest register with these bytes. Null when they have no meaning behind the instruction.
const Register *find_register(const Code &code, const Place &place)
{
    const Register *found = nullptr;
    for (const Register &each : code.registers)
        if (!each.is_temporary && each.place.contains(place) &&
            (!found || each.place.size > found->place.size))
            found = &each;
    return found;
}

// `rax`, or `rax[0,4]` for a part of it: four bytes, after the first 0. Recordings have names for
// whole registers, and none for a single flag.
std::string name_part(const Register &found, const Place &place)
{
    if (found.name.empty() || found.place.size == 1)
        return std::string();
    if (found.place == place)
        return found.name;
    return found.name + "[" + std::to_string(place.offset - found.place.offset) + "," +
           std::to_string(place.size) + "]";
}

// Where a recording can have a value of this size. Nothing when nobody sees it.
std::optional<VariableNote::Source> describe(const Code &code, const Outline::Source &source,
                                             uint32_t bits)
{
    if (!source.place)
        return VariableNote::Source{source.address, "write"};
    const Register *const found = find_register(code, *source.place);
    if (!found)
        return std::nullopt;
    // Nothing uses the other bits of it.
    Place place = *source.place;
    place.size = std::min(place.size, (bits + 7u) / 8u);
    std::string name = name_part(*found, place);
    if (!name.empty())
        name += source.returned ? ":returned" : ":after";
    return VariableNote::Source{source.returned.value_or(source.address), std::move(name)};
}
} // namespace

const char *name_of(Outline::Variable::Kind kind)
{
    using Kind = Outline::Variable::Kind;
    switch (kind)
    {
    case Kind::parameter:
        return "parameter";
    case Kind::merged:
        return "merged";
    case Kind::rounds:
        return "rounds";
    case Kind::held:
        return "held";
    default:
        return "result";
    }
}

std::map<std::string, VariableNote> list_variables(const Code &code, const Outline &outline,
                                                   const Text &text)
{
    std::unordered_map<Term, const Outline::Variable *> by_term;
    for (const Outline::Variable &each : outline.variables)
        by_term.emplace(each.term, &each);
    std::unordered_map<Term, std::vector<VariableNote::Source>> sources;
    for (size_t line = 0; line < text.lines.size(); ++line)
        for (const Outline::Given &given : text.lines[line].given)
            for (const Outline::Source &each : given.sources)
            {
                const auto found = describe(code, each, given.to->bits);
                if (!found)
                    continue;
                std::vector<VariableNote::Source> &all = sources[given.to];
                auto same = std::find_if(
                    all.begin(), all.end(), [&](const VariableNote::Source &other)
                    { return other.address == found->address && other.of == found->of; });
                if (same == all.end())
                    same = all.insert(all.end(), *found);
                if (same->lines.empty() || same->lines.back() != line)
                    same->lines.push_back(line);
            }
    std::map<std::string, VariableNote> result;
    for (const auto &[name, term] : text.variables)
    {
        const auto found = by_term.find(term);
        if (found == by_term.end())
            continue;
        const Outline::Variable &variable = *found->second;
        VariableNote note;
        note.kind = variable.kind;
        note.slot = variable.slot;
        note.sources = std::move(sources[term]);
        // The caller has left it there.
        if (variable.kind == Outline::Variable::Kind::parameter && variable.place)
            if (const Register *const whole = find_register(code, *variable.place))
                note.sources.push_back({code.start, name_part(*whole, *variable.place)});
        result.emplace(name, std::move(note));
    }
    return result;
}
} // namespace chernobog::symbolic
