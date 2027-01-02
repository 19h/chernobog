#include "variables.hpp"
#include <algorithm>
#include <unordered_map>

namespace chernobog::symbolic
{
namespace
{
// Recordings have names for whole registers, and none for a single flag.
std::string name_recorded(const Register &found, const Place &place)
{
    return found.name.empty() || found.place.size == 1 ? std::string() : name_part(found, place);
}

// Where a recording can have a value of this size. Nothing when nobody sees it.
std::optional<VariableNote::Source> describe(const Code &code, const Outline::Source &source,
                                             uint32_t bits)
{
    if (!source.place)
        return VariableNote::Source{source.address, "write"};
    // Null when the bytes have no meaning behind the instruction.
    const Register *const found = code.find_register(*source.place);
    if (!found)
        return std::nullopt;
    // Nothing uses the other bits of it.
    Place place = *source.place;
    place.size = std::min(place.size, (bits + 7u) / 8u);
    std::string name = name_recorded(*found, place);
    if (!name.empty())
        name += source.returned ? ":returned" : ":after";
    return VariableNote::Source{source.returned.value_or(source.address), std::move(name)};
}

// A register or a place in the frame with a value from the caller.
VariableNote describe_parameter(const Code &code, const std::optional<Place> &place,
                                const std::optional<int64_t> &slot, uint32_t bits)
{
    VariableNote note;
    note.kind = Outline::Variable::Kind::parameter;
    note.slot = slot;
    VariableNote::Input input;
    input.size = bits / 8;
    if (place)
    {
        const Register *const whole = code.find_register(*place);
        if (!whole)
            return note;
        note.sources.push_back({code.start, name_recorded(*whole, *place)});
        input.of = name_part(*whole, *place);
    }
    else if (slot)
        input.slot = uint64_t(*slot);
    if (place ? place->size == input.size : slot.has_value())
        note.input = std::move(input);
    return note;
}

VariableNote describe_parameter(const Code &code, const Signature::Parameter &parameter)
{
    if (!parameter.place)
        return describe_parameter(code, std::nullopt, int64_t(parameter.distance), parameter.bits);
    return describe_parameter(code, Place{parameter.place->offset, parameter.bits / 8},
                              std::nullopt, parameter.bits);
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
                                                   const Signature &signature, const Text &text)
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
        if (variable.kind == Outline::Variable::Kind::parameter)
        {
            note = describe_parameter(code, variable.place, variable.slot, term->bits);
            // The caller gives the whole parameter, also when the function uses a part of it. Nobody
            // knows what is in the rest of one that is only possible.
            for (const Signature::Parameter &each : signature.parameters)
                if (!each.is_guess && is_same(each, variable))
                    note.input = describe_parameter(code, each).input;
        }
        else
        {
            note.kind = variable.kind;
            note.slot = variable.slot;
            note.sources = std::move(sources[term]);
        }
        result.emplace(name, std::move(note));
    }
    // Those that only the first line has.
    for (size_t at = 0; at < signature.parameters.size(); ++at)
    {
        const std::string &name = text.parameters.at(at);
        if (name.empty() || result.count(name) != 0)
            continue;
        Signature::Parameter parameter = signature.parameters[at];
        if (const Fixed *const fixed = find_fixed(code, parameter))
            parameter.bits = fixed->size() * 8;
        result.emplace(name, describe_parameter(code, parameter));
    }
    return result;
}
} // namespace chernobog::symbolic
