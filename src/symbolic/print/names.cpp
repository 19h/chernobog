#include "names.hpp"
#include <algorithm>
#include <cstdio>
#include <iterator>

namespace chernobog::symbolic
{
namespace
{
// The last one that begins at the place or before it, when it reaches that far.
template <typename Key>
std::optional<Names::Found> find_in(const std::map<Key, Names::Item> &items, Key place)
{
    auto next = items.upper_bound(place);
    if (next == items.begin())
        return std::nullopt;
    const auto &[start, item] = *std::prev(next);
    const uint64_t distance = uint64_t(place) - uint64_t(start);
    if (distance != 0 && distance >= item.size)
        return std::nullopt;
    return Names::Found{&item, distance};
}

bool is_letter(char one)
{
    return (one >= '0' && one <= '9') || (one >= 'a' && one <= 'z') || (one >= 'A' && one <= 'Z') ||
           one == '_' || one == '$';
}
} // namespace

std::string to_hexadecimal(uint64_t value)
{
    char text[24];
    std::snprintf(text, sizeof text, "%llx", static_cast<unsigned long long>(value));
    return text;
}

std::string make_plain(std::string name)
{
    for (char &each : name)
        if (!is_letter(each) && each != '.' && each != '@')
            each = '_';
    if (!name.empty() && ((name[0] >= '0' && name[0] <= '9') || name[0] == '.'))
        name.insert(name.begin(), '_');
    return name;
}

std::optional<Names::Found> Names::find(uint64_t address) const { return find_in(items, address); }
std::optional<Names::Found> Names::find_slot(int64_t distance) const
{
    return find_in(slots, distance);
}

const Type *Names::find_type(uint32_t type) const
{
    return type < types.size() ? &types[type] : nullptr;
}

uint32_t Names::enter_arrays(uint32_t type) const
{
    const Type *found = find_type(type);
    for (; found && found->kind == Type::Kind::array; found = find_type(type))
        type = found->of;
    return found && found->size != 0 && found->kind != Type::Kind::function ? type : Type::none;
}

uint32_t Names::target_of(uint32_t type) const
{
    const Type *const found = find_type(type);
    return found && found->kind == Type::Kind::pointer ? enter_arrays(found->of) : Type::none;
}

std::string Names::to_text(uint32_t type) const
{
    if (const uint32_t target = target_of(type); target != Type::none)
        return to_text(target) + "*";
    const Type *const found = find_type(type);
    return !found                                 ? "void "
           : found->kind == Type::Kind::structure ? found->name + " "
                                                  : "u" + std::to_string(found->size * 8) + " ";
}

bool has_meaning(const std::string &name)
{
    static const std::set<std::string> words = {
        "bool",   "break",          "clz",  "continue", "ctz",    "do",   "else",   "false",
        "for",    "goto",           "if",   "join",     "memory", "out",  "parity", "popcount",
        "return", "return_address", "stop", "true",     "void",   "while"};
    if (words.count(name) != 0)
        return true;
    // `u32`, `L7`, and what stands for an address without a name.
    const auto has_rest = [&](const char *first, const char *letters)
    {
        const size_t size = std::char_traits<char>::length(first);
        return name.size() > size && name.compare(0, size, first) == 0 &&
               name.find_first_not_of(letters, size) == std::string::npos;
    };
    const char *const digits = "0123456789", *const hexadecimal = "0123456789abcdef";
    return has_rest("u", digits) || has_rest("s", digits) || has_rest("L", digits) ||
           has_rest("m_", hexadecimal) || has_rest("f_", hexadecimal) ||
           has_rest("local_", hexadecimal) || has_rest("stack_", hexadecimal);
}

namespace
{
// With `a.b` in use, `a` would seem to have a field.
bool take_name(const std::string &name, std::set<std::string> &used)
{
    const auto next = used.lower_bound(name + ".");
    const bool has_part = next != used.end() && next->compare(0, name.size() + 1, name + ".") == 0;
    return !has_meaning(name) && !has_part && used.insert(name).second;
}
} // namespace

std::string add_number(const std::string &name, std::set<std::string> &used)
{
    std::string result = name;
    // `f_2` is the function at address 2, whatever the number is.
    const char *const between = has_meaning(name + "_2") ? "__" : "_";
    for (uint32_t count = 2; !take_name(result, used); ++count)
        result = name + between + std::to_string(count);
    return result;
}

std::string choose_name(const std::string &wanted, const std::string &otherwise,
                        std::set<std::string> &used)
{
    std::string name = make_plain(wanted);
    // `a.b` could also be a field of `a`.
    for (size_t at = name.find('.'); at != std::string::npos; at = name.find('.', at + 1))
        if (used.count(name.substr(0, at)) != 0)
            std::replace(name.begin(), name.end(), '.', '_');
    if (name.empty())
        name = "no_name";
    return take_name(name, used) ? name : add_number(name + "_" + otherwise, used);
}

void Names::make_unique(std::set<std::string> &used)
{
    // Names without points come first.
    for (const bool has_point : {false, true})
    {
        for (auto &[address, item] : items)
            if ((item.name.find('.') != std::string::npos) == has_point)
                item.name = choose_name(item.name, to_hexadecimal(address), used);
        for (auto &[distance, item] : slots)
            if ((item.name.find('.') != std::string::npos) == has_point)
                item.name =
                    choose_name(item.name, to_hexadecimal(uint64_t(0) - uint64_t(distance)), used);
    }
    std::set<std::string> structures;
    for (Type &type : types)
    {
        if (type.kind == Type::Kind::structure)
        {
            std::replace(type.name.begin(), type.name.end(), '.', '_');
            type.name = choose_name(type.name, std::to_string(type.size), structures);
        }
        std::set<std::string> fields;
        for (Type::Field &field : type.fields)
        {
            field.name = make_plain(std::move(field.name));
            std::replace(field.name.begin(), field.name.end(), '.', '_');
            const std::string first =
                field.name.empty() ? "field_" + to_hexadecimal(field.distance) : field.name;
            field.name = first;
            for (uint32_t count = 2; !fields.insert(field.name).second; ++count)
                field.name = first + "_" + std::to_string(count);
        }
    }
}
} // namespace chernobog::symbolic
