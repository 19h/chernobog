#pragma once
#include "symbolic/code/code.hpp"
#include <map>
#include <set>
#include <string>
#include <vector>

// What the database calls places, and what they contain, as copies. With them, a text can be
// written as often as it has to, and nobody has to ask the database.
namespace chernobog::symbolic
{
struct Type
{
    static constexpr uint32_t none = ~uint32_t(0);
    enum class Kind : uint8_t
    {
        // A number, or something else without parts.
        value,
        // To nothing but a value, a pointer or a structure of a known size.
        pointer,
        array,
        // A union has several fields at the same distance.
        structure,
        function
    };
    struct Field
    {
        std::string name;
        uint64_t distance = 0;
        uint32_t type = none;
    };

    Kind kind = Kind::value;
    // Only structures have one.
    std::string name;
    // In bytes. An array without a known end has 0.
    uint64_t size = 0;
    // What a pointer leads to, what an array has many of, or what a function returns.
    uint32_t of = none;
    std::vector<Field> fields;
};

struct Names
{
    struct Item
    {
        std::string name;
        // 0 for a function.
        uint64_t size = 0;
        uint32_t type = Type::none;
    };
    // A variable in a register that somebody has named.
    struct Variable
    {
        std::string name;
        // Where it gets its value.
        uint64_t address = 0;
        Place place;
    };
    struct Found
    {
        const Item *item = nullptr;
        // From its first byte.
        uint64_t distance = 0;
    };

    // By the address, and for the frame by the distance to the stack pointer at the start.
    std::map<uint64_t, Item> items;
    std::map<int64_t, Item> slots;
    std::vector<Variable> variables;
    std::vector<Type> types;

    // The one that has this byte.
    std::optional<Found> find(uint64_t address) const;
    std::optional<Found> find_slot(int64_t distance) const;

    // Nothing for a type that nobody knows.
    const Type *find_type(uint32_t type) const;
    // The elements of an array, and other types as they are. `Type::none` for functions and for
    // what has no size.
    uint32_t enter_arrays(uint32_t type) const;
    // What a pointer of this type leads to, in the same way.
    uint32_t target_of(uint32_t type) const;
    // As in a declaration, with a space or a star at the end: `u32 `, `node *`.
    std::string to_text(uint32_t type) const;

    // Gives every item, every structure and every field a name that nothing else has. `used` has
    // those that are taken, and gets the ones of the items.
    void make_unique(std::set<std::string> &used);
};

std::string to_hexadecimal(uint64_t value);
// Without what has another meaning in a text. Points stay.
std::string make_plain(std::string name);
// Whether a text uses the word for something else.
bool has_meaning(const std::string &name);
// The name, or with a number if it is in `used` or has a meaning. `used` gets it then.
std::string add_number(const std::string &name, std::set<std::string> &used);
// A name that is not in `used`, which gets it then. `otherwise` is added to one that is taken.
std::string choose_name(const std::string &wanted, const std::string &otherwise,
                        std::set<std::string> &used);
} // namespace chernobog::symbolic
