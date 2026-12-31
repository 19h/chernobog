#pragma once
#include "program_code.hpp"
#include <string>
#include <utility>

// Functions of common libraries and systems that give out memory.
namespace chernobog::trace
{
// What such a function does. Its arguments are numbers of the size of a register,
// and it returns the address of the memory.
struct AllocatorRule
{
    enum class Kind : uint8_t
    {
        allocate,
        // Gives memory another size, and often another address.
        resize,
        release
    };
    static constexpr uint8_t none = 0xff;

    Kind kind = Kind::allocate;
    // Positions of arguments, or `none`. The size is multiplied with the count.
    uint8_t size = none, count = none, pointer = none;

    bool operator==(const AllocatorRule &other) const
    {
        return kind == other.kind && size == other.size && count == other.count &&
               pointer == other.pointer;
    }
};
const char *name_of(AllocatorRule::Kind kind);

// Nothing for a function that is not known. The name is the one that the library
// exports.
std::optional<AllocatorRule> find_allocator(const std::string &name);

// Names that a database can have for these functions and for import stubs of them, and
// those that the libraries export.
const std::vector<std::pair<std::string, std::string>> &allocator_spellings();

// Where a function finds the arguments that a rule needs, and where it leaves the
// address. `mode` is that of the instruction that calls. Nothing for an instruction set
// whose rules are not known.
std::optional<Prototype> allocator_prototype(const AllocatorRule &rule, rxt::Isa isa, uint8_t mode,
                                             bool is_windows);
} // namespace chernobog::trace
