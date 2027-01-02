#pragma once
#include "symbolic/code/code.hpp"
#include "common/warn_off.h"
#include <hexrays.hpp>
#include "common/warn_on.h"
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace chernobog::symbolic
{
// Where the micro registers of Hex-Rays are in the registers of the code.
class RegisterMap
{
  public:
    struct Entry
    {
        // As recordings name it.
        std::string name;
        mreg_t first = mr_none;
        uint32_t size = 0;
        // Hex-Rays has a part of it a second time, such as XMM0 besides YMM0.
        mreg_t second = mr_none;
        uint32_t second_size = 0;
    };

    enum class Segment : uint8_t
    {
        // It begins at address zero.
        flat,
        fs,
        gs
    };

    // What Hex-Rays has for x87 and MMX, as the first ones of eight registers each.
    struct FloatingUnit
    {
        mreg_t x87 = mr_none, mmx = mr_none;
        // The status word. It has C0, C2 and C3, with these numbers of bits, which are registers
        // of one byte, too: comparisons write only those.
        mreg_t status = mr_none;
        std::map<uint32_t, mreg_t> conditions;
    };

    // For tests, which do not have a processor. `segments` has the micro registers of the
    // selectors, and `direction` is the flag that tells x86 in which direction strings go.
    RegisterMap(std::string architecture, uint32_t address_bits, std::string stack_pointer,
                const std::vector<Entry> &entries, const std::map<mreg_t, Segment> &segments,
                mreg_t direction, std::optional<FloatingUnit> floating_unit = std::nullopt);
    // Asks Hex-Rays about the processor of the database. Throws std::runtime_error when it is
    // not known here.
    static RegisterMap ask();

    // The bytes of a micro register, from the lowest one on.
    std::vector<Place> find(mreg_t first, uint32_t size) const;
    // By the name of a register in the list.
    std::optional<Place> find(const std::string &name) const;
    Place stack_pointer() const { return stack_pointer_; }
    // The first address of the segments FS and GS.
    const std::optional<Place> &fs_base() const { return fs_base_; }
    const std::optional<Place> &gs_base() const { return gs_base_; }
    // A micro register, or `mr_none`.
    mreg_t direction() const { return direction_; }
    const std::optional<FloatingUnit> &floating_unit() const { return floating_unit_; }
    // The registers of x87 and MMX with these micro registers, and the status word when one of
    // them is from x87. Every function may change them.
    std::vector<Place> list_floating_unit(const std::map<mreg_t, uint32_t> &used) const;
    // The segment of a selector at this byte of the registers of the code.
    std::optional<Segment> find_segment(uint64_t offset) const;
    // For a place in the lower 16 bytes of a vector register, the other bytes of the register.
    std::optional<Place> find_upper_half(Place place) const;
    // For the lower 32 bits of a general register that has 64, the other ones. x86-64 sets
    // them to zero whenever an instruction writes the lower ones.
    std::optional<Place> find_upper_word(Place place) const;
    // The whole register that has the place, or the place itself when none in the list has it.
    Place find_whole(Place place) const;
    // The registers YMM0, YMM1 and so on.
    std::vector<Place> list_ymm() const;

    // What a function may change without telling its caller, by the rules of the system that the
    // program was made for.
    std::vector<Place> list_free() const;
    // The registers with the first arguments of a function, and the one with its result.
    std::vector<Place> list_arguments() const;
    Place result() const;

    // Tells the code about every register. `used` has micro registers that are not in the list,
    // with their sizes.
    void describe(Code &code, const std::map<mreg_t, uint32_t> &used) const;
    // Whether the list has the whole micro register.
    bool has(mreg_t first, uint32_t size) const;

  private:
    std::string architecture_;
    uint32_t address_bits_ = 64;
    std::vector<Register> registers_;
    // The micro registers that are somewhere else, by the first one, with the size.
    std::map<mreg_t, Place> moved_;
    // By the byte in the registers of the code.
    std::map<uint64_t, Segment> segments_;
    Place stack_pointer_;
    std::optional<Place> fs_base_, gs_base_;
    mreg_t direction_ = mr_none;
    std::optional<FloatingUnit> floating_unit_;
};
} // namespace chernobog::symbolic
