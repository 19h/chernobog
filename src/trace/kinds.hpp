#pragma once
#include "rxt/system.hpp"
#include <initializer_list>
#include <optional>

namespace chernobog::trace
{
// A set of values of an enumeration that has at most 32 of them.
template <typename Enum> class EnumSet
{
  public:
    constexpr EnumSet() = default;
    constexpr EnumSet(std::initializer_list<Enum> members)
    {
        for (const Enum member : members)
            insert(member);
    }
    constexpr void insert(Enum member) { bits_ |= uint32_t(1) << unsigned(member); }
    constexpr bool contains(Enum member) const { return bits_ >> unsigned(member) & 1; }
    constexpr bool empty() const { return !bits_; }
    // Whether both have a common member.
    constexpr bool meets(EnumSet other) const { return bits_ & other.bits_; }
    constexpr bool operator==(EnumSet other) const { return bits_ == other.bits_; }
    constexpr EnumSet operator|(EnumSet other) const
    {
        other.bits_ |= bits_;
        return other;
    }

  private:
    uint32_t bits_ = 0;
};

// What can happen between two instructions, and how an instruction can end when
// it does not simply retire.
enum class Kind : uint8_t
{
    // Execution was left out.
    gap,
    // Another recording window begins.
    window,
    // Another context goes on.
    context_switch,
    // They changed outside the recorded instructions.
    registers,
    memory,
    // The next instructions belong to another address space, or have another
    // privilege.
    process,
    translation,
    privilege,
    loaded,
    unloaded,
    mapped,
    unmapped,
    is_protected,
    system_call,
    system_return,
    exception,
    resumed,
    thread_started,
    thread_ended,
    process_ended,
    cpu_started,
    cpu_stopped,
    cpu_reset,
    cpu_saved,
    // A page of a machine has a new place in physical memory.
    page,
    // Physical memory changed outside the recorded instructions.
    stored,
    // The recorder has looked at them, and nothing changed.
    contents,
    system_registers,
    // The outcomes of instructions.
    faulted,
    partial,
    emulated,
    rewound
};
constexpr size_t kind_count = size_t(Kind::rewound) + 1;
static_assert(kind_count <= 32);

using FlowSet = EnumSet<rxt::Flow>;
using KindSet = EnumSet<Kind>;

constexpr bool is_outcome(Kind kind) { return kind >= Kind::faulted; }
// Nothing for accesses, and for events that this version does not know.
std::optional<Kind> kind_of(const rxt::Event &event);

// Such as "system-call" and "conditional-jump". Null for `Flow::unknown`.
const char *name_of(Kind kind);
const char *name_of(rxt::Flow flow);
// Whether a recording has every event of a kind. It can have some without that,
// for example when it was made from another trace.
bool tells_all(const rxt::Config &config, Kind kind);
} // namespace chernobog::trace
