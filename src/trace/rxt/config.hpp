#pragma once
#include "page.hpp"
#include "rule.hpp"
#include <optional>
#include <utility>

namespace chernobog::trace::rxt
{
enum class Isa : uint8_t
{
    x86_64 = 1,
    aarch64 = 2,
    aarch32 = 3,
    riscv64 = 4,
    cortex_m = 5,
    hexagon = 6,
    ebpf = 7
};

enum class RegisterClass : uint8_t
{
    scalar,
    flags,
    vector
};

// A register and the 64-bit cells that hold it, least significant cell first.
struct Register
{
    std::string name;
    RegisterClass kind = RegisterClass::scalar;
    uint16_t cell = 0;
    uint16_t bits = 0;

    uint16_t cells() const { return uint16_t((bits + 63) / 64); }
};

struct Architecture
{
    Isa isa = Isa::x86_64;
    std::vector<Register> registers;
    size_t cells = 0;
    std::optional<uint16_t> flags;

    FlagLayout flag_layout() const;
    // The class of every cell.
    std::vector<RegisterClass> classes() const;

    // Appends a register. It uses the next cells.
    void add(std::string name, RegisterClass kind, uint16_t bits);

    static Architecture decode(Bytes bytes);
    Output encode() const;
};

// How much a recording was asked to capture.
enum class Profile : uint8_t
{
    coverage = 1,
    instructions = 2,
    standard = 3,
    full = 4
};

// What a recording contains. Everything else is unavailable, which is not the
// same as absent from the execution.
enum class Capability : uint64_t
{
    instruction_bytes = 1 << 0,
    registers = 1 << 1,
    flags = 1 << 2,
    vectors = 1 << 3,
    reads = 1 << 4,
    writes = 1 << 5,
    // Memory that changes outside the recorded instructions is reported.
    external_writes = 1 << 6,
    physical_addresses = 1 << 7,
    modules = 1 << 8,
    mappings = 1 << 9,
    system_calls = 1 << 10,
    exceptions = 1 << 11,
    // The lanes ran one after the other, so epochs order them exactly.
    serialized = 1 << 12,
    // Instructions that did not simply retire have an outcome.
    outcomes = 1 << 13,
    // An instruction followed the previous one of its context directly, unless
    // a gap or a window lies between them.
    transitions = 1 << 14,
    // Registers that change outside the recorded instructions are reported.
    external_registers = 1 << 15,
    // The privilege and the translation tables of every instruction.
    domains = 1 << 16,
    // Threads that start or end, and the end of processes. For a machine, the
    // CPUs that start or stop.
    lifecycle = 1 << 17,
    // Where the pages of a machine that its instructions use are in physical
    // memory. The changes outside the recorded instructions are physical, too.
    translations = 1 << 18,
    // At some points, what all memory had.
    checkpoints = 1 << 19
};

struct Config
{
    Architecture architecture;
    Profile profile = Profile::standard;
    uint64_t capabilities = 0;
    uint32_t chunk_instructions = 0;
    // Names and values for people. They do not influence reading.
    std::vector<std::pair<std::string, std::string>> properties;

    bool has(Capability capability) const { return capabilities & uint64_t(capability); }
    static Config decode(const Page &page);
    PageBuilder encode() const;
};
} // namespace chernobog::trace::rxt
