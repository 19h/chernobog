#include "kinds.hpp"
#include <iterator>

namespace chernobog::trace
{
namespace
{
using rxt::Capability;

struct KindInfo
{
    const char *name;
    // Each of them tells about the kind. No recording is without it when there
    // are none.
    uint64_t capabilities;
};

constexpr uint64_t bits(std::initializer_list<Capability> capabilities)
{
    uint64_t all = 0;
    for (const Capability capability : capabilities)
        all |= uint64_t(capability);
    return all;
}

// In the order of the enumeration.
constexpr KindInfo infos[] = {
    {"gap", bits({Capability::transitions})},
    {"window", 0},
    {"switch", 0},
    {"registers", bits({Capability::external_registers})},
    {"memory", bits({Capability::external_writes})},
    // Only programs have processes.
    {"process", bits({Capability::modules, Capability::mappings, Capability::system_calls})},
    {"translation", bits({Capability::domains})},
    {"privilege", bits({Capability::domains})},
    {"loaded", bits({Capability::modules})},
    {"unloaded", bits({Capability::modules})},
    {"mapped", bits({Capability::mappings})},
    {"unmapped", bits({Capability::mappings})},
    {"protected", bits({Capability::mappings})},
    {"system-call", bits({Capability::system_calls})},
    {"system-return", bits({Capability::system_calls})},
    {"exception", bits({Capability::exceptions})},
    {"resumed", bits({Capability::exceptions})},
    {"thread-started", bits({Capability::lifecycle})},
    {"thread-ended", bits({Capability::lifecycle})},
    {"process-ended", bits({Capability::lifecycle})},
    {"cpu-started", bits({Capability::lifecycle})},
    {"cpu-stopped", bits({Capability::lifecycle})},
    {"cpu-reset", bits({Capability::lifecycle})},
    {"cpu-saved", bits({Capability::lifecycle})},
    {"page", bits({Capability::translations})},
    {"stored", bits({Capability::external_writes})},
    {"contents", bits({Capability::external_writes, Capability::checkpoints})},
    {"system-registers", bits({Capability::checkpoints})},
    {"faulted", bits({Capability::outcomes})},
    {"partial", bits({Capability::outcomes})},
    {"emulated", bits({Capability::outcomes})},
    {"rewound", bits({Capability::outcomes})},
};
static_assert(std::size(infos) == kind_count);

std::optional<Kind> kind_of_cpu(const rxt::Event &event)
{
    const std::optional<rxt::SystemEvent> decoded = rxt::decode_system_event(event);
    if (!decoded)
        return std::nullopt;
    switch (std::get<rxt::CpuEvent>(*decoded).change)
    {
    case rxt::CpuChange::started:
        return Kind::cpu_started;
    case rxt::CpuChange::stopped:
        return Kind::cpu_stopped;
    case rxt::CpuChange::reset:
        return Kind::cpu_reset;
    case rxt::CpuChange::saved:
        return Kind::cpu_saved;
    }
    return std::nullopt;
}

std::optional<Kind> kind_of_system(const rxt::Event &event)
{
    switch (uint16_t(event.code))
    {
    case rxt::system_code::process:
        return Kind::process;
    case rxt::system_code::translation:
        return Kind::translation;
    case rxt::system_code::privilege:
        return Kind::privilege;
    case rxt::system_code::loaded:
        return Kind::loaded;
    case rxt::system_code::unloaded:
        return Kind::unloaded;
    case rxt::system_code::mapped:
        return Kind::mapped;
    case rxt::system_code::unmapped:
        return Kind::unmapped;
    case rxt::system_code::is_protected:
        return Kind::is_protected;
    case rxt::system_code::called:
        return Kind::system_call;
    case rxt::system_code::returned:
        return Kind::system_return;
    case rxt::system_code::exception:
        return Kind::exception;
    case rxt::system_code::resumed:
        return Kind::resumed;
    case rxt::system_code::thread:
        return std::get<rxt::ThreadEvent>(*rxt::decode_system_event(event)).ending
                   ? Kind::thread_ended
                   : Kind::thread_started;
    case rxt::system_code::process_ended:
        return Kind::process_ended;
    case rxt::system_code::cpu:
        return kind_of_cpu(event);
    case rxt::system_code::page:
        return Kind::page;
    case rxt::system_code::stored:
        return Kind::stored;
    case rxt::system_code::contents:
        return Kind::contents;
    case rxt::system_code::registers:
        return Kind::system_registers;
    default:
        return std::nullopt;
    }
}
} // namespace

std::optional<Kind> kind_of(const rxt::Event &event)
{
    switch (event.code)
    {
    case rxt::EventCode::context_switch:
        return Kind::context_switch;
    case rxt::EventCode::registers:
        return Kind::registers;
    case rxt::EventCode::memory:
    case rxt::EventCode::memory_unknown:
        return Kind::memory;
    case rxt::EventCode::window:
        return Kind::window;
    case rxt::EventCode::gap:
        return Kind::gap;
    case rxt::EventCode::outcome:
        // They have the same order.
        return Kind(size_t(Kind::faulted) + size_t(event.value) - size_t(rxt::Outcome::faulted));
    default:
        return kind_of_system(event);
    }
}

const char *name_of(Kind kind) { return infos[size_t(kind)].name; }

const char *name_of(rxt::Flow flow)
{
    constexpr const char *names[] = {
        nullptr,         "sequential", "jump",  "conditional-jump", "indirect-jump", "call",
        "indirect-call", "return",     "system"};
    return names[size_t(flow)];
}

bool tells_all(const rxt::Config &config, Kind kind)
{
    const uint64_t capabilities = infos[size_t(kind)].capabilities;
    // A machine has threads and processes, too, but only its system knows them.
    // The contexts of a program are threads, and nothing is known about CPUs.
    const bool is_machine = config.has(Capability::domains);
    const bool is_of_machine =
        (kind >= Kind::cpu_started && kind <= Kind::stored) || kind == Kind::system_registers;
    const bool is_of_program = kind >= Kind::thread_started && kind <= Kind::process_ended;
    const bool fits = is_of_machine ? is_machine : !is_of_program || !is_machine;
    return fits && (!capabilities || config.capabilities & capabilities);
}
} // namespace chernobog::trace
