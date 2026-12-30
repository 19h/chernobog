#include "state.hpp"
#include "memory_search.hpp"
#include "memory_uses.hpp"
#include <algorithm>

namespace chernobog::trace
{
RegisterState StateReader::registers(uint64_t event) const
{
    using rxt::Capability;
    const rxt::Config &config = store_.recording().config();
    if (!config.has(Capability::registers) && !config.has(Capability::flags) &&
        !config.has(Capability::vectors))
        throw UnavailableError("the recording has no registers");
    const size_t number = store_.segment_of(event);
    const Store::Segment &segment = store_.segments()[number];
    const std::shared_ptr<const Section> section = store_.section(number);
    const rxt::Forms &forms = store_.lane(segment.lane).forms;
    rxt::Replay replay(section->chunk, forms, config.architecture);
    replay.run_to(uint32_t(event - segment.first));
    const std::vector<rxt::Register> &registers = config.architecture.registers;
    const auto read = [&]
    {
        std::vector<Cells> state;
        state.reserve(registers.size());
        for (const rxt::Register &entry : registers)
        {
            Cells &cells = state.emplace_back();
            for (size_t cell = 0; cell < entry.cells(); ++cell)
                cells.push_back(replay.cell(entry.cell + cell));
        }
        return state;
    };
    RegisterState state;
    state.context = replay.context();
    state.before = read();
    rxt::Replay::Step step;
    replay.step(step);
    state.after = read();
    const rxt::List<uint16_t> &cells = forms[section->chunk.forms()[step.local_form]].cells;
    for (const rxt::Register &entry : registers)
        state.is_set.push_back(
            std::any_of(cells.begin(), cells.end(), [&](uint16_t cell)
                        { return unsigned(cell - entry.cell) < entry.cells(); }));
    state.is_certain = config.has(Capability::external_registers);
    return state;
}

MemoryState StateReader::memory(uint64_t event, Moment moment, uint64_t address, uint64_t size,
                                Progress *progress) const
{
    using rxt::Capability;
    const rxt::Config &config = store_.recording().config();
    if (!config.has(Capability::reads) && !config.has(Capability::writes))
        throw UnavailableError("the recording has no memory accesses");
    return MemorySearch(store_, event, moment, {address, size, false}, progress).run();
}

MemoryState StateReader::physical_memory(uint64_t event, Moment moment, uint64_t address,
                                         uint64_t size, Progress *progress) const
{
    if (!store_.recording().config().has(rxt::Capability::translations))
        throw UnavailableError("the recording does not tell about physical memory");
    return MemorySearch(store_, event, moment, {address, size, true}, progress).run();
}

MemoryUses StateReader::memory_uses(uint64_t event, const AddressRange &range, bool is_physical,
                                    const MemoryUseOrder &order, Progress *progress) const
{
    using rxt::Capability;
    const rxt::Config &config = store_.recording().config();
    if (is_physical && !config.has(Capability::translations))
        throw UnavailableError("the recording does not tell about physical memory");
    if (order.has_reads && !config.has(Capability::reads))
        throw UnavailableError("the recording does not have the memory reads");
    if (order.has_writes && !config.has(Capability::writes))
        throw UnavailableError("the recording does not have the memory writes");
    const MemoryWalk::Range wanted{range.first, range.last - range.first + 1, is_physical};
    return UseSearch(store_, event, wanted, order, progress).run();
}

std::optional<rxt::Place> StateReader::page(uint64_t event, uint64_t address,
                                            Progress *progress) const
{
    if (!store_.recording().config().has(rxt::Capability::translations))
        return std::nullopt;
    const History &history = store_.history(progress);
    const Translations &translations = store_.translations(progress);
    const size_t number = store_.segment_of(event);
    const Store::Segment &segment = store_.segments()[number];
    const std::shared_ptr<const Section> section = store_.section(number);
    const std::vector<rxt::Event> &events = section->chunk.events();
    Setting setting = history.start(number);
    size_t passed = 0;
    for (; passed < events.size() && events[passed].position <= event - segment.first; ++passed)
        history.apply(segment.lane, events[passed], setting);
    return translations.find(segment.lane, history.tables(setting), address >> rxt::page_bits,
                             Translations::time_at(segment.chunk, passed));
}
} // namespace chernobog::trace
