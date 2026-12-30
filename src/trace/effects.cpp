#include "effects.hpp"
#include "accesses.hpp"
#include <algorithm>

namespace chernobog::trace
{
EffectReader::EffectReader(const Store &store) : store_(store)
{
    const std::vector<rxt::Register> &registers = store.recording().config().architecture.registers;
    for (size_t number = 0; number < registers.size(); ++number)
        registers_.insert(registers_.end(), registers[number].cells(), number);
}

Effects EffectReader::read(uint64_t event)
{
    const size_t number = store_.segment_of(event);
    const Store::Segment &segment = store_.segments()[number];
    const uint32_t position = uint32_t(event - segment.first);
    const std::vector<rxt::Form> &forms = store_.lane(segment.lane).forms;
    if (!section_ || segment_ != number || replay_->position() > position)
    {
        replay_.reset();
        section_ = store_.section(number);
        segment_ = number;
        replay_.emplace(section_->chunk, forms, store_.recording().config().architecture);
    }
    replay_->run_to(position);

    Effects effects;
    const auto add_access = [&](bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        MemoryAccess access;
        access.write = write;
        access.address = address;
        access.size = size;
        if (bytes)
            access.bytes.emplace(bytes, bytes + size);
        effects.accesses.push_back(std::move(access));
    };
    const std::vector<rxt::Event> &events = section_->chunk.events();
    const auto first = std::lower_bound(events.begin(), events.end(), position,
                                        [](const rxt::Event &entry, uint32_t wanted)
                                        { return entry.position < wanted; });
    visit_transfers(events, size_t(first - events.begin()), *replay_, add_access);
    rxt::Replay::Step step;
    replay_->step(step);
    const rxt::Form &form = forms[section_->chunk.forms()[step.local_form]];
    visit_accesses(form, step.values, add_access);

    std::vector<size_t> changed;
    for (const uint16_t cell : form.cells)
        changed.push_back(registers_[cell]);
    std::sort(changed.begin(), changed.end());
    changed.erase(std::unique(changed.begin(), changed.end()), changed.end());
    for (const size_t register_number : changed)
    {
        const rxt::Register &entry =
            store_.recording().config().architecture.registers[register_number];
        RegisterChange change;
        change.number = register_number;
        for (size_t cell = 0; cell < entry.cells(); ++cell)
            change.cells.push_back(replay_->cell(entry.cell + cell));
        effects.registers.push_back(std::move(change));
    }
    return effects;
}
} // namespace chernobog::trace
