#include "effects.hpp"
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
    rxt::Replay::Step step;
    replay_->step(step);
    const rxt::Form &form = forms[section_->chunk.forms()[step.local_form]];

    Effects effects;
    read_accesses(position, form, step, effects.accesses);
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

void EffectReader::read_accesses(uint32_t position, const rxt::Form &form,
                                 const rxt::Replay::Step &step, std::vector<MemoryAccess> &accesses)
{
    const std::vector<rxt::Event> &events = section_->chunk.events();
    auto event = std::lower_bound(events.begin(), events.end(), position,
                                  [](const rxt::Event &entry, uint32_t wanted)
                                  { return entry.position < wanted; });
    for (; event != events.end() && event->position == position; ++event)
    {
        if (!event->is_transfer())
            continue;
        MemoryAccess access;
        access.write = event->code == rxt::EventCode::transfer_write ||
                       event->code == rxt::EventCode::transfer_unknown_write;
        access.address = event->value;
        access.size = event->bytes.size ? event->bytes.size : event->length;
        if (event->bytes.size)
            access.bytes.emplace(event->bytes.begin(), event->bytes.end());
        else if (event->code == rxt::EventCode::transfer_known)
        {
            // The recording leaves out what was known from earlier accesses.
            // The length is not checked, but only a chunk of bytes is known.
            std::vector<uint8_t> bytes;
            while (bytes.size() < access.size)
            {
                const std::optional<uint8_t> byte = replay_->memory(access.address + bytes.size());
                if (!byte)
                    break;
                bytes.push_back(*byte);
            }
            if (bytes.size() == access.size)
                access.bytes = std::move(bytes);
        }
        accesses.push_back(std::move(access));
    }
    const uint64_t *value = step.values;
    for (const rxt::AccessShape &shape : form.accesses)
    {
        MemoryAccess access;
        access.write = shape.write;
        access.address = *value++;
        access.size = shape.size;
        std::vector<uint8_t> &bytes = access.bytes.emplace();
        for (unsigned unit = 0; unit < shape.units(); ++unit, ++value)
            for (unsigned byte = 0; byte < shape.unit_size(unit); ++byte)
                bytes.push_back(uint8_t(*value >> (8 * byte)));
        accesses.push_back(std::move(access));
    }
}
} // namespace chernobog::trace
