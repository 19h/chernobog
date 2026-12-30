#pragma once
#include "rxt/replay.hpp"

// The memory accesses of the instructions that a replay restores. A `visit`
// gets for each of them whether it writes, its address, its size, and its bytes
// in the order of their addresses. The bytes are null when they were not
// observed, and otherwise valid until `visit` returns.
namespace chernobog::trace
{
// The bytes of the transfer number `known`, a read that returned what was known.
// The instruction has the transfers from number `first` on, and the replay has
// not restored it yet. Nothing when the recording does not have the bytes.
std::optional<std::vector<uint8_t>> restore_known(const std::vector<rxt::Event> &events,
                                                  size_t first, size_t known, rxt::Replay &replay);

// Visits the accesses that a form cannot hold, which come before the others of
// an instruction. Number `event` is the first event that is not before the
// next instruction of the replay. Returns the number of the first one that
// belongs to later instructions.
template <typename Visit>
size_t visit_transfers(const std::vector<rxt::Event> &events, size_t event, rxt::Replay &replay,
                       Visit visit)
{
    const uint32_t position = replay.position();
    while (event < events.size() && events[event].position == position &&
           !events[event].is_transfer())
        ++event;
    const size_t first = event;
    for (; event < events.size() && events[event].position == position; ++event)
    {
        const rxt::Event &transfer = events[event];
        if (transfer.code == rxt::EventCode::transfer_known)
        {
            const auto bytes = restore_known(events, first, event, replay);
            visit(false, transfer.value, transfer.length, bytes ? bytes->data() : nullptr);
        }
        else if (transfer.bytes.size)
            visit(transfer.is_write(), transfer.value, uint64_t(transfer.bytes.size),
                  transfer.bytes.data);
        else
            visit(transfer.is_write(), transfer.value, transfer.length,
                  static_cast<const uint8_t *>(nullptr));
    }
    return event;
}

// Visits the accesses of a form. The values are those of `rxt::Replay::Step`.
template <typename Visit>
void visit_accesses(const rxt::Form &form, const uint64_t *values, Visit visit)
{
    for (const rxt::AccessShape &shape : form.accesses)
    {
        const uint64_t address = *values++;
        uint8_t bytes[64];
        for (unsigned unit = 0; unit < shape.units(); ++unit, ++values)
            store_little64(bytes + 8 * unit, *values);
        visit(shape.write, address, uint64_t(shape.size), static_cast<const uint8_t *>(bytes));
    }
}
} // namespace chernobog::trace
