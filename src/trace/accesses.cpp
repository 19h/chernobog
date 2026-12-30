#include "accesses.hpp"

namespace chernobog::trace
{
std::optional<std::vector<uint8_t>> restore_known(const std::vector<rxt::Event> &events,
                                                  size_t first, size_t known, rxt::Replay &replay)
{
    const uint64_t length = events[known].length;
    std::vector<uint8_t> bytes;
    // The length is not checked, but only bytes that the chunk has are known.
    while (bytes.size() < length)
    {
        const uint64_t address = events[known].value + bytes.size();
        std::optional<uint8_t> byte = replay.memory(address);
        // The replay does not know yet what the instruction did before.
        for (size_t number = first; number < known; ++number)
        {
            const rxt::Event &event = events[number];
            const uint64_t offset = address - event.value;
            if (offset < event.bytes.size)
                byte = event.bytes[size_t(offset)];
            else if (event.code == rxt::EventCode::transfer_unknown_write && offset < event.length)
                byte.reset();
        }
        if (!byte)
            return std::nullopt;
        bytes.push_back(*byte);
    }
    return bytes;
}
} // namespace chernobog::trace
