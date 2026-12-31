#pragma once
#include "allocators.hpp"

namespace chernobog::trace
{
// A function that gives out memory or takes it back.
struct AllocatorFunction
{
    std::string name;
    AllocatorRule rule;
    // Where it is, with the addresses, images and spaces of a filter: one address, or the
    // same offset in several images.
    Filter code;
    // Of its file, for when the recording does not tell which file that is.
    rxt::ImageFormat format = rxt::ImageFormat::unknown;

    bool operator==(const AllocatorFunction &other) const
    {
        return name == other.name && rule == other.rule && code == other.code &&
               format == other.format;
    }
};

// A call of such a function. Numbers that the recording does not tell are `unknown`.
struct AllocatorCall
{
    static constexpr uint64_t unknown = ~uint64_t(0);

    // Position in `AllocatorCalls::functions`.
    uint32_t function = 0;
    // Position in `rxt::Recording::lanes`.
    uint32_t lane = 0;
    uint64_t context = 0;
    // Position in `History::spaces`.
    std::optional<uint32_t> space;
    // The instruction that called it. This can also be a jump, when a function ends with
    // the call. Then the last instruction before it was over, and the first one that can
    // use what it did.
    uint64_t event = unknown, last = unknown, next = unknown;
    // The memory that it was given, the wanted size, and its result.
    uint64_t pointer = unknown, size = unknown, value = unknown;
};

struct AllocatorCalls
{
    // Those that were wanted, and then those that the emulator carried out itself.
    std::vector<AllocatorFunction> functions;
    // Those of a context have their order. When one of the functions calls another one,
    // only the outer call is here.
    std::vector<AllocatorCall> list;
    // Calls of which the recording tells nothing else.
    uint64_t unknown = 0;
    // Whether there were more than the limit.
    bool is_limited = false;
};

// Throws UnavailableError when the recording has no registers or does not tell which
// instructions follow each other, unless the emulator carried out such functions. Throws
// FormatError and Cancelled.
AllocatorCalls find_allocator_calls(const Store &store,
                                    const std::vector<AllocatorFunction> &functions, size_t limit,
                                    Progress *progress = nullptr);
} // namespace chernobog::trace
