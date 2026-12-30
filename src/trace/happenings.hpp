#pragma once
#include "history.hpp"

namespace chernobog::trace
{
// Something that happened between two instructions of a lane.
struct Happening
{
    // Keeps the event alive.
    std::shared_ptr<const Section> section;
    const rxt::Event *event = nullptr;
    Kind kind = Kind::gap;
};

// What happened directly before and after an instruction, in its order. When
// another context goes on after an instruction, everything that still happened
// to its own context comes after it. Everything else comes before the next
// instruction, unless there is none.
struct Happenings
{
    std::vector<Happening> before, after;
};
// An event that exists.
Happenings find_happenings(const Store &store, uint64_t event);

// A flag for each instruction of a chunk with an outcome of `kinds` or with
// something of `kinds` directly before or after it.
std::vector<uint8_t> flag_happenings(const Store &store, size_t segment,
                                     const std::shared_ptr<const Section> &section, KindSet kinds);
} // namespace chernobog::trace
