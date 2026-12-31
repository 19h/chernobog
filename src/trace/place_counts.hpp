#pragma once
#include "common_places.hpp"

namespace chernobog::trace
{
struct PlaceCount
{
    // As `CommonPlaces` numbers it.
    uint32_t place = 0;
    uint64_t executions = 0;
    // Only of a conditional jump: how often it went elsewhere, and how often on to
    // the instruction behind it. The recording does not tell about the others.
    uint64_t taken = 0, passed = 0;
    // The first of these events, and where the instruction was then.
    uint64_t first = 0, address = 0;
};
// Counts the instructions at each place, in the order of these numbers. Throws
// UnavailableError and Cancelled.
std::vector<PlaceCount> count_places(const CommonPlaces &places, const ComparedPart &part,
                                     Progress *progress = nullptr);
} // namespace chernobog::trace
