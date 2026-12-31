#pragma once
#include "common_places.hpp"
#include "invocations.hpp"
#include "used_pages.hpp"
#include "value_sets.hpp"
#include <functional>

// Values that functions were called with and gave back, and those that global memory had,
// on two sides of a comparison.
namespace chernobog::trace
{
// An argument of a function, or its result.
struct ComparedArgument
{
    CommonAddress function;
    // Starting at zero, or `result`.
    static constexpr uint8_t result = 4;
    uint8_t number = 0;
    // The register that has it. Null for one on the stack.
    const char *place = nullptr;
    ComparedValues values;
};

// Memory of an image that was used with one size. Larger uses are seen as several ones
// of eight bytes.
struct ComparedMemory
{
    CommonAddress address;
    uint8_t size = 0;
    struct Uses
    {
        uint64_t reads = 0, writes = 0;
    };
    std::array<Uses, 2> uses;
    ComparedValues values;
};
struct MemoryComparison
{
    // In the order of their addresses.
    std::vector<ComparedMemory> memory;
    // How many uses each side has of memory that is in no image. Nothing tells which of
    // that memory is the same.
    std::array<uint64_t, 2> outside = {0, 0};
};

// Tells which numbers are addresses, for the instructions that a reader is at.
class NumberReader
{
  public:
    // Everything must outlive this.
    NumberReader(PlaceReader &places, const UsedPages &used) : places_(places), used_(used) {}

    // `is_whole` tells whether an address can have this size.
    CommonValue read(uint64_t number, bool is_whole);

  private:
    PlaceReader &places_;
    const UsedPages &used_;
    // The last page that was looked for.
    uint64_t page_ = 0;
    bool is_used_ = false;
};

using ComparedSides = std::array<std::vector<ComparedPart>, 2>;
// Finds the function that an invocation came to.
using FindFunction = std::function<CommonAddress(const ComparedPart &, const Invocation &)>;

// The registers and stack slots in which functions of the system have their first
// arguments, whether a function uses them or not. In the order of the functions. Throws
// UnavailableError when a recording has no registers, and Cancelled.
std::vector<ComparedArgument> compare_arguments(const CommonPlaces &places,
                                                const ComparedSides &sides,
                                                const FindFunction &find_function,
                                                Progress *progress = nullptr);
// What the wanted instructions read and wrote. Throws UnavailableError when a recording has
// no memory accesses, and Cancelled.
MemoryComparison compare_memory(const CommonPlaces &places, const ComparedSides &sides,
                                Progress *progress = nullptr);
} // namespace chernobog::trace
