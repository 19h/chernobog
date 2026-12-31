#pragma once
#include "alignment.hpp"
#include "invocations.hpp"
#include "place_counts.hpp"
#include <array>
#include <memory>
#include <tuple>

// What differs between two executions, or between two groups of them. The first side is
// called A and the second one B.
namespace chernobog::trace
{
// How often something happened in the parts of a side.
struct SideCount
{
    uint64_t count = 0;
    // In the part that had the fewest and in the one that had the most.
    uint64_t least = 0, most = 0;
    // How many parts have it at all. The first of them, its first event with it, and the
    // address of this event there.
    uint32_t parts = 0, part = 0;
    uint64_t event = 0, address = 0;
};

enum class Change : uint8_t
{
    same,
    // The parts of a side differ, and those of the other side do not leave their range.
    varies,
    // On side B.
    more,
    less,
    only_a,
    only_b,
    // Something else than the number of times differs.
    other
};
const char *name_of(Change change);
Change find_change(const std::array<SideCount, 2> &sides);

// An address in one of the images of `CommonImages`, or `CommonPlace::outside` of them.
struct CommonAddress
{
    uint32_t image = CommonPlace::outside;
    uint64_t address = 0;

    bool operator<(const CommonAddress &other) const
    {
        return std::tie(image, address) < std::tie(other.image, other.address);
    }
    bool operator==(const CommonAddress &other) const
    {
        return image == other.image && address == other.address;
    }
};

struct ComparedCode
{
    // As `CommonPlaces` numbers it.
    uint32_t place = 0;
    CommonAddress address;
    std::array<SideCount, 2> sides;
    // Where a conditional jump went, see `PlaceCount`. The shares of the parts that tell
    // it, which are those of the jumps that were taken.
    struct Outcomes
    {
        uint64_t taken = 0, passed = 0;
        double least = 1, most = 0;

        bool is_known() const { return taken || passed; }
        double share() const { return double(taken) / double(taken + passed); }
    };
    std::array<Outcomes, 2> outcomes;

    // Whether both sides tell where a conditional jump went.
    bool is_branch() const { return outcomes[0].is_known() && outcomes[1].is_known(); }
};
// Of a conditional jump, by the shares.
Change find_change(const std::array<ComparedCode::Outcomes, 2> &sides);

// The calls that one instruction made to one place.
struct ComparedCall
{
    // The target of the stub of an import is the function in the other image.
    CommonAddress site, target;
    bool is_indirect = false;
    std::array<SideCount, 2> sides;
    // All calls of the instruction.
    std::array<uint64_t, 2> all = {0, 0};
};

// All invocations of a function, apart from those that the recording has only from the
// middle on.
struct ComparedFunction
{
    CommonAddress address;
    std::array<SideCount, 2> sides;
    struct Total
    {
        // Instructions without those of what it called.
        uint64_t instructions = 0;
        // Those that are over in another way than by a return.
        uint64_t left = 0;
        // The most callers around one.
        uint32_t depth = 0;
    };
    std::array<Total, 2> totals;
};

// Compares the parts of two sides. Everything is found when it is wanted for the first
// time, while others wait, and lives as long as the comparison. The functions can be
// called from several threads. They throw UnavailableError and Cancelled.
class Comparison
{
  public:
    using Sides = std::array<std::vector<ComparedPart>, 2>;

    // Every side has a part. The recordings must outlive this.
    Comparison(std::vector<ComparedRecording> recordings, Sides sides, bool by_name,
               Progress *progress = nullptr);

    const CommonPlaces &places() const { return places_; }
    const Sides &sides() const { return sides_; }
    const Store &store(const ComparedPart &part) const { return places_.store(part.recording); }

    // How many instructions the parts of a side have.
    const std::array<uint64_t, 2> &instructions(Progress *progress = nullptr) const;
    // Whether the parts of a side have every instruction that ran, so that what they do
    // not have did not happen there.
    const std::array<bool, 2> &is_complete(Progress *progress = nullptr) const;

    // All instructions that ran on a side, in their order in the images.
    const std::vector<ComparedCode> &code(Progress *progress = nullptr) const;
    // In the order of the sites and targets.
    const std::vector<ComparedCall> &calls(Progress *progress = nullptr) const;
    // In the order of their addresses.
    const std::vector<ComparedFunction> &functions(Progress *progress = nullptr) const;
    // Whether each side has only one part, so that their instructions can be aligned.
    bool is_alignable() const { return sides_[0].size() == 1 && sides_[1].size() == 1; }
    const Alignment &alignment(Progress *progress = nullptr) const;

  private:
    // Something that is found only once.
    template <class Result> struct Once
    {
        std::mutex mutex;
        std::unique_ptr<const Result> result;

        template <class Find> const Result &get(Find find)
        {
            const std::lock_guard lock(mutex);
            if (!result)
                result = std::make_unique<const Result>(find());
            return *result;
        }
    };

    CommonAddress find(const ComparedPart &part, uint64_t event,
                       const std::optional<uint32_t> &space, uint64_t address) const;
    // The function that a call came to, also through the stub of an import.
    CommonAddress find_target(const ComparedPart &part, uint64_t event,
                              const std::optional<uint32_t> &space, uint64_t target,
                              const std::optional<uint64_t> &reached) const;
    std::vector<ComparedCode> compare_code(Progress *progress) const;
    std::vector<ComparedCall> compare_calls(Progress *progress) const;
    std::vector<ComparedFunction> compare_functions(Progress *progress) const;

    const CommonPlaces places_;
    const Sides sides_;
    mutable Once<std::array<uint64_t, 2>> instructions_;
    mutable Once<std::array<bool, 2>> is_complete_;
    mutable Once<std::vector<ComparedCode>> code_;
    mutable Once<std::vector<ComparedCall>> calls_;
    mutable Once<std::vector<ComparedFunction>> functions_;
    mutable Once<Alignment> alignment_;
};
// The part of a recording in which an invocation ran, with everything that it called.
// Throws std::invalid_argument when it has no instruction.
Filter find_part(const Invocation &invocation);
} // namespace chernobog::trace
