#pragma once
#include "comparison.hpp"
#include "request_parts.hpp"
#include <deque>

// Choosing attached recordings to compare, and the comparisons that were made of them.
namespace chernobog::trace
{
// What is compared, as somebody has asked for it.
struct SidesOrder
{
    // A recording, or some of its executions.
    struct Part
    {
        // Its number in the session, and what people call it.
        uint32_t number = 0;
        std::string title;
        std::shared_ptr<const LoadedRecording> recording;
        // Not used for an invocation.
        Filter filter;
        std::optional<uint64_t> call;
    };
    // Each has a part.
    std::array<std::vector<Part>, 2> sides;
    // Whether images with equal file names are the same.
    bool by_name = false;
};
// The recording with this number, or the active one for zero, and then those that "with"
// names by their numbers, tags or names. Throws a RequestError when one cannot be used now,
// and std::invalid_argument.
std::vector<const Attachment *> read_recordings(const Session &session, uint64_t recording,
                                                Options &options);
// Reads "against", "with", "by_name", "everything", and options for the parts, which begin
// with "a_" or "b_". `recording` is the number of the first one, or zero for the active one.
// Throws a RequestError when a recording cannot be used now, and std::invalid_argument.
SidesOrder read_sides(const Session &session, uint64_t recording, Options &options);
// Takes those that `read_sides` reads, to read them later.
Options take_sides(Options &options);
// Their numbers.
Value list_recordings(const std::vector<SidesOrder::Part> &side);

// Several questions are about the same comparison, and what it has found once is expensive
// to find again. Can be used from several threads.
class Comparisons
{
  public:
    // Makes it when it is not known, which can take long. The result keeps its recordings.
    // Throws std::invalid_argument when a recording does not have the part, UnavailableError
    // and Cancelled.
    std::shared_ptr<const Comparison> get(const SidesOrder &order, Progress *progress = nullptr);
    // Forgets those with recordings that the session does not have any more.
    void clean(const Session &session);

  private:
    struct Key
    {
        std::vector<std::shared_ptr<const LoadedRecording>> recordings;
        // Their numbers are positions in `recordings`.
        Comparison::Sides sides;
        bool by_name = false;

        bool operator==(const Key &other) const
        {
            return recordings == other.recordings && by_name == other.by_name &&
                   sides == other.sides;
        }
    };
    struct Entry
    {
        explicit Entry(Key wanted) : key(std::move(wanted)) {}

        const Key key;
        std::mutex mutex;
        // Null until it was made.
        std::unique_ptr<const Comparison> comparison;
    };
    static Key make_key(const SidesOrder &order, Progress *progress);

    std::mutex mutex_;
    // The one that was used last is the first one.
    std::deque<std::shared_ptr<Entry>> entries_;
};
} // namespace chernobog::trace
