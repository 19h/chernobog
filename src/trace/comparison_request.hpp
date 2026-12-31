#pragma once
#include "comparison.hpp"
#include "request_parts.hpp"
#include <deque>

namespace chernobog::trace
{
// Comparisons of attached recordings. A window asks for several tables of the same one,
// and what it has found once is expensive to find again. Belongs to the thread of the
// session.
class Comparisons
{
  public:
    struct Order
    {
        std::vector<std::shared_ptr<const LoadedRecording>> recordings;
        // Their numbers are positions in `recordings`.
        Comparison::Sides sides;
        bool by_name = false;

        bool operator==(const Order &other) const
        {
            return recordings == other.recordings && by_name == other.by_name &&
                   sides == other.sides;
        }
    };
    struct Entry
    {
        Order order;
        // Null until it was made.
        std::shared_ptr<Comparison> comparison;
    };

    // Adds it when it is not known.
    std::shared_ptr<Entry> get(Order order);
    // Forgets those with recordings that the session does not have any more.
    void clean(const Session &session);

  private:
    // The one that was used last is the first one.
    std::deque<std::shared_ptr<Entry>> entries_;
};

Value ask_compare(const Context &context, Options &options);
} // namespace chernobog::trace
