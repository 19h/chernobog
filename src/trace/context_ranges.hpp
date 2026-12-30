#pragma once
#include "invocations.hpp"
#include <map>

namespace chernobog::trace
{
// Events from `begin` to before `end`.
struct EventRange
{
    uint64_t begin = 0, end = 0;

    bool operator==(const EventRange &other) const
    {
        return begin == other.begin && end == other.end;
    }
};

// Parts of the execution of some threads or CPUs. The events of a part that other
// ones had do not belong to it.
class ContextRanges
{
  public:
    // While the invocation went on, with everything that it called.
    void add(const Invocation &invocation);
    void add(uint32_t lane, uint64_t context, EventRange range);

    bool empty() const { return ranges_.empty(); }
    // The parts of a context that have some of the events. They ascend and have no
    // events in common.
    std::vector<EventRange> within(uint32_t lane, uint64_t context, const EventRange &events) const;
    // Whether any context of a lane has some of the events.
    bool meets(uint32_t lane, const EventRange &events) const;

    bool operator==(const ContextRanges &other) const { return ranges_ == other.ranges_; }

  private:
    // By lane and context. In ascending order, without common events and with gaps
    // between them.
    std::map<std::pair<uint32_t, uint64_t>, std::vector<EventRange>> ranges_;
};
} // namespace chernobog::trace
