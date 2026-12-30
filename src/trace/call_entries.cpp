#include "call_entries.hpp"
#include <unordered_set>

namespace chernobog::trace
{
namespace
{
class EntryFinder
{
  public:
    EntryFinder(const Store &store, const Filter &filter, Progress *progress)
        : store_(store), all_(store.invocations(progress)), filter_(filter), progress_(progress)
    {
    }

    // Nothing when the invocation has been there before.
    std::optional<CodeEntry> find(uint64_t event)
    {
        const uint64_t number = all_.at(event);
        // The threads or CPUs of these instructions are not known.
        if (!number)
            return std::nullopt;
        if (!seen_.insert(number).second)
            return std::nullopt;
        const Invocation invocation = all_.get(number);
        if (invocation.first == event)
            return CodeEntry{event, number, false};
        if (was_there(invocation, event))
            return std::nullopt;
        return CodeEntry{event, number, true};
    }

  private:
    bool was_there(const Invocation &invocation, uint64_t event) const
    {
        Filter filter = filter_;
        filter.lane = invocation.lane;
        filter.context = invocation.context;
        filter.window.reset();
        filter.begin = invocation.first.value_or(0);
        const Query query(store_, filter, progress_);
        for (std::optional<uint64_t> before = query.previous(event, progress_); before;)
        {
            Progress::check(progress_);
            const uint64_t number = all_.at(*before);
            if (number == invocation.number)
                return true;
            before = query.previous(start_of_call(number, invocation.number).value_or(*before),
                                    progress_);
        }
        return false;
    }

    // The first event of what `caller` has called and in which `number` was.
    std::optional<uint64_t> start_of_call(uint64_t number, uint64_t caller) const
    {
        while (number > caller)
        {
            const Invocation invocation = all_.get(number);
            if (invocation.parent == caller)
                return invocation.first;
            number = invocation.parent;
        }
        return std::nullopt;
    }

    const Store &store_;
    const Invocations &all_;
    const Filter filter_;
    Progress *const progress_;
    std::unordered_set<uint64_t> seen_;
};
} // namespace

CodeEntries find_entries(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                         Progress *progress)
{
    constexpr size_t batch = 256;
    const Query query(store, filter, progress);
    EntryFinder finder(store, filter, progress);
    CodeEntries result;
    for (uint64_t next = from;;)
    {
        const std::vector<uint64_t> events = query.list(next, batch, progress);
        for (const uint64_t event : events)
        {
            Progress::check(progress);
            const std::optional<CodeEntry> entry = finder.find(event);
            if (!entry)
                continue;
            if (result.entries.size() == limit)
            {
                result.next = event;
                return result;
            }
            result.entries.push_back(*entry);
        }
        if (events.size() < batch)
            return result;
        next = events.back() + 1;
    }
}
} // namespace chernobog::trace
