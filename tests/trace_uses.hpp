#pragma once
#include "trace/state.hpp"
#include "trace/store.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

// Checks lists of what used some memory against all uses of it that a test
// knows.
class UseList
{
  public:
    // The whole list, in its order.
    explicit UseList(std::vector<chernobog::trace::MemoryUse> uses) : uses_(std::move(uses)) {}

    // Asks for some part of the list with some kinds of uses. Returns what is
    // wrong, or nothing.
    template <typename Random>
    std::string check(const chernobog::trace::Store &store, uint64_t event,
                      const chernobog::trace::AddressRange &range, bool is_physical,
                      bool is_complete, Random &random) const
    {
        chernobog::trace::MemoryUseOrder order;
        order.has_reads = random.below(4);
        order.has_writes = random.below(4);
        order.has_changes = random.below(4);
        order.has_gaps = random.below(4);
        order.is_backwards = random.below(2);
        order.event = random.below(5) ? random.below(store.events()) : store.events();
        order.limit = size_t(random.below(3) ? random.below(20) : random.below(1000));
        const auto found = store.states().memory_uses(event, range, is_physical, order);
        const auto wanted = select(order, store.events());
        const std::string text = std::string(order.is_backwards ? "before " : "from ") +
                                 std::to_string(order.event) + " with a limit of " +
                                 std::to_string(order.limit) + ": ";
        if (found.is_complete != is_complete)
            return text + "wrong about whether it is complete";
        for (size_t at = 0; at < std::min(found.uses.size(), wanted.uses.size()); ++at)
            if (!is_same(found.uses[at], wanted.uses[at]))
                return text + "use " + std::to_string(at) + " is " + show(found.uses[at]) +
                       " instead of " + show(wanted.uses[at]);
        if (found.uses.size() != wanted.uses.size())
            return text + std::to_string(found.uses.size()) + " uses instead of " +
                   std::to_string(wanted.uses.size());
        if (found.next != wanted.next)
            return text + "it goes on at " + show(found.next) + " instead of " + show(wanted.next);
        return {};
    }

  private:
    using MemoryUse = chernobog::trace::MemoryUse;

    chernobog::trace::MemoryUses select(const chernobog::trace::MemoryUseOrder &order,
                                        uint64_t events) const
    {
        chernobog::trace::MemoryUses selected;
        std::vector<MemoryUse> &uses = selected.uses;
        for (const MemoryUse &use : uses_)
        {
            const bool is_wanted = use.kind == MemoryUse::Kind::read     ? order.has_reads
                                   : use.kind == MemoryUse::Kind::write  ? order.has_writes
                                   : use.kind == MemoryUse::Kind::change ? order.has_changes
                                                                         : order.has_gaps;
            // Without an event it happened after the last one.
            const bool is_before = use.event ? *use.event < order.event : order.event >= events;
            const bool is_there =
                order.is_backwards ? is_before : !use.event || *use.event >= order.event;
            if (is_wanted && is_there)
                uses.push_back(use);
        }
        if (order.is_backwards)
            std::reverse(uses.begin(), uses.end());
        // Whether the list can go on here with another question.
        const auto is_cut = [&](size_t at)
        {
            if (at && uses[at].event == uses[at - 1].event)
                return false;
            return order.is_backwards ? !at || uses[at - 1].event : uses[at].event.has_value();
        };
        size_t end = std::min(order.limit, uses.size());
        while (end < uses.size() && !is_cut(end))
            ++end;
        if (end < uses.size())
            selected.next = !order.is_backwards ? uses[end].event
                            : end               ? uses[end - 1].event
                                                : order.event;
        uses.resize(end);
        if (order.is_backwards)
            std::reverse(uses.begin(), uses.end());
        return selected;
    }
    static bool is_same(const MemoryUse &first, const MemoryUse &second)
    {
        return first.kind == second.kind && first.event == second.event &&
               first.address == second.address && first.physical == second.physical &&
               first.size == second.size && first.bytes == second.bytes;
    }
    static std::string show(const std::optional<uint64_t> &number)
    {
        return number ? std::to_string(*number) : "nothing";
    }
    static std::string show(const MemoryUse &use)
    {
        return "kind " + std::to_string(unsigned(use.kind)) + " at " + show(use.event) +
               " with address " + show(use.address) + ", physical " + show(use.physical) +
               ", size " + show(use.size) + " and " + std::to_string(use.bytes.size()) + " bytes";
    }

    std::vector<MemoryUse> uses_;
};
