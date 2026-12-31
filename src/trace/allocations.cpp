#include "allocations.hpp"
#include "history.hpp"
#include "mapping.hpp"
#include <algorithm>
#include <map>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t unknown = Allocation::unknown;

using Space = std::optional<uint32_t>;

// The memory in which an address is. All address spaces of a machine have the same
// kernel.
Space memory_of(const Store &store, const Space &space, uint64_t address)
{
    if (!space || !store.history().spaces()[*space].translation())
        return space;
    const rxt::Isa isa = store.recording().config().architecture.isa;
    return is_shared_half(isa, address) ? std::nullopt : space;
}

// An event, and what it finds.
struct Place
{
    uint64_t event = 0;
    uint32_t lane = 0;
    Space space;
};
Place place_of(const Store &store, uint64_t event)
{
    return {event, store.segments()[store.segment_of(event)].lane,
            SettingReader(store).setting(event).space};
}

// The last instruction that a process ran before another one separated from it. Nothing
// when the other one has not got its memory from there.
std::optional<Place> origin_of(const Store &store, const Place &place)
{
    const std::vector<rxt::Lane> &lanes = store.recording().lanes();
    const AddressSpace::OfProcess *const process =
        place.space ? store.history().spaces()[*place.space].process() : nullptr;
    const std::optional<rxt::Origin> &origin = lanes[place.lane].origin;
    if (!process || !process->is_copy || !origin || !origin->instruction)
        return std::nullopt;
    const auto lane = std::find_if(lanes.begin(), lanes.end(), [&](const rxt::Lane &entry)
                                   { return entry.id == origin->lane; });
    if (lane == lanes.end())
        return std::nullopt;
    const std::optional<uint64_t> event =
        store.event_of(uint32_t(lane - lanes.begin()), origin->instruction - 1);
    return event ? std::optional<Place>(place_of(store, *event)) : std::nullopt;
}

uint64_t bytes_of(const Allocation &allocation)
{
    return allocation.size == unknown || !allocation.size ? 1 : allocation.size;
}

// What another process has when it separates from the one with the allocation.
Allocation inherit(Allocation allocation, const Place &process)
{
    allocation.lane = process.lane;
    allocation.space = process.space;
    allocation.is_inherited = true;
    allocation.end = Allocation::End::none;
    allocation.last = unknown;
    allocation.released = {};
    return allocation;
}
} // namespace

const char *name_of(Allocation::End end)
{
    constexpr const char *names[] = {"allocated", "released", "resized", "replaced"};
    return names[size_t(end)];
}

// Makes allocations from calls.
class Allocations::Linker
{
  public:
    Linker(Allocations &result, const std::vector<AllocatorCall> &calls, Progress *progress)
        : result_(result), store_(result.store_), calls_(calls), progress_(progress)
    {
    }

    void link()
    {
        for (const Change &change : find_changes())
        {
            Progress::check(progress_);
            if (change.is_release)
                release(calls_[change.call]);
            else
                allocate(calls_[change.call]);
        }
        find_inherited();
    }

  private:
    // Instead of a position in the list.
    static constexpr size_t nothing = ~size_t(0);

    // What a program has in some memory, by its address, as positions in the list.
    struct Memory
    {
        std::map<uint64_t, size_t> there;
        // Whatever was given out or came back.
        std::unordered_set<uint64_t> seen;
    };
    // Memory was given out, or came back.
    struct Change
    {
        uint64_t event = 0;
        // Position in `calls_`.
        size_t call = 0;
        bool is_release = false;
    };

    AllocatorRule::Kind kind_of(const AllocatorCall &call) const
    {
        return result_.functions_[call.function].rule.kind;
    }

    // In the order of their events.
    std::vector<Change> find_changes()
    {
        std::vector<Change> changes;
        for (size_t at = 0; at < calls_.size(); ++at)
        {
            const AllocatorCall &call = calls_[at];
            const AllocatorRule::Kind kind = kind_of(call);
            const bool is_release = kind == AllocatorRule::Kind::release;
            // When memory cannot get another size, it stays as it is. The size zero gives
            // it back.
            const bool is_kept = kind == AllocatorRule::Kind::resize && !call.value && call.size;
            const bool has_pointer = call.pointer && call.pointer != unknown;
            if (kind != AllocatorRule::Kind::allocate && has_pointer && !is_kept)
                changes.push_back({call.event, at, true});
            if ((is_release ? call.pointer : call.value) == unknown)
                ++result_.unplaced_;
            else if (!is_release && call.value)
                changes.push_back({call.next, at, false});
        }
        // An instruction can find memory and give it back.
        std::stable_sort(changes.begin(), changes.end(),
                         [](const Change &one, const Change &other)
                         {
                             return std::tie(one.event, one.is_release) <
                                    std::tie(other.event, other.is_release);
                         });
        return changes;
    }

    void allocate(const AllocatorCall &call)
    {
        Allocation allocation;
        allocation.address = call.value;
        allocation.size = call.size;
        allocation.begin = call.next;
        allocation.allocated = {call.event, call.function};
        allocation.lane = call.lane;
        allocation.space = memory_of(store_, call.space, call.value);
        Memory &memory = memories_[allocation.space];
        // Nothing of what is there overlaps, except that something can be a part of
        // something else.
        const auto after = memory.there.upper_bound(allocation.address);
        size_t whole = nothing;
        for (size_t number = after == memory.there.begin() ? nothing : std::prev(after)->second;
             number != nothing; number = wholes_[number])
        {
            const Allocation &old = result_.list_[number];
            const auto entry = memory.there.find(old.address);
            const bool is_known = entry != memory.there.end() && entry->second == number;
            if (!is_known || !old.contains(allocation.address))
                continue;
            if (!is_part(allocation, old))
                replace(memory, entry, call.event);
            else if (whole == nothing)
                whole = number;
        }
        for (auto other = after; other != memory.there.end() &&
                                 other->first - allocation.address < bytes_of(allocation);)
            other = replace(memory, other, call.event);
        memory.there[allocation.address] = add(allocation, whole);
        memory.seen.insert(allocation.address);
    }

    // Whether one function can have divided what it got from another one.
    static bool is_part(const Allocation &allocation, const Allocation &whole)
    {
        return whole.address < allocation.address &&
               whole.contains(allocation.address + (bytes_of(allocation) - 1)) &&
               whole.allocated.function != allocation.allocated.function;
    }

    std::map<uint64_t, size_t>::iterator
    replace(Memory &memory, std::map<uint64_t, size_t>::iterator old, uint64_t call)
    {
        Allocation &allocation = result_.list_[old->second];
        allocation.end = Allocation::End::replaced;
        // Another thread can have called before this one had it.
        allocation.last = std::max(call, allocation.begin);
        return memory.there.erase(old);
    }

    size_t add(const Allocation &allocation, size_t whole)
    {
        result_.list_.push_back(allocation);
        wholes_.push_back(whole);
        return wholes_.size() - 1;
    }

    void release(const AllocatorCall &call)
    {
        const Space space = memory_of(store_, call.space, call.pointer);
        Memory &memory = memories_[space];
        const auto known = memory.there.find(call.pointer);
        size_t number = nothing;
        if (known != memory.there.end())
        {
            number = known->second;
            memory.there.erase(known);
        }
        else
        {
            Allocation allocation;
            allocation.address = call.pointer;
            allocation.lane = call.lane;
            allocation.space = space;
            allocation.is_repeated = !memory.seen.insert(call.pointer).second;
            number = add(allocation, nothing);
        }
        Allocation &allocation = result_.list_[number];
        allocation.end = kind_of(call) == AllocatorRule::Kind::resize ? Allocation::End::resized
                                                                      : Allocation::End::released;
        allocation.last = call.event;
        allocation.released = {call.event, call.function};
    }

    // Finds what processes released that were forked after the allocation.
    void find_inherited()
    {
        const std::vector<rxt::Lane> &lanes = store_.recording().lanes();
        if (std::none_of(lanes.begin(), lanes.end(),
                         [](const rxt::Lane &lane) { return lane.origin.has_value(); }))
            return;
        std::unordered_map<uint64_t, std::vector<size_t>> by_address;
        std::vector<Allocation> &list = result_.list_;
        for (size_t at = 0; at < list.size(); ++at)
            if (list[at].begin != unknown)
                by_address[list[at].address].push_back(at);
        std::map<std::pair<uint32_t, Space>, std::optional<Place>> origins;
        for (Allocation &allocation : list)
        {
            Progress::check(progress_);
            const auto same = by_address.find(allocation.address);
            if (allocation.begin != unknown || allocation.is_repeated || same == by_address.end())
                continue;
            const Allocation *known = nullptr;
            for (std::optional<Place> place =
                     Place{allocation.last, allocation.lane, allocation.space};
                 place && !known;)
            {
                const auto [origin, is_new] = origins.try_emplace({place->lane, place->space});
                if (is_new)
                    origin->second = origin_of(store_, *place);
                place = origin->second;
                for (const size_t at : same->second)
                    if (place && list[at].space == place->space && list[at].is_there(place->event))
                        known = &list[at];
            }
            if (!known)
                continue;
            allocation.size = known->size;
            allocation.begin = known->begin;
            allocation.allocated = known->allocated;
            allocation.is_inherited = true;
        }
    }

    Allocations &result_;
    const Store &store_;
    const std::vector<AllocatorCall> &calls_;
    Progress *const progress_;
    std::map<Space, Memory> memories_;
    // For everything in the list, the position of what it was a part of.
    std::vector<size_t> wholes_;
};

Allocations::Allocations(const Store &store, std::vector<AllocatorFunction> functions,
                         Progress *progress)
    : store_(store), wanted_(functions.size())
{
    AllocatorCalls calls = find_allocator_calls(store, functions, most_calls, progress);
    functions_ = std::move(calls.functions);
    unplaced_ = calls.unknown;
    is_limited_ = calls.is_limited;
    calls_.resize(functions_.size());
    for (const AllocatorCall &call : calls.list)
        ++calls_[call.function];
    Linker(*this, calls.list, progress).link();
}

std::optional<FoundAllocation> Allocations::find(uint64_t event, uint64_t address,
                                                 Progress *progress) const
{
    store_.history(progress);
    const Place start = place_of(store_, event);
    for (std::optional<Place> place = start; place; place = origin_of(store_, *place))
    {
        Progress::check(progress);
        const Space memory = memory_of(store_, place->space, address);
        const Allocation *there = nullptr, *before = nullptr;
        for (const Allocation &allocation : list_)
        {
            if (allocation.space != memory || allocation.is_repeated ||
                !allocation.contains(address))
                continue;
            // A part is younger than the whole. What was allocated in the recording tells
            // more.
            if (allocation.is_there(place->event))
                there = !there || allocation.begin != unknown ? &allocation : there;
            else if (allocation.last < place->event && (!before || before->last < allocation.last))
                before = &allocation;
        }
        if (!there && !before)
            continue;
        const bool is_inherited = there && place->lane != start.lane;
        return FoundAllocation{is_inherited ? inherit(*there, start)
                               : there      ? *there
                                            : *before,
                               there != nullptr};
    }
    return std::nullopt;
}

std::vector<Allocation> Allocations::there(uint64_t event, Progress *progress) const
{
    store_.history(progress);
    const Place start = place_of(store_, event);
    std::vector<Allocation> result;
    // Addresses that were used after a process had separated.
    std::unordered_set<uint64_t> used;
    for (std::optional<Place> place = start; place;)
    {
        std::vector<uint64_t> seen;
        for (const Allocation &allocation : list_)
        {
            Progress::check(progress);
            if (allocation.is_repeated ||
                allocation.space != memory_of(store_, place->space, allocation.address))
                continue;
            const bool is_there = allocation.is_there(place->event);
            if (is_there && !used.count(allocation.address))
                result.push_back(place->lane == start.lane ? allocation
                                                           : inherit(allocation, start));
            if (is_there || allocation.last < place->event)
                seen.push_back(allocation.address);
        }
        used.insert(seen.begin(), seen.end());
        place = origin_of(store_, *place);
    }
    return result;
}
} // namespace chernobog::trace
