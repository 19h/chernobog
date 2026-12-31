#include "allocation_report.hpp"
#include "invocation_report.hpp"
#include "options.hpp"
#include "report_parts.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t unknown = Allocation::unknown;
constexpr const char *released_again = "released-again";

const std::vector<std::string> columns = {"address",
                                          "size",
                                          "state",
                                          "from",
                                          "until",
                                          "function",
                                          "call",
                                          "site",
                                          "site_module",
                                          "site_offset",
                                          "invocation",
                                          "end_function",
                                          "end_site",
                                          "end_site_module",
                                          "end_site_offset",
                                          "end_invocation",
                                          "inherited",
                                          "lane",
                                          "process",
                                          "context"};

Value describe_event(uint64_t event) { return event == unknown ? Value() : Value::number(event); }

class AllocationDescriber
{
  public:
    AllocationDescriber(const Store &store, const Allocations &all, Progress *progress)
        : store_(store), all_(all), places_(store, progress), settings_(store, progress),
          calls_(store.recording().config().has(rxt::Capability::transitions)
                     ? &store.invocations(progress)
                     : nullptr)
    {
    }

    void add(AllocationRows &rows, const Allocation &allocation)
    {
        const bool is_released = allocation.end == Allocation::End::released ||
                                 allocation.end == Allocation::End::resized;
        const Allocation::Call &first =
            allocation.allocated.event != unknown ? allocation.allocated : allocation.released;
        Value row = Value::object();
        row.set("address", Value::address(allocation.address));
        row.set("size", describe_event(allocation.size));
        row.set("state", Value::text(state_of(allocation)));
        row.set("from", describe_event(allocation.begin));
        row.set("until", describe_event(allocation.last));
        set_call(row, "", allocation.allocated, allocation.allocated.event != unknown);
        row.set("call", describe_event(allocation.allocated.event));
        set_call(row, "end_", allocation.released, is_released);
        row.set("inherited", Value::boolean(allocation.is_inherited));
        row.set("lane", Value::number(allocation.lane));
        row.set("process", describe_process(places_.history(), allocation.space));
        row.set("context", describe_context(store_.execution(first.event).context));
        rows.table.rows.push_back(std::move(row));
        rows.allocations.push_back(allocation);
    }

  private:
    void set_call(Value &row, const std::string &prefix, const Allocation::Call &call,
                  bool is_known)
    {
        std::optional<uint64_t> site;
        std::optional<uint32_t> space;
        Value name, invocation;
        if (is_known)
        {
            name = Value::text(all_.functions()[call.function].name);
            site = store_.execution(call.event).form->address;
            space = settings_.setting(call.event).space;
            if (calls_)
                invocation = describe_number(calls_->begun_by(call.event));
        }
        row.set(prefix + "function", std::move(name));
        places_.set(row, prefix + "site", is_known ? call.event : 0, space, site);
        row.set(prefix + "invocation", std::move(invocation));
    }

    const Store &store_;
    const Allocations &all_;
    const CallPlaces places_;
    SettingReader settings_;
    // Null when the recording cannot have them.
    const Invocations *const calls_;
};

class AllocationChooser
{
  public:
    AllocationChooser(const Store &store, const Allocations &all, const AllocationOrder &order,
                      Progress *progress)
        : store_(store), all_(all), order_(order), places_(store, progress),
          settings_(store, progress)
    {
        const std::vector<std::string> states = {
            name_of(Allocation::End::none), name_of(Allocation::End::released),
            name_of(Allocation::End::resized), name_of(Allocation::End::replaced), released_again};
        for (const std::string &state : order.states)
            if (std::find(states.begin(), states.end(), state) == states.end())
                throw std::invalid_argument("\"" + state +
                                            "\" is not one of allocated, released, resized, "
                                            "replaced, released-again");
    }

    bool has(const Allocation &allocation)
    {
        const auto is_in = [](const std::vector<std::string> &wanted, const std::string &name)
        { return wanted.empty() || std::find(wanted.begin(), wanted.end(), name) != wanted.end(); };
        const bool is_known = allocation.allocated.event != unknown;
        return (!order_.least || (allocation.size != unknown && allocation.size >= order_.least)) &&
               has_memory(allocation) && is_in(order_.states, state_of(allocation)) &&
               (order_.functions.empty() ||
                (is_known &&
                 is_in(order_.functions, all_.functions()[allocation.allocated.function].name))) &&
               has_call(is_known ? allocation.allocated.event : allocation.released.event) &&
               (!order_.is_wanted || order_.is_wanted(allocation));
    }

  private:
    bool has_memory(const Allocation &allocation) const
    {
        return order_.memory.empty() || has_part_in(allocation, allocation.address, order_.memory);
    }

    bool has_call(uint64_t event)
    {
        const Filter &filter = order_.calls;
        if (event < filter.begin || event >= filter.end)
            return false;
        const bool has_place =
            !filter.addresses.empty() || !filter.images.empty() || !filter.spaces.empty();
        if (!filter.lane && !filter.context && !filter.window && !has_place)
            return true;
        const Execution execution = store_.execution(event);
        return (!filter.lane || execution.lane == *filter.lane) &&
               (!filter.context || execution.context == *filter.context) &&
               (!filter.window || execution.window == *filter.window) &&
               (!has_place || places_.has(filter, event, settings_.setting(event).space,
                                          execution.form->address));
    }

    const Store &store_;
    const Allocations &all_;
    const AllocationOrder &order_;
    const CallPlaces places_;
    SettingReader settings_;
};
} // namespace

bool has_part_in(const Allocation &allocation, uint64_t address,
                 const std::vector<AddressRange> &ranges)
{
    const uint64_t last =
        address + (allocation.size == unknown || !allocation.size ? 0 : allocation.size - 1);
    return std::any_of(ranges.begin(), ranges.end(), [&](const AddressRange &range)
                       { return range.first <= last && address <= range.last; });
}

std::string state_of(const Allocation &allocation)
{
    return allocation.is_repeated ? released_again : name_of(allocation.end);
}

AllocationRows describe_allocations(const Store &store, const Allocations &all,
                                    const AllocationOrder &order, Progress *progress)
{
    if (order.event)
        check_event(store, *order.event);
    AllocationRows rows;
    rows.table.columns = columns;
    AllocationChooser chooser(store, all, order, progress);
    AllocationDescriber describer(store, all, progress);
    std::vector<Allocation> there;
    if (order.event)
        there = all.there(*order.event, progress);
    for (const Allocation &allocation : order.event ? there : all.list())
    {
        Progress::check(progress);
        if (!chooser.has(allocation))
            continue;
        if (rows.count >= order.from && rows.allocations.size() < order.limit)
            describer.add(rows, allocation);
        ++rows.count;
        if (allocation.size != unknown)
            rows.bytes += allocation.size;
    }
    if (order.from < rows.count && rows.count - order.from > rows.allocations.size())
        rows.table.next = Value::number(order.from + rows.allocations.size());
    return rows;
}

AllocationRows describe_allocation_at(const Store &store, const Allocations &all, uint64_t event,
                                      uint64_t address, Progress *progress)
{
    check_event(store, event);
    AllocationRows rows;
    rows.table.columns = columns;
    rows.table.columns.insert(rows.table.columns.end(), {"there", "offset"});
    const std::optional<FoundAllocation> found = all.find(event, address, progress);
    if (!found)
        return rows;
    AllocationDescriber(store, all, progress).add(rows, found->allocation);
    Value &row = rows.table.rows.back();
    row.set("there", Value::boolean(found->is_there));
    row.set("offset", Value::number(address - found->allocation.address));
    rows.count = 1;
    rows.bytes = found->allocation.size == unknown ? 0 : found->allocation.size;
    return rows;
}

void set_facts(Value &result, const Allocations &all, const AllocationRows &rows)
{
    result.set("count", Value::number(rows.count));
    result.set("bytes", Value::number(rows.bytes));
    result.set("functions", describe_allocators(all));
    // Calls whose address is not known are not in the list.
    result.set("unplaced", Value::number(all.unplaced_calls()));
    result.set("limited", Value::boolean(all.is_limited()));
}

Value describe_allocators(const Allocations &all)
{
    Value list = Value::list();
    for (size_t at = 0; at < all.functions().size(); ++at)
    {
        if (!all.calls()[at])
            continue;
        const AllocatorFunction &function = all.functions()[at];
        Value entry = Value::object();
        entry.set("name", Value::text(function.name));
        entry.set("kind", Value::text(name_of(function.rule.kind)));
        entry.set("calls", Value::number(all.calls()[at]));
        entry.set("emulated", Value::boolean(at >= all.wanted_functions()));
        list.push(std::move(entry));
    }
    return list;
}
} // namespace chernobog::trace
