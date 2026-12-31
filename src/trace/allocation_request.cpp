#include "allocation_request.hpp"
#include "allocation_report.hpp"
#include <set>

namespace chernobog::trace
{
namespace
{
// The allocation functions of the database, by their names.
std::vector<AllocatorFunction> find_functions(DatabaseReader &database,
                                              const LoadedRecording &recording, Progress *progress)
{
    const Mapping &mapping = recording.mapping;
    std::vector<AllocatorFunction> functions;
    if (!mapping.is_usable())
        return functions;
    std::set<uint64_t> known;
    for (const auto &[spelling, name] : allocator_spellings())
    {
        const std::optional<uint64_t> address = database.find(spelling);
        if (!address || !known.insert(*address).second)
            continue;
        FilterOrder order;
        order.is_program = true;
        order.addresses = {{*address, *address}};
        try
        {
            functions.push_back({name, *find_allocator(name),
                                 make_filter(order, recording, progress),
                                 mapping.database().format});
        }
        catch (const RequestError &)
        {
            // The recorded program does not have this address, such as one that the
            // database made up for an import.
        }
    }
    return functions;
}

// Adds where the calls are in the database.
void place_calls(AllocationRows &rows, const LoadedRecording &recording, Progress *progress)
{
    const Store &store = recording.store();
    SettingReader settings(store, progress);
    const auto find = [&](uint64_t event) -> Value
    {
        const std::optional<uint64_t> place =
            recording.mapping.is_usable()
                ? recording.mapping.find_address(store.execution(event), settings.setting(event))
                : std::nullopt;
        return place ? Value::address(*place) : Value();
    };
    for (size_t at = 0; at < rows.allocations.size(); ++at)
    {
        const Allocation &allocation = rows.allocations[at];
        Value &row = rows.table.rows[at];
        const bool is_known = allocation.allocated.event != Allocation::unknown;
        const bool is_released = !row.find("end_site")->is_missing();
        row.set("database_site", is_known ? find(allocation.allocated.event) : Value());
        row.set("database_end_site", is_released ? find(allocation.released.event) : Value());
    }
}
} // namespace

Value ask_allocations(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    // Either memory at one address is wanted, or a list.
    const std::optional<uint64_t> address = options.number("owner_of"),
                                  recorded = options.number("recorded_owner_of");
    const bool is_list = !address && !recorded;
    AllocationOrder order;
    order.event = options.number("event");
    FilterOrder calls;
    std::vector<AddressRange> memory;
    if (is_list)
    {
        calls = read_filter(options, attachment.scope);
        memory = options.addresses("memory");
        order.memory = options.addresses("recorded_memory");
        order.states = options.texts("state");
        order.functions = options.texts("function");
        order.least = options.number("least").value_or(0);
        order.from = options.number("from").value_or(0);
        order.limit = read_limit(options, default_allocations);
    }
    options.finish();
    if (!is_list && (!order.event || (recorded && address)))
        throw std::invalid_argument("\"owner_of\" and \"recorded_owner_of\" need \"event\", and "
                                    "do not fit each other");
    if (!memory.empty() && !order.memory.empty())
        throw std::invalid_argument("\"memory\" does not fit \"recorded_memory\"");
    const Mapping &mapping = loaded->mapping;
    if (!memory.empty() && !mapping.is_usable())
        throw RequestError(name_of(mapping.state()), mapping.problem());

    const std::vector<AllocatorFunction> functions =
        find_functions(context.database, *loaded, nullptr);
    Value start = start_answer(attachment);
    AllocationRows rows;
    std::shared_ptr<const Allocations> all;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            all = store.allocations(functions, progress);
            if (!is_list)
            {
                check_event(store, *order.event);
                uint64_t wanted = recorded.value_or(0);
                if (address)
                {
                    const Setting setting = SettingReader(store, progress).setting(*order.event);
                    const std::optional<uint64_t> place =
                        mapping.find_recorded(store.execution(*order.event), setting, *address);
                    if (!place)
                        throw RequestError("unmapped",
                                           "the program does not have this address at this event");
                    wanted = *place;
                }
                rows = describe_allocation_at(store, *all, *order.event, wanted, progress);
            }
            else
            {
                order.calls = make_filter(calls, *loaded, progress);
                const EventMapper mapper(*loaded);
                if (!memory.empty())
                    order.is_wanted = [&](const Allocation &allocation)
                    {
                        // One of both is always known.
                        const Allocation::Call &call =
                            allocation.released.event != Allocation::unknown ? allocation.released
                                                                             : allocation.allocated;
                        const std::optional<uint64_t> place =
                            mapper.find(call.event, allocation.space, allocation.address);
                        return place && has_part_in(allocation, *place, memory);
                    };
                rows = describe_allocations(store, *all, order, progress);
            }
            place_calls(rows, *loaded, progress);
        });
    start.set("count", Value::number(rows.count));
    start.set("bytes", Value::number(rows.bytes));
    start.set("functions", describe_allocators(*all));
    // Calls whose address is not known are not in the list.
    start.set("unplaced", Value::number(all->unplaced_calls()));
    start.set("limited", Value::boolean(all->is_limited()));
    return finish_answer(std::move(start), std::move(rows.table));
}
} // namespace chernobog::trace
