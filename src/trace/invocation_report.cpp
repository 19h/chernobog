#include "invocation_report.hpp"
#include "call_entries.hpp"
#include "options.hpp"
#include "report_parts.hpp"
#include "rxt/system.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
const std::vector<std::string> call_columns = {
    "invocation", "caller",         "depth",          "kind",
    "end",        "certain",        "reason",         "mixed",
    "lane",       "process",        "context",        "call",
    "site",       "site_module",    "site_offset",    "indirect",
    "first",      "address",        "module",         "offset",
    "reached",    "reached_module", "reached_offset", "emulated",
    "last",       "next",           "instructions",   "own",
    "calls"};

class CallReader
{
  public:
    CallReader(const Store &store, Progress *progress)
        : store_(store), all_(store.invocations(progress)), places_(store, progress),
          settings_(store)
    {
    }

    const Invocations &all() const { return all_; }

    void add(CallRows &rows, const Invocation &call)
    {
        // The system of a machine can have a space of its own.
        const std::optional<uint32_t> space =
            call.first ? settings_.setting(*call.first).space : call.space;
        rows.table.rows.push_back(describe(call, space));
        rows.calls.push_back(call);
        rows.spaces.push_back(space);
    }

  private:
    // `space` is that of the first instruction.
    Value describe(const Invocation &call, const std::optional<uint32_t> &space)
    {
        Value row = Value::object();
        row.set("invocation", Value::number(call.number));
        row.set("caller", call.parent ? Value::number(call.parent) : Value());
        row.set("depth", Value::number(call.depth));
        row.set("kind", Value::text(name_of(call.kind)));
        row.set("end", Value::text(name_of(call.end)));
        row.set("certain", Value::boolean(call.is_certain()));
        row.set("reason", call.is_certain() ? Value() : Value::text(trace::describe(call.doubt)));
        row.set("mixed", Value::boolean(call.is_mixed));
        row.set("lane", Value::number(call.lane));
        row.set("process", describe_process(places_.history(), call.space));
        row.set("context", describe_context(call.context));
        row.set("call", describe_number(call.caller));
        places_.set(row, "site", call.caller.value_or(0), call.space, call.site);
        row.set("indirect",
                call.kind == Invocation::Kind::call ? Value::boolean(call.is_indirect) : Value());
        row.set("first", describe_number(call.first));
        places_.set(row, "address", call.first.value_or(0), space, call.target);
        places_.set(row, "reached", call.first.value_or(0), space, call.reached);
        row.set("emulated", describe_emulated(call));
        row.set("last", describe_number(call.last));
        row.set("next", describe_number(all_.came_back_at(call)));
        row.set("instructions", Value::number(call.instructions));
        row.set("own", Value::number(call.own));
        row.set("calls", Value::number(call.calls));
        return row;
    }

    // What the emulator has carried out itself instead of a function.
    Value describe_emulated(const Invocation &call) const
    {
        if (call.kind != Invocation::Kind::call || call.first)
            return {};
        // Both come before the next instruction, unless others run in between.
        std::optional<rxt::CallEvent> called;
        std::optional<rxt::ReturnEvent> returned;
        const auto read = [&](const std::vector<Happening> &happenings)
        {
            for (const Happening &happening : happenings)
            {
                if (happening.kind != Kind::system_call && happening.kind != Kind::system_return)
                    continue;
                const std::optional<rxt::SystemEvent> event =
                    rxt::decode_system_event(*happening.event);
                const auto *const start = event ? std::get_if<rxt::CallEvent>(&*event) : nullptr;
                const auto *const end = event ? std::get_if<rxt::ReturnEvent>(&*event) : nullptr;
                if (start && start->context == call.context && !called)
                    called = *start;
                if (end && end->context == call.context && called && !returned)
                    returned = *end;
            }
        };
        read(find_happenings(store_, *call.caller).after);
        const std::optional<uint64_t> following =
            store_.event_of(call.lane, store_.instruction_of(*call.caller) + 1);
        if (following && !returned)
            read(find_happenings(store_, *following).before);
        if (!called)
            return {};
        if (call.next && call.next != following && !returned)
            read(find_happenings(store_, *call.next).before);
        Value arguments = Value::list();
        for (const uint64_t argument : called->arguments)
            arguments.push(Value::address(argument));
        Value result = Value::object();
        result.set("name", called->name.empty() ? Value() : Value::text(called->name));
        result.set("arguments", std::move(arguments));
        result.set("value", returned ? Value::address(returned->value) : Value());
        return result;
    }

    const Store &store_;
    const Invocations &all_;
    const CallPlaces places_;
    SettingReader settings_;
};

// Says that rows go on at a position when there are more.
void set_next(Table &table, uint64_t from, uint64_t count)
{
    if (from < count && count - from > table.rows.size())
        table.next = Value::number(from + table.rows.size());
}

// Whether a filter for code has an address of a call.
class CodeChoice
{
  public:
    CodeChoice(const CallPlaces &places, const Filter &filter) : places_(places), filter_(filter) {}

    bool has_all() const
    {
        return filter_.addresses.empty() && filter_.images.empty() && filter_.spaces.empty();
    }
    bool has(const CallEdge &edge, std::optional<uint64_t> address) const
    {
        if (!address || !is_in(filter_.spaces, edge.space))
            return false;
        if (!filter_.images.empty())
        {
            const std::optional<uint32_t> image = places_.image(edge.first, edge.space, *address);
            if (!is_in(filter_.images, image))
                return false;
            *address -= places_.history().images()[*image].module.base;
        }
        const std::vector<AddressRange> &ranges = filter_.addresses;
        return ranges.empty() ||
               std::any_of(ranges.begin(), ranges.end(), [&](const AddressRange &range)
                           { return range.first <= *address && *address <= range.last; });
    }

  private:
    static bool is_in(const std::vector<uint32_t> &wanted, const std::optional<uint32_t> &number)
    {
        return wanted.empty() ||
               (number && std::find(wanted.begin(), wanted.end(), *number) != wanted.end());
    }

    const CallPlaces &places_;
    const Filter &filter_;
};
} // namespace

std::optional<uint32_t> CallPlaces::image(uint64_t event, const std::optional<uint32_t> &space,
                                          uint64_t address) const
{
    const uint32_t lane = store_.segments()[store_.segment_of(event)].lane;
    return history_.find_image(lane, store_.instruction_of(event), space, address);
}

void CallPlaces::set(Value &row, const std::string &name, uint64_t event,
                     const std::optional<uint32_t> &space,
                     const std::optional<uint64_t> &address) const
{
    const std::optional<uint32_t> found = address ? image(event, space, *address) : std::nullopt;
    const std::string prefix = name == "address" ? "" : name + "_";
    row.set(name, address ? Value::address(*address) : Value());
    row.set(prefix + "module", describe_number(found));
    row.set(prefix + "offset",
            found ? Value::address(*address - history_.images()[*found].module.base) : Value());
}

CallRows describe_calls_around(const Store &store, uint64_t event, Progress *progress)
{
    check_event(store, event);
    CallReader reader(store, progress);
    CallRows rows;
    rows.table.columns = call_columns;
    uint64_t number = reader.all().at(event);
    if (!number)
        throw UnavailableError("the recording does not tell threads or CPUs apart");
    while (number)
    {
        Progress::check(progress);
        const Invocation call = reader.all().get(number);
        reader.add(rows, call);
        number = call.parent;
    }
    return rows;
}

CallRows describe_call(const Store &store, uint64_t invocation, Progress *progress)
{
    CallReader reader(store, progress);
    CallRows rows;
    rows.table.columns = call_columns;
    reader.add(rows, reader.all().get(invocation));
    return rows;
}

CallRows describe_calls_by(const Store &store, uint64_t invocation, uint64_t from, size_t limit,
                           Progress *progress)
{
    CallReader reader(store, progress);
    CallRows rows;
    rows.table.columns = call_columns;
    const uint64_t count = reader.all().get(invocation).calls;
    for (const Invocation &call : reader.all().called_by(invocation, from, limit, progress))
    {
        Progress::check(progress);
        reader.add(rows, call);
    }
    set_next(rows.table, from, count);
    return rows;
}

CallRows describe_first_calls(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                              Progress *progress)
{
    CallReader reader(store, progress);
    CallRows rows;
    rows.table.columns = call_columns;
    std::vector<Invocation> calls = reader.all().without_caller(filter.lane, filter.context);
    if (filter.window || filter.begin || filter.end < store.events())
    {
        Filter wanted;
        wanted.window = filter.window;
        wanted.begin = filter.begin;
        wanted.end = filter.end;
        const auto is_outside = [&](const Invocation &call)
        {
            wanted.lane = call.lane;
            wanted.context = call.context;
            const std::optional<uint64_t> inside =
                call.first ? Query(store, wanted, progress).next(*call.first, progress)
                           : std::nullopt;
            return !inside || *inside > *call.last;
        };
        calls.erase(std::remove_if(calls.begin(), calls.end(), is_outside), calls.end());
    }
    for (uint64_t at = from; at < calls.size() && rows.calls.size() < limit; ++at)
    {
        Progress::check(progress);
        reader.add(rows, calls[size_t(at)]);
    }
    set_next(rows.table, from, calls.size());
    return rows;
}

CallRows describe_calls_of(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                           Progress *progress)
{
    const CodeEntries found = find_entries(store, filter, from, limit, progress);
    CallReader reader(store, progress);
    CallRows rows;
    rows.table.columns = {"event", "entered"};
    rows.table.columns.insert(rows.table.columns.end(), call_columns.begin(), call_columns.end());
    for (const CodeEntry &entry : found.entries)
    {
        Progress::check(progress);
        const Invocation call = reader.all().get(entry.invocation);
        reader.add(rows, call);
        Value &row = rows.table.rows.back();
        row.set("event", Value::number(entry.event));
        row.set("entered", Value::text(entry.is_jump ? "jump" : name_of(call.kind)));
    }
    rows.table.next = describe_number(found.next);
    return rows;
}

namespace
{
// Whether all places of a call belong to modules.
bool is_in_modules(const CallEdge &edge, const CallPlaces &places)
{
    for (const std::optional<uint64_t> &address :
         {std::optional<uint64_t>(edge.site), edge.origin, edge.target, edge.reached})
        if (address && !places.image(edge.first, edge.space, *address))
            return false;
    return true;
}

// All address spaces of a machine have the same modules, so that their calls are the
// same ones in each. Other code at an address belongs to its own space.
void join_spaces(std::vector<CallEdge> &edges, const CallPlaces &places)
{
    const std::vector<AddressSpace> &spaces = places.history().spaces();
    using Key = std::tuple<std::optional<uint64_t>, uint64_t, std::optional<uint64_t>,
                           std::optional<uint64_t>>;
    std::map<Key, size_t> known;
    size_t size = 0;
    for (const CallEdge &edge : edges)
    {
        const bool is_machine = !edge.space || spaces[*edge.space].translation();
        if (is_machine && is_in_modules(edge, places))
        {
            const auto [entry, is_new] =
                known.try_emplace({edge.origin, edge.site, edge.target, edge.reached}, size);
            if (!is_new)
            {
                CallEdge &joined = edges[entry->second];
                if (edge.first < joined.first)
                {
                    joined.first = edge.first;
                    joined.space = edge.space;
                }
                joined.last = std::max(joined.last, edge.last);
                joined.count += edge.count;
                joined.is_indirect |= edge.is_indirect;
                continue;
            }
        }
        edges[size++] = edge;
    }
    edges.resize(size);
}
} // namespace

std::vector<CallEdge> count_calls(const Store &store, const CallChoice &choice, Progress *progress)
{
    std::vector<CallEdge> edges = store.invocations(progress).edges(choice.filter, progress);
    const CallPlaces places(store, progress);
    const CodeChoice sites(places, choice.sites), targets(places, choice.targets);
    const auto is_unwanted = [&](const CallEdge &edge)
    {
        return (!sites.has_all() && !sites.has(edge, edge.site)) ||
               (!targets.has_all() && !targets.has(edge, edge.target) &&
                !targets.has(edge, edge.reached));
    };
    edges.erase(std::remove_if(edges.begin(), edges.end(), is_unwanted), edges.end());
    join_spaces(edges, places);
    std::stable_sort(edges.begin(), edges.end(), [](const CallEdge &one, const CallEdge &other)
                     { return one.count > other.count; });
    return edges;
}

Table describe_call_counts(const Store &store, const std::vector<CallEdge> &edges, uint64_t from,
                           size_t limit, Progress *progress)
{
    const CallPlaces places(store, progress);
    Table table;
    table.columns = {"count",       "first",          "last",          "indirect",      "process",
                     "space",       "origin",         "origin_module", "origin_offset", "site",
                     "site_module", "site_offset",    "address",       "module",        "offset",
                     "reached",     "reached_module", "reached_offset"};
    for (uint64_t at = from; at < edges.size() && table.rows.size() < limit; ++at)
    {
        Progress::check(progress);
        const CallEdge &edge = edges[size_t(at)];
        Value row = Value::object();
        row.set("count", Value::number(edge.count));
        row.set("first", Value::number(edge.first));
        row.set("last", Value::number(edge.last));
        row.set("indirect", Value::boolean(edge.is_indirect));
        row.set("process", describe_process(places.history(), edge.space));
        row.set("space", is_in_modules(edge, places) ? Value() : describe_number(edge.space));
        places.set(row, "origin", edge.first, edge.space, edge.origin);
        places.set(row, "site", edge.first, edge.space, edge.site);
        places.set(row, "address", edge.first, edge.space, edge.target);
        places.set(row, "reached", edge.first, edge.space, edge.reached);
        table.rows.push_back(std::move(row));
    }
    set_next(table, from, edges.size());
    return table;
}
} // namespace chernobog::trace
