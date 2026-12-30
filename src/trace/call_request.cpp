#include "call_request.hpp"
#include "call_values.hpp"
#include "invocation_report.hpp"
#include "report_parts.hpp"
#include "value_text.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <tuple>

namespace chernobog::trace
{
namespace
{
void set_database_address(Value &row, const char *name, const std::optional<uint64_t> &address)
{
    row.set(name, address ? Value::address(*address) : Value());
}

// Finds addresses of calls in the database.
class CallMapper
{
  public:
    explicit CallMapper(const LoadedRecording &recording)
        : store_(recording.store()), mapping_(recording.mapping)
    {
    }

    // `event` found it at this address.
    std::optional<uint64_t> find(const std::optional<uint64_t> &event,
                                 const std::optional<uint32_t> &space,
                                 const std::optional<uint64_t> &address) const
    {
        if (!event || !address || !mapping_.is_usable())
            return std::nullopt;
        const uint32_t lane = store_.segments()[store_.segment_of(*event)].lane;
        return mapping_.find_address(lane, store_.instruction_of(*event), space, *address);
    }

  private:
    const Store &store_;
    const Mapping &mapping_;
};

// ---- Invocations ----

// What an answer still needs from the database about one of them.
struct PlacedCall
{
    std::optional<uint64_t> address, reached;
};

std::vector<PlacedCall> place_calls(CallRows &rows, const LoadedRecording &recording)
{
    const CallMapper mapper(recording);
    std::vector<PlacedCall> places;
    for (size_t at = 0; at < rows.calls.size(); ++at)
    {
        const Invocation &call = rows.calls[at];
        Value &row = rows.table.rows[at];
        PlacedCall &place = places.emplace_back();
        place.address = mapper.find(call.first, rows.spaces[at], call.target);
        place.reached = mapper.find(call.first, rows.spaces[at], call.reached);
        set_database_address(row, "database_site", mapper.find(call.caller, call.space, call.site));
        set_database_address(row, "database_address", place.address);
        set_database_address(row, "database_reached", place.reached);
    }
    return places;
}

// The prototypes of the functions that were called.
class Prototypes
{
  public:
    explicit Prototypes(DatabaseReader &database) : database_(database) {}

    // The function to which a stub leads can be better known. Null when nothing is.
    const Prototype *find(const PlacedCall &place)
    {
        const Prototype *const own = find(place.address);
        const Prototype *const other = find(place.reached);
        return own && (!other || !own->arguments.empty()) ? own : other;
    }

  private:
    const Prototype *find(const std::optional<uint64_t> &address)
    {
        if (!address)
            return nullptr;
        const auto [entry, is_new] = known_.try_emplace(*address);
        if (is_new)
            entry->second = database_.prototype(*address);
        return entry->second ? &*entry->second : nullptr;
    }

    DatabaseReader &database_;
    std::map<uint64_t, std::optional<Prototype>> known_;
};

// Adds what the calls were given and gave back.
void add_values(CallRows &rows, const std::vector<PlacedCall> &places,
                const LoadedRecording &recording, const Context &context)
{
    const Store &store = recording.store();
    Prototypes known(context.database);
    std::vector<const Prototype *> prototypes;
    for (const PlacedCall &place : places)
        prototypes.push_back(known.find(place));

    // Where a value points to in the database.
    using Place = std::optional<uint64_t>;
    struct Pointers
    {
        std::vector<Place> arguments;
        Place result;
    };
    std::vector<CallValues> values;
    std::vector<Pointers> pointers(rows.calls.size());
    context.run(
        [&](Progress *progress)
        {
            values = read_call_values(store, rows.calls, prototypes, progress);
            const CallMapper mapper(recording);
            for (size_t at = 0; at < rows.calls.size(); ++at)
            {
                const Invocation &call = rows.calls[at];
                const auto find = [&](const std::optional<ObservedValue> &value,
                                      const std::optional<uint64_t> &event) -> Place
                {
                    if (!value || value->bytes.size() > 8)
                        return std::nullopt;
                    return mapper.find(event, rows.spaces[at], value->number());
                };
                for (const std::optional<ObservedValue> &argument : values[at].arguments)
                    pointers[at].arguments.push_back(
                        find(argument, call.first ? call.first : call.caller));
                pointers[at].result = find(values[at].result, call.last ? call.last : call.next);
            }
        });

    const auto describe = [&](const Parameter &parameter, const std::optional<ObservedValue> &value,
                              const Place &pointer)
    {
        Value item = Value::object();
        item.set("name", describe_text(parameter.name));
        item.set("type", describe_text(parameter.type));
        item.set("value",
                 !value ? Value()
                 : value->bytes.size() <= 8
                     ? Value::address(value->number())
                     : Value::text(wide_number({value->bytes.begin(), value->bytes.end()})));
        item.set("text",
                 value ? Value::text(value_text(*value, pointer, parameter.look, context.database))
                       : Value());
        set_database_address(item, "database_value", pointer);
        return item;
    };
    for (size_t at = 0; at < rows.calls.size(); ++at)
    {
        Value arguments, result, is_variadic;
        if (const Prototype *const prototype = prototypes[at])
        {
            arguments = Value::list();
            for (size_t number = 0; number < prototype->arguments.size(); ++number)
                arguments.push(describe(prototype->arguments[number], values[at].arguments[number],
                                        pointers[at].arguments[number]));
            if (prototype->result)
                result = describe(*prototype->result, values[at].result, pointers[at].result);
            is_variadic = Value::boolean(prototype->is_variadic);
        }
        rows.table.rows[at].set("arguments", std::move(arguments));
        rows.table.rows[at].set("variadic", std::move(is_variadic));
        rows.table.rows[at].set("result", std::move(result));
    }
}

// ---- Counted calls ----

// Functions of the database by their addresses.
class FunctionFinder
{
  public:
    explicit FunctionFinder(const std::vector<DatabaseFunction> &functions)
    {
        for (const DatabaseFunction &function : functions)
            for (const AddressRange &area : function.areas)
                areas_.push_back({area, function.address});
        std::sort(areas_.begin(), areas_.end(), [](const Area &one, const Area &other)
                  { return one.range.first < other.range.first; });
    }
    // Where the function starts that has an address.
    std::optional<uint64_t> find(uint64_t address) const
    {
        const auto after = std::upper_bound(areas_.begin(), areas_.end(), address,
                                            [](uint64_t wanted, const Area &area)
                                            { return wanted < area.range.first; });
        if (after == areas_.begin() || std::prev(after)->range.last < address)
            return std::nullopt;
        return std::prev(after)->function;
    }

  private:
    struct Area
    {
        AddressRange range;
        uint64_t function = 0;
    };
    std::vector<Area> areas_;
};

// Something that calls or is called. A place in the database is the same one in
// every process, and so is one in the same file.
struct CallNode
{
    // Where the function starts, or the address itself when it is in none.
    std::optional<uint64_t> database;
    // Otherwise the file, or nothing with an address in one address space.
    std::string path;
    std::optional<uint64_t> address;
    std::optional<uint32_t> space;

    auto key() const { return std::tie(database, path, address, space); }
    bool operator<(const CallNode &other) const { return key() < other.key(); }
};

// Calls of one function by another one.
struct FunctionCalls
{
    // The most frequent call between them.
    const CallEdge *example = nullptr;
    CallNode caller, target, reached;
    std::set<CallNode> sites;
    uint64_t count = 0, indirect = 0, first = 0, last = 0;
};

class CallGrouper
{
  public:
    CallGrouper(const LoadedRecording &recording, const std::vector<DatabaseFunction> &functions,
                Progress *progress)
        : places_(recording.store(), progress), mapper_(recording), functions_(functions)
    {
    }

    // The most frequent ones come first, as the edges do.
    std::vector<FunctionCalls> group(const std::vector<CallEdge> &edges) const
    {
        std::map<std::tuple<CallNode, CallNode, CallNode>, FunctionCalls> groups;
        for (const CallEdge &edge : edges)
        {
            const CallNode site = find(edge, edge.site), target = find_function(edge, edge.target),
                           reached = find_function(edge, edge.reached);
            CallNode caller = find_function(edge, site.database ? edge.site : edge.origin);
            if (!site.database && !edge.origin)
                // Only the file is known.
                caller.path = site.path;
            FunctionCalls &calls = groups[{caller, target, reached}];
            if (!calls.example)
            {
                calls.example = &edge;
                calls.first = edge.first;
                calls.caller = caller;
                calls.target = target;
                calls.reached = reached;
            }
            calls.count += edge.count;
            calls.sites.insert(site);
            calls.indirect += edge.is_indirect ? edge.count : 0;
            calls.first = std::min(calls.first, edge.first);
            calls.last = std::max(calls.last, edge.last);
        }
        std::vector<FunctionCalls> result;
        for (const auto &[key, calls] : groups)
            result.push_back(calls);
        std::stable_sort(result.begin(), result.end(),
                         [](const FunctionCalls &one, const FunctionCalls &other)
                         { return one.count > other.count; });
        return result;
    }

    Table describe(const std::vector<FunctionCalls> &groups, uint64_t from, size_t limit) const
    {
        Table table;
        table.columns = {"count", "sites", "indirect", "first", "last", "space"};
        for (const std::string name : {"caller", "address", "reached"})
        {
            const std::string prefix = name == "address" ? "" : name + "_";
            table.columns.push_back(name);
            table.columns.push_back(prefix + "module");
            table.columns.push_back(prefix + "offset");
            table.columns.push_back("database_" + name);
        }
        for (uint64_t at = from; at < groups.size() && table.rows.size() < limit; ++at)
        {
            const FunctionCalls &calls = groups[size_t(at)];
            const CallEdge &edge = *calls.example;
            Value row = Value::object();
            row.set("count", Value::number(calls.count));
            row.set("sites", Value::number(calls.sites.size()));
            row.set("indirect", Value::number(calls.indirect));
            row.set("first", Value::number(calls.first));
            row.set("last", Value::number(calls.last));
            std::optional<uint32_t> space;
            for (const CallNode *node : {&calls.caller, &calls.target, &calls.reached})
                if (node->space)
                    space = node->space;
            row.set("space", describe_number(space));
            if (edge.origin)
                places_.set(row, "caller", edge.first, edge.space, edge.origin);
            else
            {
                row.set("caller", Value());
                row.set("caller_module",
                        describe_number(places_.image(edge.first, edge.space, edge.site)));
                row.set("caller_offset", Value());
            }
            places_.set(row, "address", edge.first, edge.space, edge.target);
            places_.set(row, "reached", edge.first, edge.space, edge.reached);
            set_database_address(row, "database_caller", calls.caller.database);
            set_database_address(row, "database_address", calls.target.database);
            set_database_address(row, "database_reached", calls.reached.database);
            table.rows.push_back(std::move(row));
        }
        if (from < groups.size() && groups.size() - from > table.rows.size())
            table.next = Value::number(from + table.rows.size());
        return table;
    }

  private:
    // The function that has an address.
    CallNode find_function(const CallEdge &edge, const std::optional<uint64_t> &address) const
    {
        CallNode node = address ? find(edge, *address) : CallNode();
        if (node.database)
            node.database = functions_.find(*node.database).value_or(*node.database);
        return node;
    }

    // The address itself.
    CallNode find(const CallEdge &edge, uint64_t address) const
    {
        CallNode node;
        node.database = mapper_.find(edge.first, edge.space, address);
        if (node.database)
            return node;
        node.address = address;
        if (const std::optional<uint32_t> image = places_.image(edge.first, edge.space, address))
        {
            const rxt::Module &module = places_.history().images()[*image].module;
            node.path = module.path;
            *node.address -= module.base;
        }
        else
            node.space = edge.space;
        return node;
    }

    const CallPlaces places_;
    const CallMapper mapper_;
    const FunctionFinder functions_;
};

// Where counted calls are made. The options have names of their own.
FilterOrder read_sites(Options &options)
{
    FilterOrder order;
    order.addresses = options.addresses("site");
    order.is_program = options.flag("site_program") || !order.addresses.empty();
    order.filter.addresses = options.addresses("recorded_site");
    order.filter.images = options.positions("site_module");
    if (order.is_program && (!order.filter.addresses.empty() || !order.filter.images.empty()))
        throw std::invalid_argument("\"site\" and \"site_program\" do not fit \"recorded_site\" "
                                    "and \"site_module\"");
    return order;
}

Value count_calls(const Context &context, Options &options, const Attachment &attachment,
                  const FilterOrder &order)
{
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const FilterOrder sites = read_sites(options);
    const bool has_functions = options.flag("functions");
    const uint64_t from = options.number("from").value_or(0);
    const size_t limit = read_limit(options, default_calls);
    options.finish();
    Value start = start_answer(attachment);
    std::vector<DatabaseFunction> functions;
    if (has_functions)
        functions = context.database.functions();
    uint64_t count = 0;
    Table table;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            CallChoice choice;
            choice.targets = make_filter(order, *loaded, progress);
            choice.sites = make_filter(sites, *loaded, progress);
            choice.filter = choice.targets;
            const std::vector<CallEdge> edges = trace::count_calls(store, choice, progress);
            for (const CallEdge &edge : edges)
                count += edge.count;
            if (has_functions)
            {
                const CallGrouper grouper(*loaded, functions, progress);
                table = grouper.describe(grouper.group(edges), from, limit);
                return;
            }
            table = describe_call_counts(store, edges, from, limit, progress);
            const CallMapper mapper(*loaded);
            for (size_t row = 0; row < table.rows.size(); ++row)
            {
                const CallEdge &edge = edges[size_t(from) + row];
                const auto place = [&](const char *name, const std::optional<uint64_t> &address)
                {
                    set_database_address(table.rows[row], name,
                                         mapper.find(edge.first, edge.space, address));
                };
                place("database_origin", edge.origin);
                place("database_site", edge.site);
                place("database_address", edge.target);
                place("database_reached", edge.reached);
            }
        });
    // Of all rows.
    start.set("count", Value::number(count));
    return finish_answer(std::move(start), std::move(table));
}
} // namespace

Value ask_calls(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    for (const char *const name : {"reads", "writes", "accesses", "changes", "type"})
        if (options.has(name))
            throw std::invalid_argument("\"" + std::string(name) + "\" does not fit calls");
    const std::optional<uint64_t> at = options.number("at"), by = options.number("by");
    if (at || by)
        for (const char *const name :
             {"address", "recorded_address", "program", "module", "space", "process", "lane",
              "context", "window", "events", "everything", "count"})
            if (options.has(name))
                throw std::invalid_argument("\"" + std::string(name) +
                                            "\" does not fit \"at\" and \"by\"");
    if (at && (by || options.has("from") || options.has("limit")))
        throw std::invalid_argument("\"at\" does not fit \"by\", \"from\" and \"limit\"");
    const FilterOrder order = read_filter(options, attachment.scope);
    if (options.flag("count"))
        return count_calls(context, options, attachment, order);
    const bool has_values = options.flag("values");
    const uint64_t from = options.number("from").value_or(0);
    const size_t limit = read_limit(options, default_calls);
    const bool has_code =
        order.is_program || !order.filter.addresses.empty() || !order.filter.images.empty();
    if (!has_code && (!order.filter.spaces.empty() || !order.names.processes.empty()))
        throw std::invalid_argument("\"space\" and \"process\" need \"address\", "
                                    "\"recorded_address\", \"program\", \"module\" or \"count\"");
    options.finish();

    Value start = start_answer(attachment);
    // `whole` has the one whose calls are wanted.
    CallRows rows, whole;
    std::vector<PlacedCall> places, whole_place;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            if (at)
                rows = describe_calls_around(store, *at, progress);
            else if (by)
            {
                whole = describe_call(store, *by, progress);
                whole_place = place_calls(whole, *loaded);
                rows = describe_calls_by(store, *by, from, limit, progress);
            }
            else
            {
                const Filter filter = make_filter(order, *loaded, progress);
                rows = has_code ? describe_calls_of(store, filter, from, limit, progress)
                                : describe_first_calls(store, filter, from, limit, progress);
            }
            places = place_calls(rows, *loaded);
        });
    if (has_values)
    {
        add_values(whole, whole_place, *loaded, context);
        add_values(rows, places, *loaded, context);
    }
    start.set("invocation", by ? std::move(whole.table.rows.front()) : Value());
    return finish_answer(std::move(start), std::move(rows.table));
}
} // namespace chernobog::trace
