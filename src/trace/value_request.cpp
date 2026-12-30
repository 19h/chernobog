#include "value_request.hpp"
#include "invocations.hpp"
#include "state_request.hpp"
#include "value_mapper.hpp"
#include "value_report.hpp"

namespace chernobog::trace
{
namespace
{
// A place as a question names it.
struct PlaceOrder
{
    // Whether the address is one of the database.
    bool is_database = false;
    uint64_t address = 0;
    ValuePlace place;
};

PlaceOrder read_place(Options &options, const rxt::Architecture &architecture)
{
    const std::optional<uint64_t> address = options.number("address"),
                                  recorded = options.number("recorded_address");
    const std::optional<std::string> place = options.text("of");
    if (address.has_value() == recorded.has_value())
        throw std::invalid_argument("a value needs either \"address\" or \"recorded_address\"");
    if (!place)
        throw std::invalid_argument("\"of\" is missing, which tells what has the value");
    return {address.has_value(), address ? *address : *recorded, parse_place(architecture, *place)};
}

std::vector<PlaceOrder> read_places(Options &options, const rxt::Architecture &architecture)
{
    std::vector<Options> several = options.objects("places");
    if (several.empty())
        return {read_place(options, architecture)};
    for (const char *const name : {"address", "recorded_address", "of"})
        if (options.has(name))
            throw std::invalid_argument("\"places\" does not fit \"" + std::string(name) + "\"");
    std::vector<PlaceOrder> places;
    for (Options &place : several)
    {
        places.push_back(read_place(place, architecture));
        place.finish();
        if (places.back().is_database != places.front().is_database)
            throw std::invalid_argument(
                "either all places or none of them can have an address of the database");
    }
    return places;
}

void set_database_address(Value &row, const std::optional<uint64_t> &address)
{
    row.set("database_address", address ? Value::address(*address) : Value());
}
} // namespace

Value ask_values(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const rxt::Config &config = loaded->store().recording().config();
    FilterOrder order = read_filter(options, attachment.scope);
    const std::vector<PlaceOrder> places = read_places(options, config.architecture);
    const bool is_history = options.flag("history");
    const std::optional<uint64_t> from = options.number("from"), before = options.number("before");
    const size_t limit = read_limit(options, is_history ? default_events : default_values);
    const bool has_invocations = options.flag("invocations");
    options.finish();
    if (before && (from || !is_history))
        throw std::invalid_argument("\"before\" needs \"history\" and does not fit \"from\"");
    if (has_invocations && !is_history)
        throw std::invalid_argument("\"invocations\" needs \"history\"");
    const bool is_program = places.front().is_database;
    if (is_program && (!order.filter.images.empty() || !order.filter.spaces.empty()))
        throw std::invalid_argument("\"address\" does not fit \"module\" and \"space\"");
    order.is_program = is_program;
    order.addresses.clear();
    std::vector<Probe> probes;
    std::vector<ValuePlace> wanted;
    for (const PlaceOrder &entry : places)
    {
        Probe &probe = probes.emplace_back();
        probe.address = entry.address;
        probe.place = entry.place;
        if (is_program)
            probe.code = context.database.read(entry.address, longest_instruction);
        wanted.push_back(entry.place);
    }
    check_places(config, wanted);

    Value start = start_answer(attachment);
    StateReport report;
    report.facts = Value::object();
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            const Filter filter = make_filter(order, *loaded, progress);
            if (is_program)
                for (Probe &probe : probes)
                {
                    probe.address = to_recorded(loaded->mapping, probe.address);
                    if (probe.place.memory && !probe.place.memory->base)
                        probe.place.memory->address =
                            to_recorded(loaded->mapping, probe.place.memory->address);
                }
            const bool has_images = !filter.images.empty();
            ValueMapper mapper(*loaded, filter, is_program, progress);
            if (is_history)
            {
                const ValueList list =
                    before ? list_values_before(store, filter, probes, *before, limit, progress)
                           : list_values(store, filter, probes, from.value_or(0), limit, progress);
                report.table = describe_values(list, has_images);
                for (size_t row = 0; row < list.values.size(); ++row)
                {
                    const ValueAt &entry = list.values[row];
                    set_database_address(report.table.rows[row],
                                         entry.state == ValueState::known
                                             ? mapper.find(entry.value, entry.event)
                                             : std::nullopt);
                    if (!has_invocations)
                        continue;
                    const uint64_t number = store.invocations(progress).at(entry.event);
                    report.table.rows[row].set("invocation",
                                               number ? Value::number(number) : Value());
                }
                return;
            }
            const ValueStatistics statistics =
                count_values(store, filter, probes, 1, usual_values, progress).front();
            const uint64_t first = from.value_or(0);
            report = describe_values(statistics, has_images, first, limit);
            for (size_t row = 0; row < report.table.rows.size(); ++row)
            {
                const ValueCount &entry = (*statistics.values)[size_t(first) + row];
                set_database_address(report.table.rows[row], mapper.find(entry.value, entry.first));
            }
        });
    return finish_answer(std::move(start), std::move(report));
}
} // namespace chernobog::trace
