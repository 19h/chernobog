#include "value_request.hpp"
#include "state_request.hpp"
#include "value_report.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// No instruction is longer.
constexpr size_t longest_instruction = 16;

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

// How the filter for the program counts an address of the database.
uint64_t to_recorded(const Mapping &mapping, uint64_t address)
{
    const std::optional<Filter> filter = mapping.filter(address, address);
    if (!filter)
        throw RequestError("unmapped", "the program does not have the address " +
                                           *Value::address(address).get_text());
    return filter->addresses.front().first;
}

// Finds the addresses of the database that observed values are.
class ValueMapper
{
  public:
    ValueMapper(const LoadedRecording &recording, const Filter &filter, bool is_program,
                Progress *progress)
        : recording_(recording), has_images_(!filter.images.empty()), is_program_(is_program),
          settings_(recording.store(), progress), program_(recording.mapping.filter())
    {
    }

    // An event had the value.
    std::optional<uint64_t> find(const ObservedValue &value, uint64_t event)
    {
        const Mapping &mapping = recording_.mapping;
        if (!program_ || value.bytes.size() > 8)
            return std::nullopt;
        const uint64_t number = value.number();
        if (value.is_relative && has_images_)
        {
            const uint64_t address = mapping.address_of(number);
            return is_program_ && number < mapping.database().size
                       ? std::optional<uint64_t>(address)
                       : std::nullopt;
        }
        if (!can_be_address(number))
            return std::nullopt;
        return mapping.find_address(recording_.store().execution(event), settings_.setting(event),
                                    number);
    }

  private:
    // Most values are not, which is faster to see than where the event ran.
    bool can_be_address(uint64_t number) const
    {
        const Mapping &mapping = recording_.mapping;
        if (mapping.choice().base)
            return number - *mapping.choice().base < mapping.database().size;
        const std::vector<LoadedImage> &images = recording_.store().history().images();
        return std::any_of(program_->images.begin(), program_->images.end(),
                           [&](uint32_t image) { return images[image].contains(number); });
    }

    const LoadedRecording &recording_;
    const bool has_images_, is_program_;
    SettingReader settings_;
    const std::optional<Filter> program_;
};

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
    options.finish();
    if (before && (from || !is_history))
        throw std::invalid_argument("\"before\" needs \"history\" and does not fit \"from\"");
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
