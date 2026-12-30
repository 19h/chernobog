#include "state_request.hpp"
#include <functional>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Bytes of memory when nobody says how many.
constexpr uint64_t default_memory = 16;

uint64_t read_event(Options &options)
{
    const std::optional<uint64_t> event = options.number("event");
    if (!event)
        throw std::invalid_argument("\"event\" is missing");
    return *event;
}

// The recorded address of the program in the database at an event.
uint64_t find_recorded(const LoadedRecording &recording, const Execution &execution,
                       const Setting &setting, uint64_t address)
{
    const Mapping &mapping = recording.mapping;
    if (!mapping.is_usable())
        throw RequestError(name_of(mapping.state()), mapping.problem());
    if (const auto recorded = mapping.find_recorded(execution, setting, address))
        return *recorded;
    throw RequestError("unmapped", "the program does not have this address at this event");
}
} // namespace

Value finish_answer(Value start, StateReport report)
{
    for (const auto &fact : *report.facts.members())
        start.set(fact.first, fact.second);
    return finish_answer(std::move(start), std::move(report.table));
}

Value ask_registers(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const uint64_t event = read_event(options);
    const bool has_parts = options.flag("parts");
    options.finish();
    Value start = start_answer(attachment);
    StateReport report;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            report = describe_registers(store, event, has_parts);
            const Execution execution = store.execution(event);
            const Setting setting = SettingReader(store, progress).setting(event);
            // Where values are in the database, if they are addresses of it.
            const auto find = [&](const Value &value)
            {
                const std::string *text = value.get_text();
                const auto number = text ? parse_number(*text) : std::nullopt;
                const auto place = number
                                       ? loaded->mapping.find_address(execution, setting, *number)
                                       : std::nullopt;
                return place ? Value::address(*place) : Value();
            };
            for (Value &row : report.table.rows)
            {
                const bool is_number = *row.find("class")->get_text() == "scalar";
                row.set("database_before", is_number ? find(*row.find("before")) : Value());
                row.set("database_after", is_number ? find(*row.find("after")) : Value());
            }
        });
    return finish_answer(std::move(start), std::move(report));
}

namespace
{
// Which uses of the memory are wanted instead of its contents, if any.
std::optional<MemoryUseOrder> read_uses(Options &options)
{
    const bool has_uses = options.has("uses");
    const std::vector<std::string> names = options.texts("uses");
    const std::optional<uint64_t> from = options.number("from"), before = options.number("before");
    const bool has_limit = options.has("limit");
    const size_t limit = read_limit(options, default_uses);
    if (!has_uses)
    {
        if (from || before || has_limit)
            throw std::invalid_argument("\"from\", \"before\" and \"limit\" need \"uses\"");
        return std::nullopt;
    }
    if (from && before)
        throw std::invalid_argument("\"before\" does not fit \"from\"");
    MemoryUseOrder order;
    choose_uses(order, names);
    order.is_backwards = before.has_value();
    order.event = before ? *before : from.value_or(0);
    order.limit = limit;
    return order;
}

// Adds where the instructions are in the database.
void place_uses(Table &table, const LoadedRecording &recording, Progress *progress)
{
    SettingReader settings(recording.store(), progress);
    for (Value &row : table.rows)
    {
        std::optional<uint64_t> place;
        if (row.find("instruction")->get_text())
        {
            const uint64_t event = *row.find("event")->get_number();
            place = recording.mapping.find_address(recording.store().execution(event),
                                                   settings.setting(event));
        }
        row.set("database_address", place ? Value::address(*place) : Value());
    }
}

// Lists the numbers of `size` bytes in some memory that are addresses of the
// program in the database.
Value find_pointers(const Table &table, size_t size,
                    const std::function<std::optional<uint64_t>(uint64_t)> &find_address)
{
    // Two for each byte, which are no digits when it is not known.
    std::string digits;
    for (const Value &row : table.rows)
    {
        const std::string *bytes = row.find("bytes")->get_text();
        digits += bytes ? *bytes : std::string(2 * *row.find("size")->get_number(), '?');
    }
    Value pointers = Value::list();
    for (size_t at = 0; at + 2 * size <= digits.size(); at += 2 * size)
    {
        // The lowest byte comes first.
        std::string number = "0x";
        for (size_t byte = size; byte-- > 0;)
            number += digits.substr(at + 2 * byte, 2);
        const std::optional<uint64_t> address = parse_number(number);
        const std::optional<uint64_t> place = address ? find_address(*address) : std::nullopt;
        if (!place)
            continue;
        Value pointer = Value::object();
        pointer.set("offset", Value::number(at / 2));
        pointer.set("database_address", Value::address(*place));
        pointers.push(std::move(pointer));
    }
    return pointers;
}
} // namespace

Value ask_memory(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const uint64_t event = read_event(options);
    const std::optional<std::string> wanted_moment = options.text("moment");
    const Moment moment = parse_moment(wanted_moment.value_or("before"));
    const std::optional<MemoryUseOrder> uses = read_uses(options);
    if (uses && wanted_moment)
        throw std::invalid_argument("\"moment\" does not fit \"uses\"");
    const std::optional<uint64_t> address = options.number("address"),
                                  recorded = options.number("recorded_address"),
                                  physical = options.number("physical_address");
    const uint64_t size = options.number("size").value_or(default_memory);
    const std::optional<uint64_t> pointers = options.number("pointers");
    options.finish();
    if (pointers && ((*pointers != 4 && *pointers != 8) || uses))
        throw std::invalid_argument("\"pointers\" can be 4 or 8 bytes long, without \"uses\"");
    if (address.has_value() + recorded.has_value() + physical.has_value() != 1)
        throw std::invalid_argument(
            "one of \"address\", \"recorded_address\" and \"physical_address\" is needed");
    if (!size || size > max_memory)
        throw std::invalid_argument("\"size\" can be 1 to " + std::to_string(max_memory));
    Value start = start_answer(attachment);
    StateReport report;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            check_event(store, event);
            const Execution execution = store.execution(event);
            const Setting setting = SettingReader(store, progress).setting(event);
            const uint64_t first = address    ? find_recorded(*loaded, execution, setting, *address)
                                   : recorded ? *recorded
                                              : *physical;
            if (size - 1 > ~first)
                throw std::invalid_argument("the memory goes beyond the last address");
            const AddressRange range{first, first + size - 1};
            if (uses)
            {
                report = describe_memory_uses(store, event, range, physical.has_value(), *uses,
                                              progress);
                place_uses(report.table, *loaded, progress);
                return;
            }
            report = describe_memory(store, event, moment, range, physical.has_value(), progress);
            if (pointers)
                report.facts.set(
                    "pointers",
                    find_pointers(
                        report.table, size_t(*pointers), [&](uint64_t wanted)
                        { return loaded->mapping.find_address(execution, setting, wanted); }));
            if (physical)
                return;
            for (Value &row : report.table.rows)
            {
                const auto place = loaded->mapping.find_address(
                    execution, setting, *parse_number(*row.find("address")->get_text()));
                row.set("database_address", place ? Value::address(*place) : Value());
            }
        });
    return finish_answer(std::move(start), std::move(report));
}
} // namespace chernobog::trace
