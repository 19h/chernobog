#include "state_request.hpp"
#include "state_report.hpp"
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

Value finish_state(Value start, StateReport report)
{
    for (const auto &fact : *report.facts.members())
        start.set(fact.first, fact.second);
    return finish_answer(std::move(start), std::move(report.table));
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

Value ask_registers(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const uint64_t event = read_event(options);
    options.finish();
    Value start = start_answer(attachment);
    StateReport report;
    context.run([&](Progress *) { report = describe_registers(loaded->store(), event); });
    return finish_state(std::move(start), std::move(report));
}

Value ask_memory(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const uint64_t event = read_event(options);
    const Moment moment = parse_moment(options.text("moment").value_or("before"));
    const std::optional<uint64_t> address = options.number("address"),
                                  recorded = options.number("recorded_address"),
                                  physical = options.number("physical_address");
    const uint64_t size = options.number("size").value_or(default_memory);
    options.finish();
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
            report = describe_memory(store, event, moment, {first, first + size - 1},
                                     physical.has_value(), progress);
            if (physical)
                return;
            for (Value &row : report.table.rows)
            {
                const auto place = loaded->mapping.find_address(
                    execution, setting, *parse_number(*row.find("address")->get_text()));
                row.set("database_address", place ? Value::address(*place) : Value());
            }
        });
    return finish_state(std::move(start), std::move(report));
}
} // namespace chernobog::trace
