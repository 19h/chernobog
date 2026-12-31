#include "request_parts.hpp"
#include <system_error>

namespace chernobog::trace
{
const char *name_of(MappingState state)
{
    constexpr const char *names[] = {"unmapped", "ambiguous", "manual", "verified", "stale"};
    return names[size_t(state)];
}

const char *name_of(CodeMatch match)
{
    constexpr const char *names[] = {"same", "relocated", "different", "unknown"};
    return names[size_t(match)];
}

Problem describe_failure()
{
    try
    {
        throw;
    }
    catch (const RequestError &error)
    {
        return {error.code, error.what()};
    }
    catch (const Cancelled &)
    {
        return {"cancelled", "the question was cancelled"};
    }
    catch (const std::invalid_argument &error)
    {
        return {"invalid", error.what()};
    }
    catch (const UnavailableError &error)
    {
        return {"unavailable", error.what()};
    }
    catch (const FormatError &error)
    {
        return {"damaged", error.what()};
    }
    catch (const StorageError &error)
    {
        return {"storage", error.what()};
    }
    catch (const std::system_error &error)
    {
        return {"storage", error.what()};
    }
    catch (const std::exception &error)
    {
        return {"internal", error.what()};
    }
}

Value describe_text(const std::string &text) { return text.empty() ? Value() : Value::text(text); }

Value list_texts(const std::vector<std::string> &texts)
{
    Value list = Value::list();
    for (const std::string &text : texts)
        list.push(Value::text(text));
    return list;
}

void set_state(Value &value, const Attachment &attachment)
{
    // "partial" is a recording that can be used but does not have everything.
    const bool is_partial =
        attachment.loaded && !attachment.loaded->store().recording().is_complete();
    value.set("recording", Value::number(attachment.number));
    value.set("status", Value::text(is_partial ? "partial" : name_of(attachment.state)));
    value.set("file", Value::text(name_of(attachment.file)));
    value.set("mapping", attachment.loaded
                             ? Value::text(name_of(attachment.loaded->mapping.state()))
                             : Value());
}

Value start_answer(const Attachment &attachment)
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    set_state(result, attachment);
    return result;
}

Value finish_answer(Value start, Table table)
{
    start.set("rows", Value::list(std::move(table.rows)));
    start.set("next", std::move(table.next));
    return start;
}

const Attachment &find_attachment(const Session &session, uint64_t number)
{
    if (number)
    {
        const Attachment *attachment =
            number > 0xffffffff ? nullptr : session.find(uint32_t(number));
        if (attachment)
            return *attachment;
        throw RequestError("no-recording", "there is no recording " + std::to_string(number));
    }
    if (const Attachment *attachment = session.active())
        return *attachment;
    throw RequestError("no-recording", "no recording is attached");
}

const Attachment &find_loaded(const Session &session, uint64_t number)
{
    const Attachment &attachment = find_attachment(session, number);
    if (attachment.loaded)
        return attachment;
    switch (attachment.state)
    {
    case Attachment::State::failed:
        throw RequestError("failed", attachment.error);
    case Attachment::State::cancelled:
        throw RequestError("cancelled", "loading the recording was cancelled");
    default:
        throw RequestError("loading", "the recording is still being loaded");
    }
}

FilterOrder read_filter(Options &options, const Scope &scope)
{
    FilterOrder order;
    Filter &filter = order.filter;
    order.addresses = options.addresses("address");
    order.is_program = options.flag("program") || !order.addresses.empty();
    filter.addresses = options.addresses("recorded_address");
    filter.images = options.positions("module");
    filter.spaces = options.positions("space");
    if (order.is_program &&
        (!filter.addresses.empty() || !filter.images.empty() || !filter.spaces.empty()))
        throw std::invalid_argument("\"address\" and \"program\" do not fit \"recorded_address\", "
                                    "\"module\" and \"space\"");
    for (const AddressRange &range : options.addresses("reads"))
        filter.accesses.push_back({range, true, false});
    for (const AddressRange &range : options.addresses("writes"))
        filter.accesses.push_back({range, false, true});
    for (const AddressRange &range : options.addresses("accesses"))
        filter.accesses.push_back({range, true, true});
    order.names.registers = options.texts("changes");
    order.names.types = options.texts("type");
    order.names.processes = options.numbers("process");
    read_scope(options).apply(filter);
    if (!options.flag("everything"))
        scope.apply(filter);
    return order;
}

Filter make_filter(const FilterOrder &order, const LoadedRecording &recording, Progress *progress)
{
    Filter filter = order.filter;
    const auto complete = [&]
    { complete_filter(recording.store(), order.names, filter, progress); };
    if (!order.is_program)
    {
        complete();
        return filter;
    }
    const Mapping &mapping = recording.mapping;
    const std::optional<Filter> program = mapping.filter();
    if (!program)
        throw RequestError(mapping.is_usable() ? "unmapped" : name_of(mapping.state()),
                           mapping.problem());
    filter.images = program->images;
    filter.spaces = program->spaces;
    filter.addresses = program->addresses;
    complete();
    if (order.addresses.empty())
        return filter;
    filter.addresses.clear();
    for (const AddressRange &range : order.addresses)
        if (const std::optional<Filter> part = mapping.filter(range.first, range.last))
            filter.addresses.insert(filter.addresses.end(), part->addresses.begin(),
                                    part->addresses.end());
    // An empty list would stand for all of them.
    if (filter.addresses.empty())
        throw RequestError("unmapped", "the program does not have this address");
    return filter;
}

std::optional<uint64_t> EventMapper::find(uint64_t event, const std::optional<uint32_t> &space,
                                          uint64_t address) const
{
    if (!mapping_.is_usable())
        return std::nullopt;
    const uint32_t lane = store_.segments()[store_.segment_of(event)].lane;
    return mapping_.find_address(lane, store_.instruction_of(event), space, address);
}

void set_match(Value &row, const std::optional<uint64_t> &address, const rxt::Form &form,
               CodeComparer &comparer)
{
    Value code, bytes;
    if (address)
    {
        const CodeMatch match = comparer.compare(*address, form);
        code = Value::text(name_of(match));
        const std::vector<uint8_t> &found = comparer.bytes();
        if (match != CodeMatch::same && !found.empty())
            bytes = Value::bytes({found.data(), found.size()});
    }
    row.set("code", std::move(code));
    row.set("database_bytes", std::move(bytes));
}

size_t read_limit(Options &options, uint64_t usual)
{
    const uint64_t limit = options.number("limit").value_or(usual);
    if (limit > max_rows)
        throw std::invalid_argument("\"limit\" can be at most " + std::to_string(max_rows));
    return size_t(limit);
}
} // namespace chernobog::trace
