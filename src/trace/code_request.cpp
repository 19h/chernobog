#include "code_request.hpp"
#include "code_report.hpp"

namespace chernobog::trace
{
namespace
{
// Adds where the code and what wrote it are in the database.
void place_code(CodeRows &rows, const LoadedRecording &recording, Progress *progress)
{
    const Store &store = recording.store();
    const EventMapper mapper(recording);
    SettingReader settings(store, progress);
    for (size_t at = 0; at < rows.code.size(); ++at)
    {
        Value &row = rows.table.rows[at];
        const CodeVersion &version = rows.code[at];
        const auto find = [&](const char *name, uint64_t event,
                              const std::optional<uint32_t> &space) -> Value
        {
            const Value *const member = row.find(name);
            const std::string *const text = member ? member->get_text() : nullptr;
            const std::optional<uint64_t> place =
                text ? mapper.find(event, space, *parse_number(*text)) : std::nullopt;
            return place ? Value::address(*place) : Value();
        };
        row.set("database_address", find("address", version.first, version.place.space));
        if (row.find("entry"))
            row.set("database_entry", find("entry", version.first, version.place.space));
        // Only an instruction has a site.
        const uint64_t written = version.source.event.value_or(version.first);
        row.set("database_site", row.find("site")->is_missing()
                                     ? Value()
                                     : find("site", written, settings.setting(written).space));
    }
}

// Tells whether the database shows an instruction, or the one of a region that ran
// first.
void compare_code(CodeRows &rows, bool has_regions, DatabaseReader &database)
{
    CodeComparer comparer(database);
    for (size_t at = 0; at < rows.code.size(); ++at)
    {
        Value &row = rows.table.rows[at];
        const std::string *const address =
            row.find(has_regions ? "database_entry" : "database_address")->get_text();
        set_match(row, address ? parse_number(*address) : std::nullopt, *rows.code[at].form,
                  comparer);
    }
}
} // namespace

Value ask_code(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const FilterOrder wanted = read_filter(options, attachment.scope);
    CodeOrder order;
    order.is_changed = options.flag("changed");
    order.has_unchanged = options.flag("unchanged");
    order.has_regions = options.flag("regions");
    order.from = options.number("from").value_or(0);
    order.limit = read_limit(options, default_code);
    options.finish();
    if (order.is_changed && order.has_unchanged)
        throw std::invalid_argument("\"changed\" does not fit \"unchanged\"");

    Value start = start_answer(attachment);
    CodeRows rows;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            const Filter filter = make_filter(wanted, *loaded, progress);
            rows = describe_code(store, find_versions(store, filter, progress), order, progress);
            place_code(rows, *loaded, progress);
        });
    compare_code(rows, order.has_regions, context.database);
    start.set("count", Value::number(rows.count));
    start.set("instructions", Value::number(rows.instructions));
    start.set("unplaced", Value::number(rows.unplaced));
    start.set("has_writes", Value::boolean(rows.has_writes));
    start.set("has_changes", Value::boolean(rows.has_changes));
    return finish_answer(std::move(start), std::move(rows.table));
}
} // namespace chernobog::trace
