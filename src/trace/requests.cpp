#include "requests.hpp"
#include "allocation_request.hpp"
#include "bookmark_request.hpp"
#include "call_request.hpp"
#include "coverage_request.hpp"
#include "note_request.hpp"
#include "overlay_request.hpp"
#include "state_request.hpp"
#include "text_request.hpp"
#include "value_request.hpp"
#include <algorithm>
#include <map>
#include <stdexcept>

namespace chernobog::trace
{
namespace
{
// Code of the program that a row is about.
struct PlacedCode
{
    size_t row = 0;
    // In the database.
    uint64_t address = 0;
    const rxt::Form *form = nullptr;
};

// Adds the address in the database to rows of events.
std::vector<PlacedCode> place_events(Table &table, const LoadedRecording &recording)
{
    std::vector<PlacedCode> places;
    const Store &store = recording.store();
    SettingReader settings(store);
    for (size_t row = 0; row < table.rows.size(); ++row)
    {
        const uint64_t event = *table.rows[row].find("event")->get_number();
        const Execution execution = store.execution(event);
        const Setting setting = settings.setting(event);
        const std::optional<uint64_t> address = recording.mapping.find_address(execution, setting);
        table.rows[row].set("database_address", address ? Value::address(*address) : Value());
        const std::string *target = table.rows[row].find("target")->get_text();
        const std::optional<uint64_t> reached =
            target ? recording.mapping.find_address(execution, setting, *parse_number(*target))
                   : std::nullopt;
        table.rows[row].set("database_target", reached ? Value::address(*reached) : Value());
        if (address)
            places.push_back({row, *address, execution.form});
    }
    return places;
}

// Tells for each event whether the database shows what ran.
void add_event_code(Table &table, const std::vector<PlacedCode> &places, DatabaseReader &database)
{
    CodeComparer comparer(database);
    auto place = places.begin();
    for (size_t row = 0; row < table.rows.size(); ++row)
    {
        Value code, bytes;
        if (place != places.end() && place->row == row)
        {
            const CodeMatch match = comparer.compare(place->address, *place->form);
            code = Value::text(name_of(match));
            const std::vector<uint8_t> &found = comparer.bytes();
            if (match != CodeMatch::same && !found.empty())
                bytes = Value::bytes({found.data(), found.size()});
            ++place;
        }
        table.rows[row].set("code", std::move(code));
        table.rows[row].set("database_bytes", std::move(bytes));
    }
}

// ---- Answers ----

Value describe_progress(const Attachment &attachment)
{
    if (!attachment.job)
        return {};
    const Progress &progress = attachment.job->progress();
    Value value = Value::object();
    value.set("done", Value::number(progress.done()));
    value.set("total", progress.total() ? Value::number(progress.total()) : Value());
    return value;
}

Value describe_labels(const Attachment &attachment)
{
    Value value = Value::object();
    value.set("name", Value::text(attachment.title()));
    value.set("tags", list_texts(attachment.labels.tags));
    value.set("notes", Value::text(attachment.labels.notes));
    return value;
}

Value describe_details(const LoadedRecording &recording)
{
    Value details = describe_recording(recording.trace);
    details.set("windows", Value::number(count_windows(*recording.trace.summary)));
    return details;
}

Value describe_attachment(const Context &context, const Attachment &attachment)
{
    const LoadedRecording *loaded = attachment.loaded.get();
    Value result = start_answer(attachment);
    result.set("active", Value::boolean(context.session.active() == &attachment));
    result.set("temporary", Value::boolean(attachment.is_temporary));
    result.set("path", Value::text(attachment.path.u8string()));
    result.set("key", describe_text(attachment.key));
    result.set("labels", describe_labels(attachment));
    result.set("progress", describe_progress(attachment));
    // Only answers to questions that failed have an "error".
    result.set("failure", describe_text(attachment.error));
    result.set("warnings", list_texts(attachment.warnings));
    result.set("scope", describe_scope(attachment.scope));
    result.set("choice", describe_choice(attachment.choice));
    result.set("details", loaded ? describe_details(*loaded) : Value());
    result.set("program", loaded ? describe_mapping(loaded->store(), loaded->mapping) : Value());
    return result;
}

Value ask_import(const Context &context, Options &options)
{
    const bool is_temporary = options.flag("temporary");
    options.finish();
    if (context.question.path.empty())
        throw std::invalid_argument("the path of the recording is missing");
    const uint32_t number =
        context.session.attach(std::filesystem::u8path(context.question.path), is_temporary);
    return describe_attachment(context, *context.session.find(number));
}

Value ask_status(const Context &context, Options &options)
{
    // Milliseconds. Someone who waits longer can ask again.
    const uint64_t time = std::min<uint64_t>(options.number("wait").value_or(0), 3600000);
    options.finish();
    const uint32_t number = find_attachment(context).number;
    const auto now = [] { return std::chrono::steady_clock::now(); };
    const auto end = now() + std::chrono::milliseconds(time);
    for (;;)
    {
        const Attachment *attachment = context.session.find(number);
        if (!attachment)
            throw RequestError("no-recording", "the recording was detached meanwhile");
        const std::shared_ptr<LoadJob> job = attachment->job;
        if (!job || now() >= end)
            return describe_attachment(context, *attachment);
        context.run(
            [&](Progress *progress)
            {
                while (!job->wait(std::chrono::milliseconds(10)) && now() < end)
                    Progress::check(progress);
            });
        // Another job can follow when the program was moved.
        context.session.update();
    }
}

Value ask_list(const Context &context, Options &options)
{
    options.finish();
    Table table;
    for (const std::unique_ptr<Attachment> &attachment : context.session.attachments())
    {
        const Value all = describe_attachment(context, *attachment);
        const Value *details = all.find("details"), *labels = all.find("labels");
        Value row = Value::object();
        row.set("recording", *all.find("recording"));
        row.set("name", *labels->find("name"));
        for (const char *name : {"mode", "architecture", "instructions"})
        {
            const Value *value = details->find(name);
            row.set(name, value ? *value : Value());
        }
        for (const char *name :
             {"status", "mapping", "file", "active", "temporary", "path", "key", "progress"})
            row.set(name, *all.find(name));
        row.set("tags", *labels->find("tags"));
        row.set("failure", *all.find("failure"));
        table.rows.push_back(std::move(row));
    }
    Value result = table.value();
    // While it stays the same, "status" and "bookmarks" have the same answers.
    result.set("revision", Value::number(context.session.revision()));
    // The same for "events" and "coverage".
    result.set("selection", Value::number(context.session.selection()));
    // Why the list is lost with the session.
    result.set("problem", describe_text(context.session.problem()));
    return result;
}

// Changes the mapping, the scope or the labels, and makes the recording the
// active one.
Value ask_select(const Context &context, Options &options)
{
    const Attachment &attachment = find_attachment(context);
    const uint32_t number = attachment.number;
    const MappingChoice choice = read_choice(options);
    const Scope scope = read_scope(options);
    const bool is_automatic = options.flag("automatic"), is_everything = options.flag("everything");
    const bool keeps_active = options.flag("keep_active");
    options.finish();
    if (is_automatic && !choice.is_automatic())
        throw std::invalid_argument("\"automatic\" does not fit another choice of the program");
    if (is_everything && !scope.is_everything())
        throw std::invalid_argument("\"everything\" does not fit another scope");
    if (!scope.is_everything())
    {
        const std::shared_ptr<const LoadedRecording> loaded = find_loaded(context).loaded;
        Filter filter;
        scope.apply(filter);
        context.run([&](Progress *progress) { check_filter(loaded->store(), filter, progress); });
    }
    if (is_automatic || !choice.is_automatic())
    {
        const std::shared_ptr<const LoadedRecording> loaded = find_loaded(context).loaded;
        const DatabaseImage program = context.session.program();
        std::shared_ptr<const LoadedRecording> mapped;
        context.run([&](Progress *progress)
                    { mapped = map_again(*loaded, program, choice, progress); });
        if (!context.session.set_mapping(number, std::move(mapped)))
            throw RequestError("stale", "the recording or the program was changed meanwhile");
    }
    if (is_everything || !scope.is_everything())
        context.session.set_scope(number, scope);
    if (!keeps_active)
        context.session.activate(number);
    return describe_attachment(context, *context.session.find(number));
}

Value ask_describe(const Context &context, Options &options)
{
    const Attachment &attachment = find_attachment(context);
    Workspace::Labels labels = attachment.labels;
    const std::optional<std::string> name = options.text("name"), notes = options.text("notes");
    const bool has_tags = options.has("tags");
    const std::vector<std::string> tags = options.texts("tags");
    options.finish();
    if (name)
        labels.name = *name;
    if (notes)
        labels.notes = *notes;
    if (has_tags)
        labels.tags = tags;
    if (name || notes || has_tags)
        context.session.set_labels(attachment.number, labels);
    return describe_attachment(context, attachment);
}

Value ask_detach(const Context &context, Options &options)
{
    options.finish();
    const uint32_t number = find_attachment(context).number;
    context.session.detach(number);
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("recording", Value::number(number));
    return result;
}

Value ask_cancel(const Context &context, Options &options)
{
    options.finish();
    const Attachment &attachment = find_attachment(context);
    const bool was_loading = context.session.cancel(attachment.number);
    Value result = start_answer(attachment);
    result.set("was_loading", Value::boolean(was_loading));
    return result;
}

Value ask_modules(const Context &context, Options &options)
{
    options.finish();
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    Value start = start_answer(attachment), program;
    Table table;
    context.run(
        [&](Progress *progress)
        {
            program = describe_mapping(loaded->store(), loaded->mapping);
            table = describe_modules(loaded->store(), progress);
        });
    start.set("program", std::move(program));
    return finish_answer(std::move(start), std::move(table));
}

Value ask_contexts(const Context &context, Options &options)
{
    options.finish();
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    Value start = start_answer(attachment);
    Table contexts;
    Value spaces;
    context.run(
        [&](Progress *progress)
        {
            contexts = describe_contexts(loaded->store(), *loaded->trace.summary, progress);
            try
            {
                spaces = Value::list(describe_spaces(loaded->store(), progress).rows);
            }
            catch (const UnavailableError &)
            {
                // The recording still has the rest of the answer.
            }
        });
    start.set("spaces", std::move(spaces));
    return finish_answer(std::move(start), std::move(contexts));
}

Value ask_windows(const Context &context, Options &options)
{
    options.finish();
    const Attachment &attachment = find_loaded(context);
    return finish_answer(start_answer(attachment),
                         describe_windows(*attachment.loaded->trace.summary));
}

// The return of a call, or the call of a return.
Value ask_call_end(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const std::optional<uint64_t> call = options.number("return_of"),
                                  back = options.number("call_of");
    options.finish();
    if (call && back)
        throw std::invalid_argument("\"return_of\" does not fit \"call_of\"");
    Value start = start_answer(attachment);
    Table table;
    std::vector<PlacedCode> places;
    CallEnd end;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            check_event(store, call ? *call : *back);
            end = call ? find_return(store, *call, progress) : find_call(store, *back, progress);
            table = describe_call_end(store, end, progress);
            places = place_events(table, *loaded);
        });
    add_event_code(table, places, context.database);
    Value result = finish_answer(std::move(start), std::move(table));
    set_call_end(result, end);
    return result;
}

Value ask_events(const Context &context, Options &options)
{
    // No filter is needed to find one event.
    if (options.has("return_of") || options.has("call_of"))
        return ask_call_end(context, options);
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const FilterOrder order = read_filter(options, attachment.scope);
    const std::optional<uint64_t> from = options.number("from"), before = options.number("before");
    const bool counts = options.flag("count");
    const size_t limit = read_limit(options, default_events);
    options.finish();
    if (before && (from || counts))
        throw std::invalid_argument("\"before\" does not fit \"from\" and \"count\"");
    Value start = start_answer(attachment);
    Table table;
    std::vector<PlacedCode> places;
    uint64_t count = 0;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            Filter filter = make_filter(order, *loaded, progress);
            if (counts)
            {
                filter.begin = std::max(filter.begin, from.value_or(0));
                count = Query(store, filter, progress).count(progress);
                return;
            }
            table = before ? describe_events_before(store, filter, *before, limit, progress)
                           : describe_events(store, filter, from.value_or(0), limit, progress);
            places = place_events(table, *loaded);
        });
    if (counts)
    {
        start.set("count", Value::number(count));
        return start;
    }
    add_event_code(table, places, context.database);
    return finish_answer(std::move(start), std::move(table));
}

// A file that can be attached.
struct KnownFile
{
    std::string path, key, name;
    std::vector<std::string> tags;
    bool is_present = false;
    // Whether the cache could replace a missing file.
    bool is_converted = false;
    uint64_t databases = 0;
};

std::vector<KnownFile> find_known_files(const Session::Places &places)
{
    std::vector<KnownFile> files;
    std::optional<Workspace> workspace;
    if (places.workspace)
    {
        workspace.emplace(*places.workspace);
        for (const Workspace::Recording &recording : workspace->recordings())
        {
            KnownFile &file = files.emplace_back();
            file.path = recording.path;
            file.key = recording.key;
            file.databases = recording.databases;
        }
    }
    const std::unique_ptr<Cache> cache = places.cache ? Cache::open(*places.cache) : nullptr;
    for (const Cache::Entry &entry : cache ? cache->entries() : std::vector<Cache::Entry>())
        for (const Cache::Source &source : entry.sources)
        {
            auto file = std::find_if(files.begin(), files.end(), [&](const KnownFile &known)
                                     { return known.path == source.path; });
            if (file == files.end())
            {
                file = files.insert(files.end(), KnownFile());
                file->path = source.path;
                file->key = entry.key;
            }
            file->is_converted |= file->key == entry.key && entry.format != SourceFormat::rxt;
        }
    for (KnownFile &file : files)
    {
        const std::filesystem::path path = std::filesystem::u8path(file.path);
        std::error_code failure;
        file.is_present = std::filesystem::is_regular_file(path, failure);
        file.name = path.stem().u8string();
        if (!workspace || file.key.empty())
            continue;
        const Workspace::Labels labels = workspace->labels(file.key);
        file.tags = labels.tags;
        if (!labels.name.empty())
            file.name = labels.name;
    }
    return files;
}

Value ask_known(const Context &context, Options &options)
{
    options.finish();
    std::vector<KnownFile> files;
    context.run([&](Progress *) { files = find_known_files(context.session.places()); });
    Table table;
    for (const KnownFile &file : files)
    {
        Value row = Value::object(), number;
        for (const std::unique_ptr<Attachment> &attachment : context.session.attachments())
            if (attachment->path.u8string() == file.path ||
                (!file.key.empty() && attachment->key == file.key))
                number = Value::number(attachment->number);
        row.set("name", Value::text(file.name));
        row.set("tags", list_texts(file.tags));
        row.set("path", Value::text(file.path));
        row.set("key", describe_text(file.key));
        row.set("file", Value::text(name_of(file.is_present ? Cache::SourceState::present
                                                            : Cache::SourceState::missing)));
        row.set("usable", Value::boolean(file.is_present || file.is_converted));
        row.set("databases", Value::number(file.databases));
        // As what it is attached to this database.
        row.set("recording", std::move(number));
        table.rows.push_back(std::move(row));
    }
    return table.value();
}

Value ask_cache(const Context &context, Options &options)
{
    const std::string key = options.text("remove").value_or("");
    const bool removes_stale = options.flag("remove_stale"),
               removes_all = options.flag("remove_all");
    options.finish();
    if (!key.empty() + removes_stale + removes_all > 1)
        throw std::invalid_argument(
            "only one of the entries, the stale ones or all can be removed");
    const std::optional<std::filesystem::path> &place = context.session.places().cache;
    if (!place)
        throw RequestError("storage", "there is no place for a cache");
    std::vector<Cache::Entry> entries;
    context.run(
        [&](Progress *)
        {
            if (removes_all)
                Cache::remove_all(*place);
            // Listing must also be possible where nothing can be written.
            const bool changes = (removes_stale || !key.empty()) && std::filesystem::exists(*place);
            const std::unique_ptr<Cache> cache =
                changes ? Cache::create(*place) : Cache::open(*place);
            if (!key.empty() && !(cache && cache->remove(key)))
                throw std::invalid_argument("the cache has no such entry");
            if (removes_stale && cache)
                cache->remove_stale();
            if (cache)
                entries = cache->entries();
        });
    Value result = describe_cache(entries).value();
    result.set("place", Value::text(place->u8string()));
    return result;
}

using Handler = Value (*)(const Context &, Options &);
const std::map<std::string, Handler> handlers = {
    {"import", ask_import},
    {"status", ask_status},
    {"list", ask_list},
    {"select", ask_select},
    {"describe", ask_describe},
    {"detach", ask_detach},
    {"cancel", ask_cancel},
    {"modules", ask_modules},
    {"contexts", ask_contexts},
    {"windows", ask_windows},
    {"events", ask_events},
    {"coverage", ask_coverage},
    {"known", ask_known},
    {"cache", ask_cache},
    {"bookmarks", ask_bookmarks},
    {"overlay", ask_overlay},
    {"registers", ask_registers},
    {"memory", ask_memory},
    {"values", ask_values},
    {"notes", ask_notes},
    {"annotations", ask_annotations},
    {"variables", ask_variables},
    {"calls", ask_calls},
    {"strings", ask_strings},
    {"allocations", ask_allocations},
};

} // namespace

std::string refuse(const std::string &code, const std::string &message)
{
    Value error = Value::object();
    error.set("code", Value::text(code));
    error.set("message", Value::text(message));
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("error", std::move(error));
    return result.json();
}

std::string answer(Session &session, DatabaseReader &database, const Question &question,
                   const Runner &run)
{
    const Context context{session, database, question, run};
    std::string text;
    try
    {
        const auto handler = handlers.find(question.name);
        if (handler == handlers.end())
            throw std::invalid_argument("there is no question \"" + question.name + "\"");
        Options options(question.options);
        session.update();
        text = handler->second(context, options).json();
    }
    catch (...)
    {
        const Problem problem = describe_failure();
        text = refuse(problem.code, problem.message);
    }
    // The question, or a job that has ended, can have changed what was observed.
    update_overlay(context);
    return text;
}
} // namespace chernobog::trace
