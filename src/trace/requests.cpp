#include "requests.hpp"
#include <algorithm>
#include <map>
#include <stdexcept>
#include <system_error>

namespace chernobog::trace
{
namespace
{
struct RequestError : std::runtime_error
{
    RequestError(std::string kind, const std::string &message)
        : std::runtime_error(message), code(std::move(kind))
    {
    }
    std::string code;
};

struct Context
{
    Session &session;
    DatabaseReader &database;
    const Question &question;
    const Runner &run;
};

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

Value describe_text(const std::string &text) { return text.empty() ? Value() : Value::text(text); }

Value list_texts(const std::vector<std::string> &texts)
{
    Value list = Value::list();
    for (const std::string &text : texts)
        list.push(Value::text(text));
    return list;
}

// "partial" is a recording that can be used but does not have everything.
Value describe_state(const Attachment &attachment)
{
    const bool is_partial =
        attachment.loaded && !attachment.loaded->store().recording().is_complete();
    return Value::text(is_partial ? "partial" : name_of(attachment.state));
}

// What every answer about a recording starts with.
Value start_answer(const Attachment &attachment)
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("recording", Value::number(attachment.number));
    result.set("status", describe_state(attachment));
    result.set("file", Value::text(name_of(attachment.file)));
    result.set("mapping", attachment.loaded
                              ? Value::text(name_of(attachment.loaded->mapping.state()))
                              : Value());
    return result;
}

Value finish_answer(Value start, Table table)
{
    start.set("rows", Value::list(std::move(table.rows)));
    start.set("next", std::move(table.next));
    return start;
}

// Compares code with the database, which is read in larger pieces.
class CodeComparer
{
  public:
    explicit CodeComparer(DatabaseReader &database) : database_(database) {}

    CodeMatch compare(uint64_t address, const rxt::Form &form)
    {
        read(address, form.bytes.size());
        return compare_code(form.bytes, bytes_, is_fixed_);
    }
    // Those of the last comparison.
    const std::vector<uint8_t> &bytes() const { return bytes_; }

  private:
    static constexpr uint64_t block_size = 0x4000;

    const DatabaseCode &block(uint64_t number)
    {
        const auto found = blocks_.find(number);
        if (found != blocks_.end())
            return found->second;
        return blocks_.emplace(number, database_.read(number * block_size, block_size))
            .first->second;
    }

    // Takes the bytes before the first one that the database does not have.
    void read(uint64_t address, size_t size)
    {
        bytes_.clear();
        is_fixed_.clear();
        const DatabaseCode *code = nullptr;
        for (; size--; ++address)
        {
            const size_t offset = size_t(address % block_size);
            if (!code || !offset)
                code = &block(address / block_size);
            if (!code->is_known[offset])
                return;
            bytes_.push_back(code->bytes[offset]);
            is_fixed_.push_back(code->is_fixed[offset]);
        }
    }

    DatabaseReader &database_;
    // By their address, in units of their size.
    std::map<uint64_t, DatabaseCode> blocks_;
    std::vector<uint8_t> bytes_;
    std::vector<bool> is_fixed_;
};

// ---- What is wanted ----

const Attachment &find_attachment(const Context &context)
{
    const uint64_t number = context.question.recording;
    if (number)
    {
        const Attachment *attachment =
            number > 0xffffffff ? nullptr : context.session.find(uint32_t(number));
        if (attachment)
            return *attachment;
        throw RequestError("no-recording", "there is no recording " + std::to_string(number));
    }
    if (const Attachment *attachment = context.session.active())
        return *attachment;
    throw RequestError("no-recording", "no recording is attached");
}

const Attachment &find_loaded(const Context &context)
{
    const Attachment &attachment = find_attachment(context);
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

// A filter that can speak of the program in the database.
struct FilterOrder
{
    // Without the addresses of the program.
    Filter filter;
    FilterNames names;
    // Only the program, or only these addresses of the database.
    bool is_program = false;
    std::vector<AddressRange> addresses;
};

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

size_t read_limit(Options &options, uint64_t usual)
{
    const uint64_t limit = options.number("limit").value_or(usual);
    if (limit > max_rows)
        throw std::invalid_argument("\"limit\" can be at most " + std::to_string(max_rows));
    return size_t(limit);
}

// ---- Rows with code of the database ----

// Code of the program that a row is about.
struct PlacedCode
{
    size_t row = 0;
    // In the database.
    uint64_t address = 0;
    const rxt::Form *form = nullptr;
    uint64_t executions = 1;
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
        const std::optional<uint64_t> address =
            recording.mapping.find_address(execution, settings.setting(event));
        table.rows[row].set("database_address", address ? Value::address(*address) : Value());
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

// How much of the code at an address is what the database shows.
struct AddressMatch
{
    CodeMatch best = CodeMatch::unknown;
    uint64_t matching = 0;

    void add(CodeMatch match, uint64_t executions)
    {
        const bool matches = match == CodeMatch::same || match == CodeMatch::relocated;
        best = std::min(best, match);
        matching += matches ? executions : 0;
    }
};

std::vector<PlacedCode> place_coverage(const Table &table, const std::vector<CoveredCode> &code)
{
    std::vector<PlacedCode> places;
    auto entry = code.begin();
    for (size_t row = 0; row < table.rows.size(); ++row)
    {
        const uint64_t address = *parse_number(*table.rows[row].find("address")->get_text());
        entry = std::lower_bound(entry, code.end(), address,
                                 [](const CoveredCode &item, uint64_t wanted)
                                 { return item.address < wanted; });
        for (; entry != code.end() && entry->address == address; ++entry)
            places.push_back({row, address, entry->form, entry->executions});
    }
    return places;
}

void add_coverage_code(Table &table, const std::vector<PlacedCode> &places,
                       DatabaseReader &database)
{
    CodeComparer comparer(database);
    auto place = places.begin();
    for (size_t row = 0; row < table.rows.size(); ++row)
    {
        AddressMatch match;
        for (; place != places.end() && place->row == row; ++place)
            match.add(comparer.compare(place->address, *place->form), place->executions);
        table.rows[row].set("code", Value::text(name_of(match.best)));
        table.rows[row].set("matching", Value::number(match.matching));
    }
}

// Counts instead of rows. The code is that of the program unless `database` is
// null.
Value count_coverage(const std::vector<CoveredCode> &code, DatabaseReader *database)
{
    uint64_t addresses = 0, executions = 0, matching = 0;
    std::map<CodeMatch, uint64_t> matches;
    std::optional<CodeComparer> comparer;
    if (database)
        comparer.emplace(*database);
    for (auto entry = code.begin(); entry != code.end();)
    {
        AddressMatch match;
        const uint64_t address = entry->address;
        for (; entry != code.end() && entry->address == address; ++entry)
        {
            executions += entry->executions;
            if (comparer)
                match.add(comparer->compare(address, *entry->form), entry->executions);
        }
        ++addresses;
        ++matches[match.best];
        matching += match.matching;
    }
    Value counts;
    if (database)
    {
        counts = Value::object();
        for (const CodeMatch match :
             {CodeMatch::same, CodeMatch::relocated, CodeMatch::different, CodeMatch::unknown})
            counts.set(name_of(match), Value::number(matches[match]));
    }
    Value result = Value::object();
    result.set("addresses", Value::number(addresses));
    result.set("executions", Value::number(executions));
    result.set("matching", database ? Value::number(matching) : Value());
    result.set("code", std::move(counts));
    return result;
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
    result.set("details", loaded ? describe_recording(loaded->trace) : Value());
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
    Table contexts, spaces;
    context.run(
        [&](Progress *progress)
        {
            contexts = describe_contexts(loaded->store(), *loaded->trace.summary, progress);
            spaces = describe_spaces(loaded->store(), progress);
        });
    start.set("spaces", Value::list(std::move(spaces.rows)));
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

Value ask_coverage(const Context &context, Options &options)
{
    constexpr uint64_t usual_limit = 10000;
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    FilterOrder order = read_filter(options, attachment.scope);
    const bool is_recorded = options.flag("recorded");
    const uint64_t from = options.number("from").value_or(0);
    const bool ranges = options.flag("ranges"), counts = options.flag("count");
    const size_t limit = read_limit(options, usual_limit);
    options.finish();
    const Filter &asked = order.filter;
    const bool names_recording =
        is_recorded || !asked.addresses.empty() || !asked.images.empty() || !asked.spaces.empty();
    if (is_recorded && order.is_program)
        throw std::invalid_argument("\"recorded\" does not fit \"address\" and \"program\"");
    // The addresses of the answer are those of the database, unless the
    // question is about others.
    order.is_program = !names_recording;
    Value start = start_answer(attachment);
    start.set("addresses", Value::text(order.is_program ? "database" : "recording"));
    std::vector<CoveredCode> code;
    Table table;
    std::vector<PlacedCode> places;
    context.run(
        [&](Progress *progress)
        {
            const Filter filter = make_filter(order, *loaded, progress);
            code = find_code(loaded->store(), filter, progress);
            if (order.is_program)
                for (CoveredCode &entry : code)
                    entry.address = loaded->mapping.address_of(entry.address);
            if (counts)
                return;
            const bool is_relative = !order.is_program && !filter.images.empty();
            table = describe_coverage(loaded->store(), join_code(code), is_relative, ranges, from,
                                      limit);
            if (order.is_program && !ranges)
                places = place_coverage(table, code);
        });
    if (counts)
    {
        start.set("coverage", count_coverage(code, order.is_program ? &context.database : nullptr));
        return start;
    }
    if (order.is_program && !ranges)
        add_coverage_code(table, places, context.database);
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
    {"import", ask_import},   {"status", ask_status},     {"list", ask_list},
    {"select", ask_select},   {"describe", ask_describe}, {"detach", ask_detach},
    {"cancel", ask_cancel},   {"modules", ask_modules},   {"contexts", ask_contexts},
    {"windows", ask_windows}, {"events", ask_events},     {"coverage", ask_coverage},
    {"known", ask_known},     {"cache", ask_cache},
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
    try
    {
        const auto handler = handlers.find(question.name);
        if (handler == handlers.end())
            throw std::invalid_argument("there is no question \"" + question.name + "\"");
        Options options(question.options);
        session.update();
        return handler->second({session, database, question, run}, options).json();
    }
    catch (const RequestError &error)
    {
        return refuse(error.code, error.what());
    }
    catch (const Cancelled &)
    {
        return refuse("cancelled", "the question was cancelled");
    }
    catch (const std::invalid_argument &error)
    {
        return refuse("invalid", error.what());
    }
    catch (const UnavailableError &error)
    {
        return refuse("unavailable", error.what());
    }
    catch (const FormatError &error)
    {
        return refuse("damaged", error.what());
    }
    catch (const StorageError &error)
    {
        return refuse("storage", error.what());
    }
    catch (const std::system_error &error)
    {
        return refuse("storage", error.what());
    }
    catch (const std::exception &error)
    {
        return refuse("internal", error.what());
    }
}
} // namespace chernobog::trace
