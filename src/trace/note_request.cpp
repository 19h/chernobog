#include "note_request.hpp"
#include "note_sites.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Why some kinds of notes are missing, although the recording can be used.
std::vector<std::string> find_gaps(const rxt::Config &config)
{
    std::vector<std::string> gaps;
    std::vector<ValuePlace> places(3);
    places[0].kind = ValuePlace::Kind::next;
    places[1].kind = ValuePlace::Kind::read;
    places[2].kind = ValuePlace::Kind::write;
    for (const ValuePlace &place : places)
        gaps.push_back(find_obstacle(config, place));
    if (!config.has(rxt::Capability::registers))
        gaps.push_back("the recording has no registers");
    if (!config.has(rxt::Capability::vectors))
        gaps.push_back("the recording has no vector registers");
    gaps.erase(std::remove(gaps.begin(), gaps.end(), ""), gaps.end());
    return gaps;
}

FilterOrder read_note_filter(Options options, const Scope &scope)
{
    FilterOrder order = read_filter(options, scope);
    options.finish();
    const Filter &filter = order.filter;
    if (!order.addresses.empty() || !filter.addresses.empty() || !filter.images.empty() ||
        !filter.spaces.empty())
        throw std::invalid_argument("the filter for notes cannot choose addresses, modules or "
                                    "address spaces, because the function decides about them");
    return order;
}

// Changes only what the options have.
NoteSettings read_settings(Options &options, NoteSettings settings, uint64_t recording)
{
    if (const std::optional<std::string> mode = options.text("mode"))
        settings.mode = parse_note_mode(*mode);
    if (std::optional<Options> filter = options.object("filter"))
        settings.filter = std::move(*filter);
    if (const std::optional<uint64_t> event = options.number("event"))
        settings.event = event;
    // Another mode is about the active recording again, unless it names one.
    if (recording || options.has("mode"))
        settings.recording = recording;
    if (settings.mode == NoteMode::historical && !settings.event)
        throw std::invalid_argument("the mode \"historical\" needs an \"event\"");
    if (settings.mode != NoteMode::historical)
    {
        if (options.has("event"))
            throw std::invalid_argument("\"event\" needs the mode \"historical\"");
        settings.event.reset();
    }

    const bool has_mode = options.has("mode"), has_filter = options.has("filter");
    Options sides = take_sides(options);
    const bool has_sides = !sides.is_empty();
    if (settings.mode != NoteMode::differential)
    {
        if (has_sides)
            throw std::invalid_argument("to choose recordings to compare needs the mode "
                                        "\"differential\"");
        settings.sides = Options(Value::object());
        return settings;
    }
    if (has_filter)
        throw std::invalid_argument("the mode \"differential\" has no \"filter\". Choose "
                                    "executions with options such as \"a_events\"");
    if (has_sides || has_mode)
        settings.sides = std::move(sides);
    if (!settings.sides.has("against"))
        throw std::invalid_argument("the mode \"differential\" needs \"against\", which names the "
                                    "other recordings");
    return settings;
}

void check_mapping(const Mapping &mapping)
{
    if (!mapping.is_usable())
        throw RequestError(name_of(mapping.state()), mapping.problem());
}

SidesOrder read_note_sides(const Session &session, const NoteSettings &settings)
{
    Options options = settings.sides;
    SidesOrder sides = read_sides(session, settings.recording, options);
    options.finish();
    for (const std::vector<SidesOrder::Part> &side : sides.sides)
        for (const SidesOrder::Part &part : side)
            check_mapping(part.recording->mapping);
    return sides;
}

// Throws when notes cannot be made now.
const Attachment &check_settings(const Session &session, const NoteSettings &settings)
{
    const Attachment &attachment = find_loaded(session, settings.recording);
    check_mapping(attachment.loaded->mapping);
    if (settings.mode != NoteMode::differential)
        read_note_filter(settings.filter, attachment.scope);
    if (settings.event)
        check_event(attachment.loaded->store(), *settings.event);
    return attachment;
}

// What at least one of the recordings lacks.
std::vector<std::string> find_common_gaps(const SidesOrder &sides)
{
    std::vector<std::string> gaps;
    for (const std::vector<SidesOrder::Part> &side : sides.sides)
        for (const SidesOrder::Part &part : side)
            for (std::string &gap : find_gaps(part.recording->store().recording().config()))
                if (std::find(gaps.begin(), gaps.end(), gap) == gaps.end())
                    gaps.push_back(std::move(gap));
    return gaps;
}

// The recordings that are compared, or null.
void set_sides(Value &answer, const std::optional<SidesOrder> &sides)
{
    answer.set("a_recordings", sides ? list_recordings(sides->sides[0]) : Value());
    answer.set("b_recordings", sides ? list_recordings(sides->sides[1]) : Value());
}

uint64_t read_function(Options &options)
{
    const std::optional<uint64_t> function = options.number("function");
    if (!function)
        throw std::invalid_argument("\"function\" is missing, which is an address in it");
    return *function;
}

const char *name_of(NumberLook::Kind kind)
{
    constexpr const char *names[] = {"number", "character", "address", "floating"};
    return names[size_t(kind)];
}
} // namespace

NoteOrder read_note_order(const Session &session, const NoteSettings &settings,
                          std::shared_ptr<const FunctionText> text, DatabaseReader &database)
{
    NoteOrder order;
    order.mode = settings.mode;
    if (settings.mode == NoteMode::differential)
    {
        order.sides = read_note_sides(session, settings);
        order.comparisons = &session.comparisons();
    }
    else
    {
        const Attachment &attachment = check_settings(session, settings);
        order.event = settings.event.value_or(0);
        order.recording = attachment.loaded;
        order.filter = read_note_filter(settings.filter, attachment.scope);
        order.filter.is_program = true;
    }
    order.code = read_code(*text, database);
    order.text = std::move(text);
    return order;
}

Value ask_annotations(const Context &context, Options &options)
{
    Session &session = context.session;
    NoteSettings &settings = session.notes();
    const bool is_change = !options.is_empty() || context.question.recording;
    NoteSettings wanted = read_settings(options, settings, context.question.recording);
    options.finish();
    Problem problem;
    Value recording, gaps = Value::list();
    std::optional<SidesOrder> sides;
    if (wanted.mode != NoteMode::off)
        try
        {
            const Attachment &attachment = check_settings(session, wanted);
            const uint32_t number = attachment.number;
            if (wanted.mode == NoteMode::differential)
            {
                const SidesOrder chosen = read_note_sides(session, wanted);
                // It refuses parts that a recording does not have. Every function needs it.
                Comparisons &comparisons = session.comparisons();
                context.run([&](Progress *progress) { comparisons.get(chosen, progress); });
                gaps = list_texts(find_common_gaps(chosen));
                sides = chosen;
            }
            else
                gaps = list_texts(find_gaps(attachment.loaded->store().recording().config()));
            recording = Value::number(number);
        }
        catch (const std::invalid_argument &)
        {
            // It would never fit.
            if (is_change)
                throw;
            problem = describe_failure();
        }
        catch (...)
        {
            problem = describe_failure();
        }
    if (is_change)
    {
        ++wanted.version;
        settings = std::move(wanted);
        session.touch();
    }
    Value reason;
    if (!problem.code.empty())
    {
        reason = Value::object();
        reason.set("code", Value::text(problem.code));
        reason.set("message", Value::text(problem.message));
    }
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("mode", Value::text(name_of(settings.mode)));
    result.set("event", settings.event ? Value::number(*settings.event) : Value());
    result.set("recording", std::move(recording));
    set_sides(result, sides);
    // Why there are no notes, and why some kinds of them are missing.
    result.set("problem", std::move(reason));
    result.set("missing", std::move(gaps));
    return result;
}

Value ask_notes(const Context &context, Options &options)
{
    const uint64_t function = read_function(options);
    NoteSettings settings;
    settings.mode = NoteMode::standard;
    settings = read_settings(options, std::move(settings), context.question.recording);
    options.finish();
    if (settings.mode == NoteMode::off)
        throw std::invalid_argument("without notes there is no answer");
    const Attachment &attachment = check_settings(context.session, settings);
    Value start = start_answer(attachment);
    const auto text = std::make_shared<const FunctionText>(context.database.read_text(function));
    const NoteOrder order = read_note_order(context.session, settings, text, context.database);
    NoteFacts facts;
    context.run([&](Progress *progress) { facts = find_facts(order, progress); });
    const std::vector<Note> notes = write_notes(order, facts, context.database);
    Value lines = Value::list();
    for (auto &[number, note] : join_notes(notes, settings.mode))
    {
        Value line = Value::object();
        line.set("line", Value::number(number));
        line.set("text", Value::text(note));
        lines.push(std::move(line));
    }
    start.set("function", Value::address(text->address));
    start.set("mode", Value::text(name_of(settings.mode)));
    set_sides(start,
              settings.mode == NoteMode::differential ? std::optional(order.sides) : std::nullopt);
    // What the text shows.
    start.set("lines", std::move(lines));
    Table table;
    table.columns = {"line", "kind", "address", "label", "place", "text", "details"};
    for (const Note &note : notes)
    {
        Value row = Value::object();
        row.set("line", Value::number(note.line));
        row.set("kind", Value::text(name_of(note.kind)));
        row.set("address", Value::address(note.address));
        row.set("label", describe_text(note.label));
        row.set("place", describe_text(note.place));
        row.set("text", describe_text(note.text));
        row.set("details", list_texts(note.details));
        table.rows.push_back(std::move(row));
    }
    return finish_answer(std::move(start), std::move(table));
}

Value ask_variables(const Context &context, Options &options)
{
    const uint64_t function = read_function(options);
    options.finish();
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const rxt::Config &config = loaded->store().recording().config();
    Value start = start_answer(attachment);
    const FunctionText text = context.database.read_text(function);
    start.set("function", Value::address(text.address));
    // Why the recording cannot tell the value.
    const auto find_problem = [&](const std::string &place) -> std::string
    {
        try
        {
            return find_obstacle(config, parse_place(config.architecture, place));
        }
        catch (const std::exception &error)
        {
            return error.what();
        }
    };
    Table table;
    table.columns = {"name", "type",   "location",      "argument",
                     "look", "signed", "address_taken", "definitions"};
    for (const Variable &variable : text.variables)
    {
        Value definitions = Value::list(), row = Value::object();
        for (const Variable::Definition &definition : variable.definitions)
        {
            Value entry = Value::object();
            entry.set("address", Value::address(definition.address));
            entry.set("line", Value::number(definition.line));
            entry.set("of", describe_text(definition.place));
            entry.set("problem",
                      describe_text(definition.place.empty() ? definition.problem
                                                             : find_problem(definition.place)));
            definitions.push(std::move(entry));
        }
        row.set("name", Value::text(variable.name));
        row.set("type", Value::text(variable.type));
        row.set("location", describe_text(variable.location));
        row.set("argument", Value::boolean(variable.is_argument));
        row.set("look", Value::text(name_of(variable.look.kind)));
        row.set("signed", Value::boolean(variable.look.is_signed));
        row.set("address_taken", Value::boolean(variable.is_address_taken));
        // Where it gets its values.
        row.set("definitions", std::move(definitions));
        table.rows.push_back(std::move(row));
    }
    return finish_answer(std::move(start), std::move(table));
}
} // namespace chernobog::trace
