/*
 * The chernobog_symbolic_* IDC functions, which describe what functions do.
 *
 * Every function returns a JSON object with "schema" and either the answer or
 * "error" with "code" and "message", as those for recordings do.
 */
#include "idc_entry.h"

#include "../symbolic/code/fixed.hpp"
#include "../symbolic/code/text.hpp"
#include "../symbolic/ida/views.hpp"
#include "../symbolic/print/find.hpp"
#include "../symbolic/recordings/recorded_registers.hpp"
#include "../symbolic/recordings/view_labels.hpp"
#include "../trace/ida/desk.hpp"
#include "../trace/options.hpp"
#include <algorithm>
#include <chrono>
#include <functional>
#include <stdexcept>

namespace chernobog::idc
{
namespace
{
using trace::Value;

Value list_addresses(const std::vector<uint64_t> &addresses)
{
    Value list = Value::list();
    for (uint64_t address : addresses)
        list.push(Value::address(address));
    return list;
}

Value describe_error(const char *code, const std::exception &problem)
{
    Value error = Value::object();
    error.set("code", Value::text(code));
    error.set("message", Value::text(problem.what()));
    return error;
}

// Somebody did not want to wait.
class Cancelled : public std::runtime_error
{
  public:
    Cancelled() : std::runtime_error("the work was cancelled") {}
};

// Larger than every function.
constexpr uint64_t most_bytes_of_a_part = uint64_t(1) << 30;
// A day, which is longer than somebody waits.
constexpr uint64_t most_milliseconds = 24 * 60 * 60 * 1000;
// What somebody does not notice who uses IDA meanwhile.
constexpr std::chrono::milliseconds short_time(30);
// A screen has fewer lines.
constexpr uint64_t most_lines = 10000;
// More of them take longer than somebody waits, and seldom show something new.
constexpr uint64_t most_calls = 100000;

// `fill` gets the number, the options and the answer.
using Fill = std::function<void(uint64_t, trace::Options &, Value &)>;
error_t reply(idc_value_t *result, const idc_value_t &number, const idc_value_t *options,
              const Fill &fill)
{
    Value answer = Value::object();
    answer.set("schema", Value::number(1));
    try
    {
        trace::Options given(options && options->vtype == VT_STR
                                 ? std::string(options->c_str(), options->qstr().length())
                                 : std::string());
        fill(uint64_t(number.num), given, answer);
    }
    catch (const std::invalid_argument &problem)
    {
        answer.set("error", describe_error("invalid", problem));
    }
    catch (const Cancelled &problem)
    {
        answer.set("error", describe_error("cancelled", problem));
    }
    catch (const std::exception &problem)
    {
        answer.set("error", describe_error("unavailable", problem));
    }
    const std::string text = answer.json();
    result->set_string(text.c_str(), text.size());
    return eOk;
}

// All options that are left are for the reader.
symbolic::ReadOptions take_read_options(trace::Options &given)
{
    symbolic::ReadOptions options;
    options.part_size =
        uint32_t(std::min<uint64_t>(given.number("part_size").value_or(0), most_bytes_of_a_part));
    options.without_microcode = given.flag("without_microcode");
    given.finish();
    return options;
}

// An input with the value that somebody wants it to have.
symbolic::Fixed take_fixed(const symbolic::Code &code, trace::Options &given)
{
    using Kind = symbolic::Fixed::Kind;
    symbolic::Fixed fixed;
    const auto name = given.text("register");
    const auto slot = given.number("slot"), address = given.number("address");
    const auto value = given.number("value"), target = given.number("points_to");
    const auto bytes = given.number("bytes");
    const bool is_constant = given.flag("always");
    given.finish();
    if (int(name.has_value()) + int(slot.has_value()) + int(address.has_value()) != 1)
        throw std::invalid_argument(
            "a fixed value needs one of \"register\", \"slot\" and \"address\"");
    if (value.has_value() == target.has_value())
        throw std::invalid_argument("a fixed value needs either \"value\" or \"points_to\"");
    if (is_constant && !address)
        throw std::invalid_argument("only what is in the program can have a value \"always\"");
    uint64_t size = bytes.value_or(target ? code.address_bits / 8 : 0);
    if (name)
    {
        fixed.place = symbolic::find_place(code, *name);
        if (bytes && *bytes != fixed.place.size)
            throw std::invalid_argument("\"" + *name + "\" has " +
                                        std::to_string(fixed.place.size) + " bytes");
        size = fixed.place.size;
    }
    else
    {
        fixed.kind = slot ? Kind::slot : is_constant ? Kind::constant : Kind::memory;
        fixed.address = slot ? *slot : *address;
    }
    if (size == 0 || size > 8)
        throw std::invalid_argument("a fixed value has from 1 to 8 \"bytes\"");
    const uint64_t number = value ? *value : *target;
    const uint32_t bits = uint32_t(size) * 8;
    if (bits < 64 && number >> bits != 0)
        throw std::invalid_argument("the value does not fit into " + std::to_string(size) +
                                    (size == 1 ? " byte" : " bytes"));
    fixed.value.number = symbolic::Number(bits, number);
    fixed.value.is_address = target.has_value();
    return fixed;
}

symbolic::OpenView::Options take_view_options(trace::Options &given)
{
    symbolic::OpenView::Options options;
    const auto take = [&](const char *name, std::chrono::milliseconds &time)
    {
        if (const auto most = given.number(name))
            time = std::chrono::milliseconds(std::min(*most, most_milliseconds));
    };
    take("limit", options.view.most);
    take("patience", options.patience);
    options.fix = [all = given.objects("fixed")](symbolic::Code &code)
    {
        for (trace::Options each : all)
            symbolic::fix_value(code, take_fixed(code, each));
    };
    options.read = take_read_options(given);
    return options;
}

Value list_unknown(const symbolic::ReadNotes &notes)
{
    Value unknown = Value::list();
    for (const auto &[address, name] : notes.unknown)
    {
        Value entry = Value::object();
        entry.set("address", Value::address(address));
        entry.set("name", Value::text(name));
        unknown.push(std::move(entry));
    }
    return unknown;
}

Value list_times(symbolic::OpenView &view)
{
    const auto write = [](std::chrono::microseconds time)
    { return Value::thousandths(uint64_t(time.count())); };
    const symbolic::OpenView::Times &times = view.times();
    Value parts = Value::object();
    parts.set("microcode", write(view.notes().generating));
    parts.set("code", write(times.code - view.notes().generating));
    parts.set("prototype", write(times.prototype));
    parts.set("names", write(times.names));
    if (const symbolic::ViewJob::Shown *shown = view.job().shown())
        parts.set("total", write(times.code + times.prototype + shown->time));
    return parts;
}

const char *name_of(symbolic::Token::Kind kind)
{
    using Kind = symbolic::Token::Kind;
    switch (kind)
    {
    case Kind::keyword:
        return "keyword";
    case Kind::type:
        return "type";
    case Kind::number:
        return "number";
    case Kind::variable:
        return "variable";
    case Kind::name:
        return "name";
    case Kind::field:
        return "field";
    case Kind::label:
        return "label";
    case Kind::comment:
        return "comment";
    default:
        return "plain";
    }
}

Value describe_label(const symbolic::Labelled &found, const symbolic::ViewLabels &labels)
{
    Value entry = Value::object();
    entry.set("label", Value::text(symbolic::name_of(found.label)));
    if (found.label == symbolic::Label::recorded)
    {
        entry.set("count", Value::number(found.count));
        entry.set("exact", Value::boolean(found.is_exact));
        entry.set("recording", Value::number(labels.recordings.at(found.recording).number));
        entry.set("event", Value::number(found.event));
    }
    if (found.label == symbolic::Label::proved)
        entry.set("needs_results", Value::boolean(found.witness && !found.witness->given.empty()));
    // Before the search, this is so because nobody has looked.
    if (found.label == symbolic::Label::unknown &&
        labels.stage == symbolic::ViewLabels::Stage::searched)
        entry.set("reason", Value::text(symbolic::name_of(found.reason)));
    if (found.is_uncertain)
        entry.set("uncertain", Value::boolean(true));
    return entry;
}

Value describe_line(const symbolic::Line &line, const symbolic::ViewLabels *labels)
{
    Value entry = Value::object();
    entry.set("indent", Value::number(line.indent));
    entry.set("address", line.address ? Value::address(*line.address) : Value());
    if (labels)
        if (const auto found = symbolic::find_label(labels->labels, line))
            entry.set("label", describe_label(*found, *labels));
    Value tokens = Value::list();
    for (const symbolic::Token &token : line.tokens)
    {
        Value each = Value::list({Value::text(name_of(token.kind)), Value::text(token.text)});
        if (token.address)
            each.push(Value::address(*token.address));
        tokens.push(std::move(each));
    }
    entry.set("tokens", std::move(tokens));
    return entry;
}

void describe_code(uint64_t address, trace::Options &given, Value &answer)
{
    symbolic::ReadNotes notes;
    const symbolic::Code code =
        symbolic::read_function(ea_t(address), &notes, take_read_options(given));
    answer.set("code", Value::text(symbolic::to_text(code)));
    if (!notes.parts.empty())
    {
        Value parts = Value::list();
        for (const symbolic::ReadNotes::Part &part : notes.parts)
        {
            Value entry = Value::object();
            entry.set("start", Value::address(part.start));
            entry.set("end", Value::address(part.end));
            entry.set("has_microcode", Value::boolean(part.has_microcode));
            parts.push(std::move(entry));
        }
        answer.set("parts", std::move(parts));
        if (!notes.reason.empty())
            answer.set("reason", Value::text(notes.reason));
    }
    answer.set("own_rules", list_addresses(notes.own_rules));
    answer.set("unknown", list_unknown(notes));
}

void write_function(uint64_t address, trace::Options &given, Value &answer)
{
    const bool has_formulas = given.flag("formulas");
    symbolic::OpenView view(ea_t(address), take_view_options(given));
    view.finish();
    if (view.job().is_cancelled())
        throw Cancelled();
    const symbolic::ViewJob::Shown *shown = view.job().shown();
    const std::string problem = view.job().problem();
    if (!shown)
        throw std::runtime_error(problem);

    answer.set("name", Value::text(view.code().name));
    answer.set("detail", Value::text(symbolic::name_of(shown->detail)));
    if (!problem.empty())
        answer.set("problem", Value::text(problem));
    answer.set("text", Value::text(symbolic::to_text(shown->text)));
    if (has_formulas)
        answer.set("formulas", Value::text(shown->formulas.text));
    Value addresses = Value::list();
    for (const symbolic::Line &line : shown->text.lines)
        addresses.push(line.address ? Value::address(*line.address) : Value());
    answer.set("addresses", std::move(addresses));
    Value assumptions = Value::list();
    for (const symbolic::Assumed &each : shown->assumed)
    {
        Value entry = Value::object();
        entry.set("kind", Value::text(symbolic::name_of(each.kind)));
        entry.set("text", Value::text(symbolic::to_text(each)));
        entry.set("addresses", list_addresses(each.addresses));
        assumptions.push(std::move(entry));
    }
    answer.set("assumptions", std::move(assumptions));
    answer.set("unknown", list_unknown(view.notes()));
    Value counts = Value::object();
    for (const auto &[name, count] : shown->counts)
        counts.set(name, Value::number(count));
    answer.set("counts", std::move(counts));
    answer.set("milliseconds", list_times(view));
}

// How far the labels of a view are, or null when nobody wants them.
Value describe_work(const symbolic::OpenView::LabelState &state, bool is_working)
{
    if (!state.is_wanted)
        return Value();
    Value entry = Value::object();
    entry.set("working", Value::boolean(is_working));
    entry.set("version", Value::number(state.version));
    entry.set("stage",
              state.labels ? Value::text(symbolic::name_of(state.labels->stage)) : Value());
    if (!state.problem.empty())
        entry.set("problem", Value::text(state.problem));
    return entry;
}

// The state of an open view, after some of the work that only the main thread can do.
void describe_view(uint64_t number, trace::Options &given, Value &answer)
{
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    symbolic::ViewJob &job = view.job();
    // First of all: when the work has ended by now, `advance` takes the last view.
    const bool is_working = job.is_working(), is_labelling = view.labels().is_working;
    const bool has_more = view.advance(short_time);
    const symbolic::ViewJob::Shown *shown = job.shown();
    answer.set("view", Value::number(number));
    answer.set("name", Value::text(view.code().name));
    answer.set("start", Value::address(view.code().start));
    answer.set("working", Value::boolean(is_working));
    answer.set("waiting", Value::boolean(has_more));
    answer.set("cancelled", Value::boolean(job.is_cancelled()));
    answer.set("version", Value::number(view.version()));
    answer.set("detail", shown ? Value::text(symbolic::name_of(shown->detail)) : Value());
    answer.set("lines", shown ? Value::number(shown->text.lines.size()) : Value());
    if (const std::string problem = job.problem(); !problem.empty())
        answer.set("problem", Value::text(problem));
    answer.set("labels", describe_work(view.labels(), is_labelling));
    answer.set("milliseconds", list_times(view));
}

void open_view(uint64_t address, trace::Options &given, Value &answer)
{
    const uint32_t number = symbolic::open_view(ea_t(address), take_view_options(given));
    const symbolic::OpenView &view = symbolic::find_view(number);
    answer.set("view", Value::number(number));
    answer.set("name", Value::text(view.code().name));
    answer.set("start", Value::address(view.code().start));
    answer.set("unknown", list_unknown(view.notes()));
}

void list_lines(uint64_t number, trace::Options &given, Value &answer)
{
    const uint64_t from = given.number("from").value_or(0);
    const uint64_t count = std::min(given.number("count").value_or(most_lines), most_lines);
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    const symbolic::ViewJob::Shown *shown = view.job().shown();
    const symbolic::OpenView::LabelState state = view.labels();
    Value lines = Value::list();
    if (shown)
        for (uint64_t at = from; at < shown->text.lines.size() && at - from < count; ++at)
            lines.push(describe_line(shown->text.lines[at], state.labels));
    answer.set("version", Value::number(view.version()));
    answer.set("label_version", Value::number(state.version));
    answer.set("from", Value::number(from));
    answer.set("lines", std::move(lines));
}

// The line of the newest text for an address, or the next one with some words.
void find_place(uint64_t number, trace::Options &given, Value &answer)
{
    const std::optional<uint64_t> address = given.number("address");
    const std::optional<std::string> words = given.text("text");
    if (address.has_value() == words.has_value())
        throw std::invalid_argument("either \"address\" or \"text\" has to tell what to find");
    const bool is_backward = words && given.flag("backward");
    const std::optional<uint64_t> from = words ? given.number("from") : std::nullopt;
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    const symbolic::ViewJob::Shown *shown = view.job().shown();
    std::optional<size_t> line;
    if (shown && address)
        line = symbolic::find_line(shown->text, *address);
    else if (shown)
        line = symbolic::find_line(
            shown->text, *words, size_t(from.value_or(is_backward ? shown->text.lines.size() : 0)),
            is_backward);
    answer.set("version", Value::number(view.version()));
    answer.set("line", line ? Value::number(*line) : Value());
}

// The newest text for solvers, and with a line, the question whether execution can come there.
void write_formulas(uint64_t number, trace::Options &given, Value &answer)
{
    const std::optional<uint64_t> line = given.number("line");
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    const symbolic::ViewJob::Shown *shown = view.job().shown();
    if (line && !shown)
        throw std::invalid_argument("there is no text with this line yet");
    answer.set("version", Value::number(view.version()));
    answer.set("formulas", !shown ? Value()
                           : line ? Value::text(shown->formulas.text +
                                                symbolic::write_question(
                                                    shown->formulas, shown->text, size_t(*line)))
                                  : Value::text(shown->formulas.text));
}

Value list_numbers(const std::vector<size_t> &numbers)
{
    Value list = Value::list();
    for (size_t each : numbers)
        list.push(Value::number(each));
    return list;
}

// What a variable of the newest text is, and where it gets its value.
void describe_variable(uint64_t number, trace::Options &given, Value &answer)
{
    const std::optional<std::string> name = given.text("variable");
    if (!name)
        throw std::invalid_argument("\"variable\" has to have the name of one");
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    const symbolic::ViewJob::Shown *shown = view.job().shown();
    const auto lines = shown ? symbolic::find_variable(shown->text, *name) : std::nullopt;
    if (!lines)
        throw std::invalid_argument("the text has no variable \"" + *name + "\"");
    answer.set("version", Value::number(view.version()));
    answer.set("variable", Value::text(*name));
    answer.set("type", Value::text(lines->type));
    answer.set("set", list_numbers(lines->set));
    answer.set("used", list_numbers(lines->used));
    Value sources = Value::list();
    const auto note = shown->variables.find(*name);
    const bool is_known = note != shown->variables.end();
    // Without a note, it is a place in the frame that has a name.
    answer.set("kind", Value::text(is_known ? symbolic::name_of(note->second.kind) : "frame"));
    if (is_known)
        for (const symbolic::VariableNote::Source &each : note->second.sources)
        {
            Value entry = Value::object();
            entry.set("address", Value::address(each.address));
            entry.set("of", each.of.empty() ? Value() : Value::text(each.of));
            entry.set("lines", list_numbers(each.lines));
            sources.push(std::move(entry));
        }
    answer.set("sources", std::move(sources));
    if (!is_known || !note->second.input)
        return;
    // As somebody has to give it to `chernobog_symbolic_open` for another value.
    const symbolic::VariableNote::Input &input = *note->second.input;
    Value place = Value::object();
    if (input.slot)
        place.set("slot", Value::number(*input.slot));
    else
        place.set("register", Value::text(input.of));
    place.set("bytes", Value::number(input.size));
    answer.set("input", std::move(place));
}

// Those that somebody has named, or all that can be used. `omitted` says why others are missing.
std::vector<trace::NumberedRecording>
choose_recordings(const std::optional<std::vector<uint64_t>> &chosen,
                  std::vector<std::string> &omitted)
{
    std::vector<trace::NumberedRecording> found = trace::ida::find_recordings(false, omitted);
    if (!chosen)
        return found;
    std::set<uint64_t> missing(chosen->begin(), chosen->end());
    std::vector<trace::NumberedRecording> result;
    for (trace::NumberedRecording &each : found)
        if (missing.erase(each.number) != 0)
            result.push_back(std::move(each));
    if (!missing.empty())
    {
        std::string problem =
            "recording " + std::to_string(*missing.begin()) + " is not there, or cannot be used";
        for (const std::string &reason : omitted)
            problem += "; " + reason;
        throw std::invalid_argument(problem);
    }
    // Nobody wants the others.
    omitted.clear();
    return result;
}

void label_view(uint64_t number, trace::Options &given, Value &answer)
{
    symbolic::ViewLabelOptions options;
    if (const auto calls = given.number("calls"))
        options.check.most_calls = size_t(std::min<uint64_t>(*calls, most_calls));
    if (const auto most = given.number("limit"))
        options.search.most = std::chrono::milliseconds(std::min(*most, most_milliseconds));
    std::optional<std::vector<uint64_t>> chosen;
    if (given.has("recordings"))
        chosen = given.numbers("recordings");
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    std::vector<std::string> reasons;
    std::vector<trace::NumberedRecording> recordings = choose_recordings(chosen, reasons);
    Value numbers = Value::list(), omitted = Value::list();
    for (const trace::NumberedRecording &each : recordings)
        numbers.push(Value::number(each.number));
    for (std::string &reason : reasons)
        omitted.push(Value::text(std::move(reason)));
    view.label(symbolic::label_view(std::move(recordings), options));
    answer.set("recordings", std::move(numbers));
    answer.set("omitted", std::move(omitted));
}

Value describe_step(const symbolic::RecordedStep &step, const symbolic::Seen &seen)
{
    const auto place = [](uint64_t address)
    { return address == symbolic::RecordedStep::elsewhere ? Value() : Value::address(address); };
    Value entry = Value::object();
    entry.set("from", place(step.from));
    entry.set("to", place(step.to));
    entry.set("count", Value::number(seen.count));
    entry.set("event", Value::number(seen.first));
    return entry;
}

void describe_check(const symbolic::FunctionCheck &check, Value &answer)
{
    answer.set("calls", Value::number(check.calls));
    answer.set("calls_with_other_values", Value::number(check.calls_with_others));
    answer.set("calls_without_values", Value::number(check.calls_without_values));
    answer.set("has_all_calls", Value::boolean(check.has_all_calls));
    answer.set("followed", Value::number(check.followed));
    answer.set("complete", Value::number(check.complete));
    answer.set("instructions", Value::number(check.instructions));
    answer.set("left_out", Value::number(check.left_out));
    answer.set("equal", Value::number(check.equal));
    answer.set("wrong", Value::number(check.wrong));
    Value problems = Value::list(), refuted = Value::list(), unknown = Value::list(),
          ends = Value::list();
    for (const symbolic::FunctionProblem &each : check.problems)
    {
        Value entry = Value::object();
        entry.set("event", Value::number(each.event));
        entry.set("place", Value::text(each.place));
        entry.set("recorded", Value::text(each.recorded));
        entry.set("calculated", Value::text(each.calculated));
        problems.push(std::move(entry));
    }
    for (const auto &[text, event] : check.refuted)
    {
        Value entry = Value::object();
        entry.set("text", Value::text(text));
        entry.set("event", Value::number(event));
        refuted.push(std::move(entry));
    }
    for (const auto &[what, seen] : check.unknown)
    {
        Value entry = Value::object();
        entry.set("place", Value::text(what.first));
        entry.set("reason", Value::text(what.second));
        entry.set("count", Value::number(seen.count));
        entry.set("event", Value::number(seen.first));
        unknown.push(std::move(entry));
    }
    for (const auto &[reason, count] : check.ends)
    {
        Value entry = Value::object();
        entry.set("reason", Value::text(reason));
        entry.set("count", Value::number(count));
        ends.push(std::move(entry));
    }
    answer.set("problems", std::move(problems));
    answer.set("refuted_assumptions", std::move(refuted));
    answer.set("not_compared", std::move(unknown));
    answer.set("ends", std::move(ends));
}

void describe_evidence(uint64_t number, trace::Options &, Value &answer)
{
    const symbolic::OpenView::LabelState state = symbolic::find_view(number).labels();
    answer.set("version", Value::number(state.version));
    if (!state.labels)
        return;
    const symbolic::ViewLabels &labels = *state.labels;
    answer.set("stage", Value::text(symbolic::name_of(labels.stage)));
    answer.set("start", describe_label(labels.labels.start, labels));
    std::map<symbolic::Label, uint64_t> counts;
    for (const auto &[way, entry] : labels.labels.ways)
        ++counts[entry.label];
    Value ways = Value::object();
    for (const symbolic::Label label : {symbolic::Label::recorded, symbolic::Label::proved,
                                        symbolic::Label::unknown, symbolic::Label::impossible})
        ways.set(symbolic::name_of(label), Value::number(counts[label]));
    answer.set("ways", std::move(ways));
    Value recordings = Value::list();
    for (const symbolic::ComparedRecording &each : labels.recordings)
    {
        Value entry = Value::object();
        entry.set("recording", Value::number(each.number));
        if (!each.problem.empty())
            entry.set("problem", Value::text(each.problem));
        Value steps = Value::list();
        for (const auto &[step, seen] : each.refuted)
            steps.push(describe_step(step, seen));
        entry.set("refuted_steps", std::move(steps));
        if (each.check)
            describe_check(*each.check, entry);
        recordings.push(std::move(entry));
    }
    answer.set("recordings", std::move(recordings));
}

void cancel_view(uint64_t number, trace::Options &, Value &)
{
    symbolic::find_view(number).cancel();
}

void close_view(uint64_t number, trace::Options &, Value &) { symbolic::close_view(number); }

// With and without options.
template <void (*fill)(uint64_t, trace::Options &, Value &)>
error_t idaapi answer_with(idc_value_t *arguments, idc_value_t *result)
{
    return reply(result, arguments[0], &arguments[1], fill);
}
template <void (*fill)(uint64_t, trace::Options &, Value &)>
error_t idaapi answer(idc_value_t *arguments, idc_value_t *result)
{
    return reply(result, arguments[0], nullptr, fill);
}

const char args_number_options[] = {VT_LONG, VT_STR, 0};
const char args_number[] = {VT_LONG, 0};
} // namespace

const idc_entry_t symbolic_entries[] = {
    {"chernobog_symbolic", answer_with<write_function>, args_number_options,
     "chernobog_symbolic(ea, options)", "What a function does for every input, as text", true},
    {"chernobog_symbolic_cancel", answer<cancel_view>, args_number,
     "chernobog_symbolic_cancel(view)", "End the work on a view, and keep what is there"},
    {"chernobog_symbolic_close", answer<close_view>, args_number, "chernobog_symbolic_close(view)",
     "Forget a view"},
    {"chernobog_symbolic_code", answer_with<describe_code>, args_number_options,
     "chernobog_symbolic_code(ea, options)",
     "The steps of every machine instruction of a function, as text", true},
    {"chernobog_symbolic_evidence", answer<describe_evidence>, args_number,
     "chernobog_symbolic_evidence(view)", "What the recordings say about a view"},
    {"chernobog_symbolic_find", answer_with<find_place>, args_number_options,
     "chernobog_symbolic_find(view, options)",
     "The line of a view for an address, or the next one with some words", true},
    {"chernobog_symbolic_formulas", answer_with<write_formulas>, args_number_options,
     "chernobog_symbolic_formulas(view, options)",
     "What a view says, as a text in SMT-LIB 2 for solvers", true},
    {"chernobog_symbolic_label", answer_with<label_view>, args_number_options,
     "chernobog_symbolic_label(view, options)",
     "Find out which lines of a view were recorded, and which are only possible", true},
    {"chernobog_symbolic_lines", answer_with<list_lines>, args_number_options,
     "chernobog_symbolic_lines(view, options)", "Lines of a view, in parts with their kinds", true},
    {"chernobog_symbolic_open", answer_with<open_view>, args_number_options,
     "chernobog_symbolic_open(ea, options)",
     "Begin to describe a function in the background, as a view with a number", true},
    {"chernobog_symbolic_status", answer<describe_view>, args_number,
     "chernobog_symbolic_status(view)",
     "How far a view is. The work needs this call again and again for names"},
    {"chernobog_symbolic_variable", answer_with<describe_variable>, args_number_options,
     "chernobog_symbolic_variable(view, options)",
     "What a variable of a view is, and where it gets its value", true},
};
const size_t symbolic_entry_count = sizeof symbolic_entries / sizeof symbolic_entries[0];
} // namespace chernobog::idc
