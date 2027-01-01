/*
 * The chernobog_symbolic_* IDC functions, which describe what functions do.
 *
 * Every function returns a JSON object with "schema" and either the answer or
 * "error" with "code" and "message", as those for recordings do.
 */
#include "idc_entry.h"

#include "../symbolic/code/text.hpp"
#include "../symbolic/ida/views.hpp"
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

Value describe_line(const symbolic::Line &line)
{
    Value entry = Value::object();
    entry.set("indent", Value::number(line.indent));
    entry.set("address", line.address ? Value::address(*line.address) : Value());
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

// The state of an open view, after some of the work that only the main thread can do.
void describe_view(uint64_t number, trace::Options &given, Value &answer)
{
    given.finish();
    symbolic::OpenView &view = symbolic::find_view(number);
    symbolic::ViewJob &job = view.job();
    // First of all: when the work has ended by now, `advance` takes the last view.
    const bool is_working = job.is_working();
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
    Value lines = Value::list();
    if (shown)
        for (uint64_t at = from; at < shown->text.lines.size() && at - from < count; ++at)
            lines.push(describe_line(shown->text.lines[at]));
    answer.set("version", Value::number(view.version()));
    answer.set("from", Value::number(from));
    answer.set("lines", std::move(lines));
}

void cancel_view(uint64_t number, trace::Options &, Value &)
{
    symbolic::find_view(number).job().cancel();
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
    {"chernobog_symbolic_lines", answer_with<list_lines>, args_number_options,
     "chernobog_symbolic_lines(view, options)", "Lines of a view, in parts with their kinds", true},
    {"chernobog_symbolic_open", answer_with<open_view>, args_number_options,
     "chernobog_symbolic_open(ea, options)",
     "Begin to describe a function in the background, as a view with a number", true},
    {"chernobog_symbolic_status", answer<describe_view>, args_number,
     "chernobog_symbolic_status(view)",
     "How far a view is. The work needs this call again and again for names"},
};
const size_t symbolic_entry_count = sizeof symbolic_entries / sizeof symbolic_entries[0];
} // namespace chernobog::idc
