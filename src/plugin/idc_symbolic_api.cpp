/*
 * The chernobog_symbolic_* IDC functions, which describe what functions do.
 *
 * Every function returns a JSON object with "schema" and either the answer or
 * "error" with "code" and "message", as those for recordings do.
 */
#include "idc_entry.h"

#include "../symbolic/code/text.hpp"
#include "../symbolic/explore/describe.hpp"
#include "../symbolic/ida/names.hpp"
#include "../symbolic/ida/reader.hpp"
#include "../symbolic/print/assumed.hpp"
#include "../symbolic/print/tidy.hpp"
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

// Larger than every function.
constexpr uint64_t most_bytes_of_a_part = uint64_t(1) << 30;

// `fill` gets the address, the options and the answer.
using Fill = std::function<void(ea_t, trace::Options &, Value &)>;
error_t reply(idc_value_t *arguments, idc_value_t *result, const Fill &fill)
{
    Value answer = Value::object();
    answer.set("schema", Value::number(1));
    try
    {
        trace::Options given(arguments[1].vtype == VT_STR
                                 ? std::string(arguments[1].c_str(), arguments[1].qstr().length())
                                 : std::string());
        fill(ea_t(arguments[0].num), given, answer);
    }
    catch (const std::invalid_argument &problem)
    {
        answer.set("error", describe_error("invalid", problem));
    }
    catch (const std::exception &problem)
    {
        answer.set("error", describe_error("unavailable", problem));
    }
    const std::string text = answer.json();
    result->set_string(text.c_str(), text.size());
    return eOk;
}

// All options are for the reader.
symbolic::Code read_code(ea_t address, trace::Options &given, symbolic::ReadNotes &notes)
{
    symbolic::ReadOptions options;
    options.part_size =
        uint32_t(std::min<uint64_t>(given.number("part_size").value_or(0), most_bytes_of_a_part));
    options.without_microcode = given.flag("without_microcode");
    given.finish();
    return symbolic::read_function(address, &notes, options);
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

error_t idaapi idc_symbolic_code(idc_value_t *arguments, idc_value_t *result)
{
    return reply(arguments, result,
                 [](ea_t address, trace::Options &given, Value &answer)
                 {
                     symbolic::ReadNotes notes;
                     const symbolic::Code code = read_code(address, given, notes);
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
                 });
}

// Milliseconds for each part of the work.
class Times
{
  public:
    void end(const char *part)
    {
        const auto now = std::chrono::steady_clock::now();
        const auto used = std::chrono::duration_cast<std::chrono::microseconds>(now - last_);
        parts.set(part, Value::thousandths(uint64_t(used.count())));
        last_ = now;
    }

    Value parts = Value::object();

  private:
    std::chrono::steady_clock::time_point last_ = std::chrono::steady_clock::now();
};

Value count_parts(const symbolic::Description &description, const symbolic::Outline &outline,
                  const symbolic::Text &text)
{
    size_t impossible = 0, unknown = 0;
    for (const symbolic::Block &block : description.code->blocks)
        for (const symbolic::Block::Target &target : block.targets)
            impossible += target.is_impossible;
    for (const auto &[way, answer] : description.answers)
        unknown += answer == symbolic::Answer::unknown;
    Value counts = Value::object();
    const std::pair<const char *, size_t> all[] = {{"jumps", text.jumps},
                                                   {"splits", description.splits},
                                                   {"questions", description.questions},
                                                   {"impossible_ways", impossible},
                                                   {"unknown_ways", unknown},
                                                   {"hidden_stores", outline.hidden_stores},
                                                   {"hidden_conditions", outline.hidden_conditions},
                                                   {"older_memories", outline.older_memories}};
    for (const auto &[name, count] : all)
        counts.set(name, Value::number(count));
    return counts;
}

void write_function(ea_t address, trace::Options &given, Value &answer)
{
    Times times;
    symbolic::ReadNotes notes;
    symbolic::Code code = read_code(address, given, notes);
    times.end("read");
    const symbolic::Description description = symbolic::describe(std::move(code));
    times.end("model");
    symbolic::NameReader reader(ea_t(description.code->start), *description.code);
    const symbolic::Signature signature = reader.read_signature();
    symbolic::Outline outline = symbolic::make_outline(*description.model, signature);
    symbolic::tidy(outline);
    times.end("outline");
    reader.read_frame(notes.frame_start);
    reader.read_items(symbolic::list_addresses(outline));
    times.end("names");
    symbolic::Text text = symbolic::write_text(*description.code, outline, signature, reader.names);
    const std::vector<symbolic::Assumed> assumed =
        symbolic::list_assumptions(*description.model, outline, text);
    std::vector<symbolic::Line> comments = symbolic::write_assumptions(assumed);
    text.lines.insert(text.lines.begin(), std::make_move_iterator(comments.begin()),
                      std::make_move_iterator(comments.end()));
    times.end("text");

    answer.set("name", Value::text(description.code->name));
    answer.set("text", Value::text(symbolic::to_text(text)));
    Value addresses = Value::list();
    for (const symbolic::Line &line : text.lines)
        addresses.push(line.address ? Value::address(*line.address) : Value());
    answer.set("addresses", std::move(addresses));
    Value assumptions = Value::list();
    for (const symbolic::Assumed &each : assumed)
    {
        Value entry = Value::object();
        entry.set("kind", Value::text(symbolic::name_of(each.kind)));
        entry.set("text", Value::text(symbolic::to_text(each)));
        entry.set("addresses", list_addresses(each.addresses));
        assumptions.push(std::move(entry));
    }
    answer.set("assumptions", std::move(assumptions));
    answer.set("unknown", list_unknown(notes));
    answer.set("counts", count_parts(description, outline, text));
    answer.set("milliseconds", std::move(times.parts));
}

error_t idaapi idc_symbolic(idc_value_t *arguments, idc_value_t *result)
{
    return reply(arguments, result, write_function);
}

const char args_ea_options[] = {VT_LONG, VT_STR, 0};
} // namespace

const idc_entry_t symbolic_entries[] = {
    {"chernobog_symbolic", idc_symbolic, args_ea_options, "chernobog_symbolic(ea, options)",
     "What a function does for every input, as text", true},
    {"chernobog_symbolic_code", idc_symbolic_code, args_ea_options,
     "chernobog_symbolic_code(ea, options)",
     "The steps of every machine instruction of a function, as text", true},
};
const size_t symbolic_entry_count = sizeof symbolic_entries / sizeof symbolic_entries[0];
} // namespace chernobog::idc
