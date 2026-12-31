/*
 * The chernobog_symbolic_* IDC functions, which describe what functions do.
 *
 * Every function returns a JSON object with "schema" and either the answer or
 * "error" with "code" and "message", as those for recordings do.
 */
#include "idc_entry.h"

#include "../symbolic/code/text.hpp"
#include "../symbolic/ida/reader.hpp"
#include "../trace/options.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::idc
{
namespace
{
using trace::Value;

error_t reply(const Value &answer, idc_value_t *result)
{
    const std::string text = answer.json();
    result->set_string(text.c_str(), text.size());
    return eOk;
}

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

error_t idaapi idc_symbolic_code(idc_value_t *arguments, idc_value_t *result)
{
    Value answer = Value::object();
    answer.set("schema", Value::number(1));
    try
    {
        trace::Options given(arguments[1].vtype == VT_STR
                                 ? std::string(arguments[1].c_str(), arguments[1].qstr().length())
                                 : std::string());
        symbolic::ReadOptions options;
        options.part_size = uint32_t(
            std::min<uint64_t>(given.number("part_size").value_or(0), most_bytes_of_a_part));
        options.without_microcode = given.flag("without_microcode");
        given.finish();
        symbolic::ReadNotes notes;
        const symbolic::Code code =
            symbolic::read_function(ea_t(arguments[0].num), &notes, options);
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
        Value unknown = Value::list();
        for (const auto &[address, name] : notes.unknown)
        {
            Value entry = Value::object();
            entry.set("address", Value::address(address));
            entry.set("name", Value::text(name));
            unknown.push(std::move(entry));
        }
        answer.set("unknown", std::move(unknown));
    }
    catch (const std::invalid_argument &problem)
    {
        answer.set("error", describe_error("invalid", problem));
    }
    catch (const std::exception &problem)
    {
        answer.set("error", describe_error("unavailable", problem));
    }
    return reply(answer, result);
}

const char args_ea_options[] = {VT_LONG, VT_STR, 0};
} // namespace

const idc_entry_t symbolic_entries[] = {
    {"chernobog_symbolic_code", idc_symbolic_code, args_ea_options,
     "chernobog_symbolic_code(ea, options)",
     "The steps of every machine instruction of a function, as text", true},
};
const size_t symbolic_entry_count = sizeof symbolic_entries / sizeof symbolic_entries[0];
} // namespace chernobog::idc
