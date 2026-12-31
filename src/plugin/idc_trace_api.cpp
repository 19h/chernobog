/*
 * The chernobog_trace_* IDC functions, which work with execution recordings.
 *
 * Every function returns a JSON object with "schema" and either the answer or
 * "error" with "code" and "message". Options are JSON objects. A recording is
 * named by its number in the answers, and zero is the active one. The answers
 * are made in src/trace/requests.cpp.
 */
#include "idc_entry.h"

#include "../trace/ida/desk.hpp"

namespace chernobog::idc
{
namespace
{
std::string text_of(const idc_value_t &value)
{
    return value.vtype == VT_STR ? std::string(value.c_str(), value.qstr().length())
                                 : std::string();
}

error_t reply(const trace::Question &question, idc_value_t *result)
{
    const std::string text = trace::ida::ask(question);
    result->set_string(text.c_str(), text.size());
    return eOk;
}

error_t idaapi idc_trace_import(idc_value_t *arguments, idc_value_t *result)
{
    trace::Question question;
    question.name = "import";
    question.path = text_of(arguments[0]);
    question.options = text_of(arguments[1]);
    return reply(question, result);
}

error_t idaapi idc_trace_list(idc_value_t *, idc_value_t *result)
{
    trace::Question question;
    question.name = "list";
    return reply(question, result);
}

error_t idaapi idc_trace_known(idc_value_t *, idc_value_t *result)
{
    trace::Question question;
    question.name = "known";
    return reply(question, result);
}

error_t idaapi idc_trace_cache(idc_value_t *arguments, idc_value_t *result)
{
    trace::Question question;
    question.name = "cache";
    question.options = text_of(arguments[0]);
    return reply(question, result);
}

error_t idaapi idc_trace_priority(idc_value_t *arguments, idc_value_t *result)
{
    trace::Question question;
    question.name = "priority";
    question.options = text_of(arguments[0]);
    return reply(question, result);
}

// Questions about one recording without and with options.
error_t ask_about(const char *name, const idc_value_t *arguments, bool has_options,
                  idc_value_t *result)
{
    trace::Question question;
    question.name = name;
    question.recording = uint64_t(arguments[0].num);
    if (has_options)
        question.options = text_of(arguments[1]);
    return reply(question, result);
}

error_t idaapi idc_trace_status(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("status", arguments, true, result);
}

error_t idaapi idc_trace_select(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("select", arguments, true, result);
}

error_t idaapi idc_trace_describe(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("describe", arguments, true, result);
}

error_t idaapi idc_trace_detach(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("detach", arguments, false, result);
}

error_t idaapi idc_trace_cancel(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("cancel", arguments, false, result);
}

error_t idaapi idc_trace_modules(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("modules", arguments, false, result);
}

error_t idaapi idc_trace_contexts(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("contexts", arguments, false, result);
}

error_t idaapi idc_trace_windows(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("windows", arguments, false, result);
}

error_t idaapi idc_trace_events(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("events", arguments, true, result);
}

error_t idaapi idc_trace_coverage(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("coverage", arguments, true, result);
}

error_t idaapi idc_trace_registers(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("registers", arguments, true, result);
}

error_t idaapi idc_trace_memory(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("memory", arguments, true, result);
}

error_t idaapi idc_trace_values(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("values", arguments, true, result);
}

error_t idaapi idc_trace_calls(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("calls", arguments, true, result);
}

error_t idaapi idc_trace_strings(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("strings", arguments, true, result);
}

error_t idaapi idc_trace_allocations(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("allocations", arguments, true, result);
}

error_t idaapi idc_trace_code(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("code", arguments, true, result);
}

error_t idaapi idc_trace_compare(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("compare", arguments, true, result);
}

error_t idaapi idc_trace_consistency(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("consistency", arguments, true, result);
}

error_t idaapi idc_trace_variables(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("variables", arguments, true, result);
}

error_t idaapi idc_trace_notes(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("notes", arguments, true, result);
}

error_t idaapi idc_trace_annotations(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("annotations", arguments, true, result);
}

error_t idaapi idc_trace_bookmarks(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("bookmarks", arguments, true, result);
}

error_t idaapi idc_trace_overlay(idc_value_t *arguments, idc_value_t *result)
{
    return ask_about("overlay", arguments, true, result);
}

const char args_none[] = {0};
const char args_options[] = {VT_STR, 0};
const char args_recording[] = {VT_LONG, 0};
const char args_recording_options[] = {VT_LONG, VT_STR, 0};
const char args_path_options[] = {VT_STR, VT_STR, 0};
} // namespace

const idc_entry_t trace_entries[] = {
    {"chernobog_trace_import", idc_trace_import, args_path_options,
     "chernobog_trace_import(path, options)",
     "Attach a recording to this database and load it in the background", true},
    {"chernobog_trace_status", idc_trace_status, args_recording_options,
     "chernobog_trace_status(recording, options)",
     "State, contents and mapping of a recording; can wait until it is loaded", true},
    {"chernobog_trace_list", idc_trace_list, args_none, "chernobog_trace_list()",
     "Recordings that are attached to this database"},
    {"chernobog_trace_select", idc_trace_select, args_recording_options,
     "chernobog_trace_select(recording, options)",
     "Make a recording the active one; choose its program, address space and scope", true},
    {"chernobog_trace_describe", idc_trace_describe, args_recording_options,
     "chernobog_trace_describe(recording, options)",
     "Name, tags and notes of a recording, which can be changed", true},
    {"chernobog_trace_detach", idc_trace_detach, args_recording,
     "chernobog_trace_detach(recording)", "Remove a recording from this database; its file stays",
     true},
    {"chernobog_trace_cancel", idc_trace_cancel, args_recording,
     "chernobog_trace_cancel(recording)", "Stop loading a recording", true},
    {"chernobog_trace_modules", idc_trace_modules, args_recording,
     "chernobog_trace_modules(recording)",
     "Loaded modules, and which of them is the program of this database", true},
    {"chernobog_trace_contexts", idc_trace_contexts, args_recording,
     "chernobog_trace_contexts(recording)", "Threads or CPUs, and address spaces", true},
    {"chernobog_trace_windows", idc_trace_windows, args_recording,
     "chernobog_trace_windows(recording)", "Recording windows", true},
    {"chernobog_trace_events", idc_trace_events, args_recording_options,
     "chernobog_trace_events(recording, options)",
     "Executed instructions in their order, compared with this database", true},
    {"chernobog_trace_coverage", idc_trace_coverage, args_recording_options,
     "chernobog_trace_coverage(recording, options)",
     "Executed addresses, compared with this database", true},
    {"chernobog_trace_registers", idc_trace_registers, args_recording_options,
     "chernobog_trace_registers(recording, options)",
     "Registers before and after an event of a recording", true},
    {"chernobog_trace_memory", idc_trace_memory, args_recording_options,
     "chernobog_trace_memory(recording, options)",
     "Contents of memory at an event of a recording, and what tells them", true},
    {"chernobog_trace_values", idc_trace_values, args_recording_options,
     "chernobog_trace_values(recording, options)",
     "Values that registers, accesses and targets had at instructions, and how often", true},
    {"chernobog_trace_calls", idc_trace_calls, args_recording_options,
     "chernobog_trace_calls(recording, options)",
     "Which functions called each other, with their arguments, or how often they did", true},
    {"chernobog_trace_strings", idc_trace_strings, args_recording_options,
     "chernobog_trace_strings(recording, options)",
     "Texts in memory that instructions used, and whether other recordings have them", true},
    {"chernobog_trace_allocations", idc_trace_allocations, args_recording_options,
     "chernobog_trace_allocations(recording, options)",
     "Memory that the program got from malloc and similar functions, and when it was released",
     true},
    {"chernobog_trace_code", idc_trace_code, args_recording_options,
     "chernobog_trace_code(recording, options)",
     "Code that the program made or changed while it ran, and what wrote it", true},
    {"chernobog_trace_compare", idc_trace_compare, args_recording_options,
     "chernobog_trace_compare(recording, options)",
     "What differs between recordings, or between groups or parts of them", true},
    {"chernobog_trace_consistency", idc_trace_consistency, args_recording_options,
     "chernobog_trace_consistency(recording, options)",
     "Whether recordings agree with what analyses conclude about the program", true},
    {"chernobog_trace_priority", idc_trace_priority, args_options,
     "chernobog_trace_priority(options)",
     "Which places the MBA analysis examines first because of recordings, and what became of them",
     true},
    {"chernobog_trace_variables", idc_trace_variables, args_recording_options,
     "chernobog_trace_variables(recording, options)",
     "The variables of a decompiled function, and where their values can be observed", true},
    {"chernobog_trace_notes", idc_trace_notes, args_recording_options,
     "chernobog_trace_notes(recording, options)",
     "What a recording tells about each line of a decompiled function", true},
    {"chernobog_trace_annotations", idc_trace_annotations, args_recording_options,
     "chernobog_trace_annotations(recording, options)",
     "Shows notes from a recording in the pseudocode, or none", true},
    {"chernobog_trace_bookmarks", idc_trace_bookmarks, args_recording_options,
     "chernobog_trace_bookmarks(recording, options)",
     "Marked events of a recording, which can be changed, exported and imported", true},
    {"chernobog_trace_overlay", idc_trace_overlay, args_recording_options,
     "chernobog_trace_overlay(recording, options)",
     "Show coverage as colors in the windows of this database, which keeps its own ones", true},
    {"chernobog_trace_known", idc_trace_known, args_none, "chernobog_trace_known()",
     "Recordings that this or other databases have used"},
    {"chernobog_trace_cache", idc_trace_cache, args_options, "chernobog_trace_cache(options)",
     "Data that was derived from recordings; can be removed", true},
};
const size_t trace_entry_count = sizeof trace_entries / sizeof trace_entries[0];
} // namespace chernobog::idc
