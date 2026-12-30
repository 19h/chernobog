#pragma once
#include "notes.hpp"

// Choosing which notes the text of functions has, and asking for them.
namespace chernobog::trace
{
// What a session shows next to the text of functions.
struct NoteSettings
{
    NoteMode mode = NoteMode::off;
    // As in a question.
    uint64_t recording = 0;
    Options filter{Value::object()};
    // Only for `NoteMode::historical`.
    std::optional<uint64_t> event;
    // Grows with every change.
    uint64_t version = 0;
};

// Throws a RequestError when the recording cannot be used now, and
// std::invalid_argument when the settings do not fit it.
NoteOrder read_note_order(const Session &session, const NoteSettings &settings,
                          std::shared_ptr<const FunctionText> text, DatabaseReader &database);

// Changes the settings.
Value ask_annotations(const Context &context, Options &options);
// The notes for one function, whatever the settings are.
Value ask_notes(const Context &context, Options &options);
// The variables of a function, and where their values can be observed.
Value ask_variables(const Context &context, Options &options);
} // namespace chernobog::trace
