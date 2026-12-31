#pragma once
#include "requests.hpp"
#include <stdexcept>

// What several questions have in common.
namespace chernobog::trace
{
// Why there is no answer, with a code from `answer`.
struct RequestError : std::runtime_error
{
    RequestError(std::string kind, const std::string &message)
        : std::runtime_error(message), code(std::move(kind))
    {
    }
    std::string code;
};

// The same as text, with an empty code when there is none.
struct Problem
{
    std::string code, message;
};
// About the exception that is being handled.
Problem describe_failure();

// A question and what can be used for its answer.
struct Context
{
    Session &session;
    DatabaseReader &database;
    const Question &question;
    const Runner &run;
};

const char *name_of(MappingState state);
const char *name_of(CodeMatch match);
// Null for empty text.
Value describe_text(const std::string &text);
Value list_texts(const std::vector<std::string> &texts);

// "recording", "status", "file" and "mapping" of an attachment.
void set_state(Value &value, const Attachment &attachment);
// What every answer about a recording starts with.
Value start_answer(const Attachment &attachment);
Value finish_answer(Value start, Table table);

// These throw a RequestError when there is no such attachment, or when it is not
// loaded. Zero is the active one.
const Attachment &find_attachment(const Session &session, uint64_t number);
const Attachment &find_loaded(const Session &session, uint64_t number);
inline const Attachment &find_attachment(const Context &context)
{
    return find_attachment(context.session, context.question.recording);
}
inline const Attachment &find_loaded(const Context &context)
{
    return find_loaded(context.session, context.question.recording);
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
FilterOrder read_filter(Options &options, const Scope &scope);
Filter make_filter(const FilterOrder &order, const LoadedRecording &recording, Progress *progress);

// Finds addresses that events used in the database.
class EventMapper
{
  public:
    explicit EventMapper(const LoadedRecording &recording)
        : store_(recording.store()), mapping_(recording.mapping)
    {
    }
    std::optional<uint64_t> find(uint64_t event, const std::optional<uint32_t> &space,
                                 uint64_t address) const;

  private:
    const Store &store_;
    const Mapping &mapping_;
};

// Adds "code", which tells whether the database shows this at the address, and
// "database_bytes" with what it has instead. Both are null without an address.
void set_match(Value &row, const std::optional<uint64_t> &address, const rxt::Form &form,
               CodeComparer &comparer);

// The number of rows that are wanted.
size_t read_limit(Options &options, uint64_t usual);
} // namespace chernobog::trace
