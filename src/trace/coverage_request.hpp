#pragma once
#include "request_parts.hpp"

// Which addresses of the program one or several recordings executed.
namespace chernobog::trace
{
struct CoverageOrder
{
    struct Part
    {
        // Of the attachment.
        uint32_t number = 0;
        std::shared_ptr<const LoadedRecording> recording;
        FilterOrder filter;
    };
    // The wanted recordings, and then those whose addresses must not be in the
    // result.
    std::vector<Part> parts;
    size_t wanted = 0;
    // Whether the question names recordings that belong together.
    bool is_combined = false;
    // Whether all wanted recordings must have an address.
    bool is_shared = false;
    // Whether the first event is wanted.
    bool has_first = false;

    // An attachment that cannot be used although all were wanted.
    struct Omission
    {
        uint32_t number = 0;
        std::string code, message;
    };
    std::vector<Omission> omissions;
};
// Reads the options that say which executions count. Throws a RequestError when
// a recording cannot be used.
CoverageOrder read_coverage(const Context &context, Options &options);

struct ProgramCoverage
{
    // The address is that of the database if the order is about the program.
    std::vector<CoveredCode> code;
    // Whether the recordings tell which executions did not complete.
    bool has_failures = false;

    // What each part of the order executed, before they were put together.
    struct Count
    {
        uint64_t addresses = 0, executions = 0;
    };
    std::vector<Count> counts;
};
// Can run in another thread.
ProgramCoverage find_program_coverage(const CoverageOrder &order, Progress *progress = nullptr);
// Adds "recordings" with what each of them had, and "unusable" with those that
// were left out.
void describe_parts(Value &result, const Session &session, const CoverageOrder &order,
                    const ProgramCoverage &coverage);

Value ask_coverage(const Context &context, Options &options);
} // namespace chernobog::trace
