#pragma once
#include "report.hpp"
#include "session.hpp"

namespace chernobog::trace
{
// What a database has from an address on, with an item of each for every byte.
struct DatabaseCode
{
    std::vector<uint8_t> bytes;
    // Whether the database has the byte.
    std::vector<bool> is_known;
    // Whether the loader changes it, as for `compare_code`.
    std::vector<bool> is_fixed;
};

// The database that a session belongs to.
class DatabaseReader
{
  public:
    virtual ~DatabaseReader() = default;
    // Is called in the thread that asks.
    virtual DatabaseCode read(uint64_t address, size_t size) = 0;
};

// Something that a script or a window wants to know or to change.
struct Question
{
    // The name of the function without "chernobog_trace_", such as "events".
    std::string name;
    // Number of an attachment, or zero for the active one.
    uint64_t recording = 0;
    // Only for "import".
    std::string path;
    // A JSON object, or empty.
    std::string options;
};

// Does work that can take long and touches neither the session nor the
// database, so that it can be done in another thread. It returns when the work
// is done, and passes on what it throws.
using Runner = std::function<void(const std::function<void(Progress *)> &work)>;

// Answers with a JSON object. It has "schema", and "error" with "code" and
// "message" when there is no answer. The codes are:
//
//   invalid      the question or an option is wrong
//   no-recording there is no such attachment
//   loading, failed, cancelled
//                the recording cannot be used now
//   unmapped, ambiguous, stale
//                the addresses of the database mean nothing in the recording
//   unavailable  the recording does not have what is wanted
//   damaged      the recording is damaged
//   storage      a file cannot be read or written
//   internal     something else
//
// Rows are those of the command line. Everything runs in the thread of the
// session, except for the work of `run`. Meanwhile others can ask.
std::string answer(Session &session, DatabaseReader &database, const Question &question,
                   const Runner &run);
// An answer with only an error.
std::string refuse(const std::string &code, const std::string &message);
} // namespace chernobog::trace
