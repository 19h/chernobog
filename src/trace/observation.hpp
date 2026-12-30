#pragma once
#include "coverage.hpp"
#include "program_code.hpp"
#include "report.hpp"

// What recordings tell about the code of a database.
namespace chernobog::trace
{
// About one or more addresses. Code that ran there although the database shows
// something else is only counted, because it says nothing about the database.
struct Observation
{
    // Addresses of instructions that the database shows, and of others.
    uint64_t matching = 0, different = 0;
    // Bytes of the first ones.
    uint64_t bytes = 0;
    // All executions, and those that did not complete. The recording may be
    // unable to tell about these.
    uint64_t executions = 0, failures = 0;
    // The most completed executions of a single address.
    uint64_t highest = 0;
    // The first event, or `Query::no_event` when it is not known.
    uint64_t first = Query::no_event;

    void add(const Observation &other);
};

// Executed code of the program that a database is about.
class ObservedCode
{
  public:
    // The code is in the order of its addresses in the database, where the
    // program started at `base`. Something else must keep the recordings.
    ObservedCode(const std::vector<CoveredCode> &code, uint64_t base) : code_(code), base_(base) {}

    // What was observed at these addresses, when the program starts at `base` now.
    Observation find(const AddressRange &range, uint64_t base, CodeComparer &comparer) const;

  private:
    const std::vector<CoveredCode> &code_;
    const uint64_t base_;
};

struct FunctionView
{
    // From this address on.
    uint64_t from = 0;
    size_t limit = size_t(max_rows);
    // Whether functions of which nothing was observed have rows.
    bool shows_unobserved = false;
    // As in `CoverageView`.
    bool shows_first = false, has_failures = false;
};
// The functions of the database with what was observed of them, in the order of
// their addresses.
Table describe_functions(const ObservedCode &code, const std::vector<DatabaseFunction> &functions,
                         uint64_t base, CodeComparer &comparer, const FunctionView &view);
} // namespace chernobog::trace
