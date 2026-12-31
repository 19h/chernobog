#pragma once
#include "code_versions.hpp"
#include "report.hpp"

// Code that programs made or changed as results of queries, see report.hpp.
namespace chernobog::trace
{
struct CodeOrder
{
    // Only instructions whose memory had another one, too.
    bool is_changed = false;
    // Also those that the recording does not show to be made or changed.
    bool has_unchanged = false;
    // One row for code that lies close together and was made in the same way.
    bool has_regions = false;
    // Position in the list of rows, and how many of them.
    uint64_t from = 0;
    size_t limit = 0;
};

struct CodeRows
{
    // "next" is a position in the list.
    Table table;
    // The first instruction of each row that ran.
    std::vector<CodeVersion> code;
    // How many rows and how many instructions there are.
    uint64_t count = 0, instructions = 0;
    // Instructions of which it is not known whether something has written them, because
    // the recording does not tell where they are in the memory of the machine.
    uint64_t unplaced = 0;
    // Whether the recording has what instructions wrote, and what something else did.
    // Code from there that never changed is missing otherwise.
    bool has_writes = false, has_changes = false;
};

// Rows in the order of their addresses. "written" is the event that wrote some of the
// code last before it ran, and "site" its instruction. For a region they are those of
// the instruction that ran first, which is at "entry".
CodeRows describe_code(const Store &store, const std::vector<CodeVersion> &versions,
                       const CodeOrder &order, Progress *progress = nullptr);
// Adds what is known about all rows.
void set_facts(Value &result, const CodeRows &rows);
constexpr size_t default_code = 100;
} // namespace chernobog::trace
