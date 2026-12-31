#pragma once
#include "../deobf_types.h"
#include "../analysis/mba_smt.hpp"

namespace chernobog::trace
{
class Schedule;
}

namespace chernobog::mba_smt
{
// Elapsed work is accumulated across all maturities of one MBA generation.
struct FunctionBudget
{
    Backend backend = selected_backend();
    const char *backend_notice = backend_diagnostic();
    Profile profile = Profile::Normal;
    SnapshotToken snapshot;
    unsigned limit_ms = 1000;
    uint64_t spent_ns = 0;
    bool defer_packed_spills = false;
    size_t catalog_applied = 0, cleanup_applied = 0, handler_changes = 0;
    // Which places are examined first, when recordings have a say in that. Null
    // for the usual order.
    std::shared_ptr<trace::Schedule> schedule;
    Statistics totals;
};

bool has_volatile_inputs(ea_t entry);
int simplify(mbl_array_t *mba, FunctionBudget &budget);
} // namespace chernobog::mba_smt
