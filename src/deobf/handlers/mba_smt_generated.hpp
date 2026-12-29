#pragma once
#include "mba_smt.h"

chernobog::mba_smt::FunctionBudget *chernobog_generation_budget(mba_t *mba);

namespace chernobog::mba_smt
{
using ReadConstant = bool (*)(ea_t, int, uint64 &);
// No implicit register clobbers. Memory operations are still explicit effects.
bool generated_explicit_effects(const minsn_t &ins);
int simplify_generated(mba_t &mba, ReadConstant read_constant);
} // namespace chernobog::mba_smt
