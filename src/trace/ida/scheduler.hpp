#pragma once
#include "../priorities.hpp"
#include "../../common/warn_off.h"
#include <pro.h>
#include "../../common/warn_on.h"

// Recordings can say where an analysis of a function begins, if the user wants that. Nothing
// else about the analysis depends on them. Everything runs in the main thread.
namespace chernobog::trace::ida::scheduler
{
// The microcode of a function is made again, and analyses of it follow. Must be told before the
// conclusions of the last time are forgotten. Null when recordings have no say. When they
// should have one but cannot, the schedule has the usual order and tells why. Never throws.
std::shared_ptr<Schedule> begin(ea_t function) noexcept;

// The settings, which are options of this process, and the last schedules of the current
// database.
Priorities &current();
// These are for the conclusions, which know when what was done is out of date for a function
// or for all of them.
void forget(ea_t function) noexcept;
void forget_all() noexcept;
void remove_database(int64_t database);
} // namespace chernobog::trace::ida::scheduler
