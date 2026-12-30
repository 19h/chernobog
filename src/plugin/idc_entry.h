/*
 * Rows of the chernobog_* IDC function table. Only for the files that implement
 * the table.
 */
#pragma once

#include "../common/warn_off.h"
#include <pro.h>
#include <expr.hpp>
#include "../common/warn_on.h"

#include <cstddef>

namespace chernobog::idc
{
struct idc_entry_t
{
    const char *name;
    idc_func_t *handler;
    // Types of the arguments.
    const char *args;
    const char *signature;
    const char *summary;
    // Whether the last argument is text that a script can leave out.
    bool has_optional_text = false;
};

// Execution recordings.
extern const idc_entry_t trace_entries[];
extern const size_t trace_entry_count;
} // namespace chernobog::idc
