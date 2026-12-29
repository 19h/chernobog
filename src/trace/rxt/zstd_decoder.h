#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C"
{
#endif

    /* Unpacks zstd frames. Returns the number of bytes written, or (size_t)-1
     * when the input is damaged or needs more than capacity bytes. */
    size_t chernobog_trace_unpack(void *target, size_t capacity, const void *source, size_t size);

#ifdef __cplusplus
}
#endif
