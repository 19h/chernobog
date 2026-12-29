/* The zstd decoder in one translation unit.
 *
 * Another copy of zstd can be linked into the same program, so every external
 * name gets a prefix. The build passes the directory "lib" of the zstd sources
 * as an include directory. */
#include "zstd_decoder.h"
#include "zstd_names.h"

#define DEBUGLEVEL 0
#define XXH_INLINE_ALL
#define ZSTD_DISABLE_ASM 1
#define ZSTD_LEGACY_SUPPORT 0
#define ZSTD_TRACE 0
#define ZSTD_DEPS_NEED_MALLOC
#define ZSTDLIB_VISIBLE
#define ZSTDERRORLIB_VISIBLE

#include "common/zstd_deps.h"

#include "common/debug.c"
#include "common/entropy_common.c"
#include "common/error_private.c"
/* The remaining files define these two as macros. */
#undef FSE_isError
#undef HUF_isError
#include "common/fse_decompress.c"

/* From common/zstd_common.c, which cannot be renamed completely. */
#define ZSTD_getErrorCode ERR_getErrorCode
#include "decompress/huf_decompress.c"
#include "decompress/zstd_ddict.c"
#include "decompress/zstd_decompress.c"
#include "decompress/zstd_decompress_block.c"

size_t chernobog_trace_unpack(void *target, size_t capacity, const void *source, size_t size)
{
    const size_t written = ZSTD_decompress(target, capacity, source, size);
    return ERR_isError(written) ? (size_t)-1 : written;
}
