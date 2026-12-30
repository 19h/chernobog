[← Options](README.md) · [Native x86 specification](../../specifications/x86/README.md)

# Native analysis options

These options control what chernobog adds to the listing during auto-analysis, and what
it does in Hex-Rays before the optimizer runs. All switches are on by default. `0`,
`false`, `no` or `off` turns one off.

Set them before IDA starts. The analysis of the listing reads them when the database is
opened, the Hex-Rays part when chernobog attaches to Hex-Rays.

## Main switches

| Variable | Turns off |
|---|---|
| `CHERNOBOG_IDA_ANALYSIS` | Everything on this page, and the writing of rax evidence to the database |
| `CHERNOBOG_IDA_EARLY_HEXRAYS` | The Hex-Rays part |
| `CHERNOBOG_DISABLE=1` | All transformations of chernobog, including everything on this page. Only the names for [pointer authentication](../../specifications/arm64/pointer-authentication.md) stay |

## Listing

| Variable | Finding | Specification |
|---|---|---|
| `CHERNOBOG_IDA_REDUNDANT_PREFIX` | Redundant instruction prefixes | [Control-flow repair](../../specifications/x86/control-flow-repair.md) |
| `CHERNOBOG_IDA_CALL_POP` | `CALL`/`POP` and other get-PC gadgets | [Get-PC](../../specifications/x86/get-pc.md) |
| `CHERNOBOG_IDA_PUSH_RET` | `PUSH`/`RET` transfers and 32-bit stack stubs | [Stack transfers](../../specifications/x86/stack-transfers.md) |
| `CHERNOBOG_IDA_ZERO_REGISTER` | AArch64 `CBZ`, `CBNZ`, `TBZ`, `TBNZ` on the zero register | [Control-flow repair](../../specifications/x86/control-flow-repair.md) |
| `CHERNOBOG_IDA_OPPOSITE_BRANCHES` | Two adjacent branches that cover both outcomes | same |
| `CHERNOBOG_IDA_ENTRY_PREDICATES` | Predicates on flags near a function entry | same |
| `CHERNOBOG_IDA_KNOWN_FLAGS` | Conditions that are decided by known flags | same, [flags](../../specifications/x86/flags.md) |
| `CHERNOBOG_IDA_INDIRECT_BRANCHES` | Indirect branches with a known target | same |
| `CHERNOBOG_IDA_JUMP_GAPS` | Bytes between a jump and its target | same |
| `CHERNOBOG_IDA_DIRECT_JUMP_DECODE` | Undefined bytes at the target of an existing direct jump | same |
| `CHERNOBOG_IDA_ORPHAN_FUNCTIONS` | Direct call targets that are not functions | same |
| `CHERNOBOG_IDA_OUTLINE_WRAPPERS` | Small wrapper functions that are marked as outlined | same |

## Hex-Rays

| Variable | Pass | Hook |
|---|---|---|
| `CHERNOBOG_IDA_CALL_POP_FLOWCHART` | Edges of get-PC gadgets and stack stubs in the flowchart | `hxe_flowchart` |
| `CHERNOBOG_IDA_CALL_POP_CODEGEN` | Microcode for their `RET` | Microcode filter |
| `CHERNOBOG_IDA_CONDITION_CODEGEN` | `SETcc` and `CMOVcc` with a known condition | Microcode filter |
| `CHERNOBOG_IDA_GENERATED_GOTOS` | Resolved returns that the filter did not see | `hxe_microcode` |
| `CHERNOBOG_IDA_EARLY_CONSTANTS` | Constant folding in generated microcode | `hxe_microcode`, `hxe_preoptimized` |
| `CHERNOBOG_IDA_FORCE_CHAR_STRINGS` | Character display for stores that build a string | `hxe_preoptimized` |

## Bounds

A value outside the range is moved to its nearest end. Reaching a bound stops that
analysis. It does not produce a partial conclusion.

| Variable | Default | Range | Limits |
|---|---:|---|---|
| `CHERNOBOG_IDA_POP_RET_DEPTH` | 4 | 1–64 | Instructions of a get-PC gadget, in the listing |
| `CHERNOBOG_IDA_GADGET_SCAN_DEPTH` | 8 | 1–64 | The same, in Hex-Rays |
| `CHERNOBOG_IDA_FLAG_SCAN_DEPTH` | 8 | 1–64 | Instructions before a condition |
| `CHERNOBOG_IDA_REGISTER_SCAN_DEPTH` | 0 | 0–1024 | Instructions before a value. `0` means the default of each analysis, 64 for `PUSH`/`RET` |
| `CHERNOBOG_IDA_WRAPPER_MAX_INSNS` | 20 | 1–256 | Instructions of an outlined wrapper |
| `CHERNOBOG_IDA_WRAPPER_MAX_CALLERS` | 1 | 0–1000000 | Callers of an outlined wrapper. `0` means any number |
| `CHERNOBOG_IDA_ORPHAN_SCAN_INSNS` | 2000 | 1–1000000 | Instructions that are decoded for one new function |
| `CHERNOBOG_IDA_POST_SCAN_HEADS` | 1000000 | 1–100000000 | Heads in the scan for new functions |
| `CHERNOBOG_IDA_POST_SCAN_FUNCTIONS` | 100000 | 1–10000000 | Functions in the scan for wrappers |
| `CHERNOBOG_IDA_DIRECT_JUMP_TARGETS` | 256 | 0–4096 | Jump targets that are checked for decoding. `0` admits none |
| `CHERNOBOG_IDA_MAX_GAP` | 0x100 | 0–0x100000 | Bytes in a jump gap |
| `CHERNOBOG_IDA_ENTRY_WINDOW` | 0x10 | 0–0x100000 | Bytes after an entry in which predicates are examined |
| `CHERNOBOG_IDA_EARLY_MAX_BLOCKS` | 100000 | 1–1000000 | Blocks for a Hex-Rays pass |
| `CHERNOBOG_IDA_EARLY_MAX_INSNS` | 1000000 | 1–100000000 | Instructions for a Hex-Rays pass |

`chernobog_native_stats()` returns what was found and whether a scan was cut short
(`post_scan_truncated`, `direct_jump_decode_truncated`). `chernobog_early_stats()` counts
passes that a bound has stopped as `bounded_skips`.

## Diagnostics

| Variable | Output window shows |
|---|---|
| `CHERNOBOG_IDA_GET_PC_TRACE=1` | Decisions about get-PC gadgets and native edges |
| `CHERNOBOG_IDA_REVALIDATION_TRACE=1` | How many proofs were checked again after a change of the database |
