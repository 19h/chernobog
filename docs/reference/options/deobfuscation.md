[← Options](README.md) · [Hikari specification](../../specifications/hikari/README.md) · [MBA specification](../../specifications/mba/README.md)

# Deobfuscation options

Automatic mode, the microcode and ctree passes, and logs.

## When chernobog runs

| Variable | Default | Values |
|---|---|---|
| `CHERNOBOG_AUTO` | off | `1`: explore every function with rax and deobfuscate it when Hex-Rays decompiles it. Off: only functions that you request |
| `CHERNOBOG_DISABLE` | off | Any value that does not begin with `0`: no transformation, also no native analysis. The plugin stays loaded. Use it to compare results. Two things stay on: the names for [pointer authentication](../../specifications/arm64/pointer-authentication.md), and `CHERNOBOG_HIKARI_CFG` when it is set, with its patches |
| `CHERNOBOG_RESET` | off | Any value that does not begin with `0`: clear the decompiler cache once when chernobog attaches to Hex-Rays |
| `CHERNOBOG_MAX_FUNCSIZE_KB` | not set | 1–1048576, decimal digits only: the size limit of Hex-Rays for a function, in KiB, for this process. `hexrays.cfg` does not change. An invalid value stops chernobog from attaching to Hex-Rays |

A larger function limit can cost much time and memory. Hex-Rays also has a limit on the
complexity of a function, which this option does not change.

## MBA

| Variable | Default | Values | Specification |
|---|---|---|---|
| `CHERNOBOG_MBA_SMT` | on | `0` turns off semantic synthesis | [Synthesis](../../specifications/mba/synthesis.md) |
| `CHERNOBOG_MBA_BACKEND` | `cobra` | `cobra` or `legacy`: the generator of candidates. Any other text selects the default. A build without CoBRA always uses `legacy` | [CoBRA](../../specifications/mba/cobra.md) |
| `CHERNOBOG_MBA_AFFINE` | off | `1`: also reconstruct affine expressions with Z3 | [MBA](../../specifications/mba/README.md) |
| `CHERNOBOG_MBA_INPUT_LIMIT` | 64 | `1024` keeps up to 1024 samples of expressions for `chernobog_rule_inputs()`. No other value has an effect | [Matching](../../specifications/mba/matching.md) |

With an [execution recording](../../guides/recordings/README.md), these two change what the
synthesis [examines first](../../guides/recordings/order.md):

| Variable | Default | Values |
|---|---|---|
| `CHERNOBOG_TRACE_PRIORITY` | `off` | `observed`: code that a recording has executed. `disagreements`: where a recording refutes a conclusion. Any other text means `off` |
| `CHERNOBOG_TRACE_PRIORITY_DETERMINISTIC` | off | Any value but `0`: wait for the recordings, and ignore what was decompiled before, so that the order is always the same |

## VM-family handlers

| Variable | Default | Values |
|---|---|---|
| `CHERNOBOG_VM` | off | `1`: detect and rewrite VM-family MBA handlers. Set it before the first decompilation |
| `CHERNOBOG_VM_Z3` | off | `1`: also simplify what is left with Z3 |
| `CHERNOBOG_VM_CARRIER_POOL` | empty | 32-bit carrier constants, separated by commas, semicolons or spaces |

See [VM-family MBA](../../specifications/mba/README.md). These options do not control the
inspection of [VM regions](../../specifications/vm/README.md).

## Constants and memory

These options are off because they assume something that chernobog cannot check.

| Variable | Values | Assumes | Specification |
|---|---|---|---|
| `CHERNOBOG_WRITABLE_CONST` | `1`: replace reads of writable scalars that the code reads and never writes directly, and whose address is not taken | Nothing writes to them indirectly | [Data](../../specifications/hikari/data.md) |
| | `2`: also scalars and arrays whose address is taken, and relocated code pointers in writable data | The same, also through every pointer to them | |
| `CHERNOBOG_DEAD_GLOBAL_STORES` | `1`: remove stores to writable scalars that have an automatic name and no direct read | Nothing reads them indirectly or from outside | [Data](../../specifications/hikari/data.md) |
| `CHERNOBOG_STACK_ALIAS_OBJECTS` | `1`: keep values of local pointers across a call that gets the address of another local object | The callee stays inside the object it gets | [Flattening](../../specifications/hikari/flattening.md) |

## Native rewrites

These options patch instructions in the database. The patches use the patch mechanism of
IDA, so that the original bytes can be restored. See
[proofs and mutation](../../architecture/proofs-and-mutation.md).

| Variable | Default | Values | Specification |
|---|---|---|---|
| `CHERNOBOG_HIKARI_CFG` | off | `1`: find AArch64 dispatch edges between functions, and add references and comments. `2`: also replace the computation of the target by direct branches | [Dispatch between functions](../../specifications/hikari/cross-function-dispatch.md) |
| `CHERNOBOG_NATIVE_OPAQUE` | off | `1`: replace AArch64 conditional branches with a proved outcome by `B` or `NOP` | [Predicates](../../specifications/hikari/predicates.md) |

Both run once, after auto-analysis. `chernobog_hikari_cfg()` and
`chernobog_native_opaque()` run them again.

## Calls

| Variable | Default | Values | Specification |
|---|---|---|---|
| `CHERNOBOG_INLINE_FORWARDERS` | on | `0` turns off the inlining of small AMD64 forwarding functions | [Calls](../../specifications/hikari/calls.md) |

## Logs

| Variable | Default | Values |
|---|---|---|
| `CHERNOBOG_VERBOSE` | off | `1`: more messages in the Output window |
| `CHERNOBOG_DEBUG` | off | `1`: write logs of the passes to `/tmp` |
| `CHERNOBOG_MBA_DEBUG` | off | Any value that does not begin with `0`: write decisions about affine expressions to `/tmp/chernobog_mba_debug.log` |
| `CHERNOBOG_VM_DEBUG` | off | The same for VM-family handlers, in `/tmp/chernobog_vm_debug.log` |
| `CHERNOBOG_VM_DUMP_JSON` | off | `1`: write the summary of a VM-family handler to `/tmp/chernobog_vm_summary_<address>.json` |

Files are not written on Windows. The files of `CHERNOBOG_DEBUG` are:

| File in `/tmp` | Pass |
|---|---|
| `chernobog_debug.log` | Plugin and Hex-Rays callbacks |
| `optblock_debug.log` | Order and results of the microcode passes |
| `indirect_call_debug.log`, `ctree_indirect_call_debug.log` | Indirect calls |
| `xor_string_debug.log`, `ctree_string_debug.log` | Strings |
| `chernobog_global_const_debug.log` | Constants |
| `chernobog_hikari_cfg.log` | Dispatch between functions |

## Batch

| Variable | Use |
|---|---|
| `CHERNOBOG_CFF_BATCH_EA` | Function for the plugin argument `0x434646`. See [actions](../actions.md) |

## Without effect

`CHERNOBOG_PATCH_BRANCHES` is still accepted, but nothing reads it.
