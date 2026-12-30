[← Documentation home](../../README.md) · [Options](options/README.md)

# Limits

What chernobog does not do, and the budgets that make it stop. When a budget is used up,
the code stays as it was. Each [specification](../specifications/README.md) chapter lists
the limits of its analysis.

## What it does not do

- It needs the Hex-Rays decompiler for the processor. Only the native analysis of the
  listing works without it.
- Native analysis is for 32-bit and 64-bit x86. For AArch64 there are
  [pointer authentication](../specifications/arm64/pointer-authentication.md) and two
  [opt-in rewrites](options/deobfuscation.md#native-rewrites).
- It does not defeat anti-debugging or emulator detection.
- It does not unpack programs, and does not write to the input file.
- It does not translate code of a virtual machine into pseudocode. The
  [VM functions](../specifications/vm/README.md) describe regions and check
  observations.
- Results of emulation never prove that a branch, target or value is the only one.
- Changed versions of Hikari can use forms that no chapter describes. They stay as they
  are.

## Known wrong results

In these cases chernobog changes something that is not equivalent, or leaves out code. Each
one was reproduced.

| Case | Result | Avoid it |
|---|---|---|
| An x86 loop with a constant start value, **also in programs that are not obfuscated** | The [function is cut off](../specifications/x86/control-flow-repair.md#known-conditions) behind the branch of the loop. The pseudocode shows `JUMPOUT` or an endless loop, and callers can end after the call | `CHERNOBOG_IDA_KNOWN_FLAGS=0` before the file is loaded |
| An x86 branch that is never taken, where only this branch leads to the next instruction | The same | The same |
| A flattening dispatcher that compares with `cmp state, K` and `jne next`, with state constants such as `0xDEAD1001` | The pseudocode [skips cases](../specifications/hikari/flattening.md#proof-and-assumptions) | None with an option. Look for `[deflatten] Deflattening complete` in the log, and compare with the original pseudocode |
| A call through a function pointer in a global variable | The [comment](../specifications/hikari/indirect-control.md#known-wrong-result) names the variable as the target | Do not use the comment |
| AArch64 `CBNZ` or `TBNZ` on the zero register | The [function is cut off](../specifications/x86/control-flow-repair.md#zero-register-branches) in the same way | `CHERNOBOG_IDA_ZERO_REGISTER=0` before the file is loaded |
| `CHERNOBOG_WRITABLE_CONST=2` and a read through a pointer in a global variable | The value is a [part of the pointer](../specifications/hikari/data.md#writable-constants) | `CHERNOBOG_WRITABLE_CONST=1` |
| A dispatcher of the [state constants](../specifications/hikari/flattening.md#proof-and-assumptions) that also counts or stores something | The effect is lost for the edges that were replaced | None with an option |
| Several jumps through one table, where the first index is a constant from read-only memory, for example an interpreter with its bytecode in `.rodata` | The pseudocode ends at the first jump with `__asm { jmp … }`, and the handlers are missing. The same code with writable bytecode is complete | `CHERNOBOG_DISABLE=1` |

## Time

| Work | Limit | Option |
|---|---|---|
| Semantic MBA for one function | 1 s | |
| The same in *Deep deobfuscate* | 30 s | |
| One Z3 query, if nothing else is stated | 5 s | |
| One opaque predicate | 1 s | |
| Proof of one catalog rule at one width | 250 ms | |
| Recurrent switch: one query, whole function | 1 s, 30 s | |
| One rax run | 1 s and 200000 instructions | `CHERNOBOG_RAX_TIMEOUT_MS`, `CHERNOBOG_RAX_MAX_INSNS` |
| One VM capture | 250 ms or 1 s, and 4096 instructions | |

Budgets in time depend on the computer. The same function can therefore give another
result on a slower one. The `exhausted` counter of `chernobog_mba_smt_stats()` tells when
semantic MBA ran out of time.

## Size

| Work | Limit |
|---|---|
| Native proofs of one database | 4096 |
| Instructions in the native dataflow analysis of a function | 4096 |
| Alternative values that native dataflow follows | 8 |
| [Finite dispatch](../specifications/x86/finite-dispatch.md): inputs of a table, targets of a jump | 256, 128 |
| Function created by `chernobog_recover_indirect_regions` | 256 instructions, 4 KiB |
| 32-bit [stack stub](../specifications/x86/stack-transfers.md) | 128 bytes, 32 instructions |
| Recurrent switch: blocks in a path, paths for a case, all paths | 32, 256, 4096 |
| Encrypted string in microcode | 1024 bytes |
| Image that rax copies | 512 MiB, or `CHERNOBOG_RAX_MAX_IMAGE_BYTES` |
| Image for VM captures and WARBIRD | 64 MiB |
| Function that Hex-Rays decompiles | That of `hexrays.cfg`, or `CHERNOBOG_MAX_FUNCSIZE_KB` |

## Results of inspection functions

| Function | Limit |
|---|---|
| `chernobog_native_evidence` | 128 proofs, 64 dependencies each |
| `chernobog_native_condition_diagnostics` | 4096 instructions, 64 conditions, 64 supporting facts each |
| `chernobog_native_region_facts`, `chernobog_native_candidate_region` | 128 instructions, 256 references to each |
| `chernobog_native_stream_preview` | 16384 bytes, 4096 instructions, 8192 edges |
| `chernobog_evidence_view` | 256 edges, 1024 events, 128 of each other list, 64 model bindings |
| `chernobog_solver_evidence` | 128 queries for each of 16 functions, 4 MiB together |
| `chernobog_rule_stats`, `chernobog_rule_inputs` | 64 samples. The second one keeps 1024 with `CHERNOBOG_MBA_INPUT_LIMIT=1024` |
| `chernobog_trace_*` | 1000000 rows, 65536 bytes of memory |

A result that was cut has `truncated`, or tells in `omitted` or `unrecorded` how much is
missing.
