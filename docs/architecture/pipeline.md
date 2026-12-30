[← Architecture](README.md) · [Specifications](../specifications/README.md)

# Pipeline

Every pass in the order in which it runs. "Function" means that the pass runs only for
functions that are [requested](../reference/idc/deobfuscation.md#requests-and-caches), or
for all in automatic mode. "Always" means that only its own option or
`CHERNOBOG_DISABLE` turns it off.

## 1. Listing

| When | Pass | Runs |
|---|---|---|
| IDA decodes or analyzes an instruction | [Native analysis](../specifications/x86/README.md): prefixes, `call`/`pop`, `push`/`ret`, stack stubs, flags, indirect jumps | Always |
| Auto-analysis is finished | Scan of all functions: targets of direct jumps, gaps, code without a function | Always |
| After it | [Dispatch between functions](../specifications/hikari/cross-function-dispatch.md) (AArch64) | `CHERNOBOG_HIKARI_CFG`, also with `CHERNOBOG_DISABLE` |
| After it | [Native opaque branches](../specifications/hikari/predicates.md) (AArch64) | `CHERNOBOG_NATIVE_OPAQUE` |

When bytes, items or functions change later, the affected proofs are made again.

## 2. Flowchart and generation

| Hex-Rays event | Pass | Runs |
|---|---|---|
| `hxe_flowchart` | Exploration with [rax](../specifications/emulation/README.md) | Automatic mode |
| | [Projection](../specifications/hikari/indirect-control.md) of code that indirect jumps reach | Function |
| | Edges for [`call`/`pop` and `push`/`ret`](../specifications/x86/get-pc.md) | Always |
| Microcode filter | Resolved `RET`, [conditions](../specifications/x86/flags.md), [pointer authentication](../specifications/arm64/pointer-authentication.md) | Always |
| `hxe_microcode` | Branches for the projections, `goto` for resolved returns, conditions of [overlapping streams](../specifications/x86/control-flow-repair.md), [generated MBA](../specifications/mba/synthesis.md) | Always |
| `hxe_preoptimized` | [Constants](../specifications/x86/dataflow.md) and character operands | Always |
| `hxe_begin_inlining`, `hxe_inlined_function` | [Forwarding functions](../specifications/hikari/calls.md) | Function |
| `hxe_locopt` | Addresses that inlining left behind | Function |

If the database or the flowchart has changed in a way that Hex-Rays has to see,
chernobog asks it to begin again.

## 3. Optimizer

For all passes in this section: function.

**Each instruction, at every maturity.** [Constants from memory](../specifications/hikari/data.md),
[VM-family MBA](../specifications/mba/README.md) with `CHERNOBOG_VM`, and the
[MBA catalog](../specifications/mba/rules.md).

**`MMAT_LOCOPT`.** One pass over the function. A row runs when `chernobog_detect` has set
its [flag](../reference/idc/deobfuscation.md#detection); without a flag it always runs.

| Order | Pass | Flag |
|---|---|---|
| 1 | [Stack aliases](../specifications/hikari/flattening.md) | |
| 2 | Detection | |
| 3 | [Dispatcher paths](../specifications/hikari/flattening.md) | |
| 4 | [Select chains](../specifications/hikari/select-chains.md) | `select_chain` |
| 5 | [VM-family MBA](../specifications/mba/README.md) | `vm_mba` |
| 6 | Merge of split blocks | `split_blocks` |
| 7 | [Strings](../specifications/hikari/data.md). First pass only | `string_enc` |
| 8 | [Stack strings](../specifications/hikari/data.md) | `stack_string` |
| 9 | [Encrypted constants](../specifications/hikari/data.md) | `const_enc` |
| 10 | [Constants from memory](../specifications/hikari/data.md) | `global_const` |
| 11 | Stores that nobody reads, with `CHERNOBOG_DEAD_GLOBAL_STORES` | |
| 12 | [Pointers to pointers](../specifications/hikari/calls.md). First pass only | `ptr_indirect` |
| 13 | [Substituted expressions](../specifications/mba/README.md) | `substitution` |
| 14 | [Indirect branches](../specifications/hikari/indirect-control.md) | `indirect_br` |
| 15 | [Indirect calls](../specifications/hikari/indirect-control.md) | `indirect_call` |
| 16 | [Identity functions](../specifications/hikari/calls.md) | `identity_call` |
| 17 | [Function wrappers](../specifications/hikari/calls.md) | `func_wrapper` |
| 18 | [Saved registers](../specifications/hikari/calls.md) | `savedregs` |
| 19 | [Objective-C calls](../specifications/hikari/calls.md) | `objc_obfusc` |
| 20 | [Opaque predicates](../specifications/hikari/predicates.md) | `bogus_cf` |
| 21 | Dispatcher paths again | |
| 22 | [Flattening](../specifications/hikari/flattening.md) | `flattened` |
| 23 | [Semantic MBA](../specifications/mba/synthesis.md) | |

"First pass only" passes change the database. A later decompilation of the same function
skips them, because the result is already there.

**Later maturities.**

| Maturity or event | Passes |
|---|---|
| `MMAT_CALLS` | Stack aliases, dispatcher paths, arguments of [resolver calls](../specifications/hikari/calls.md), VM-family MBA, indirect calls, semantic MBA |
| `hxe_build_callinfo`, `hxe_callinfo_built` | Types of resolved calls, results in a register pair |
| `MMAT_GLBOPT1` | Semantic MBA, constants from memory, deferred identity functions, flattening |
| `hxe_glbopt` | [Finite tables](../specifications/hikari/indirect-control.md), indirect calls and branches, branches with a constant condition |
| `MMAT_GLBOPT2` | VM-family MBA, substituted expressions, semantic MBA |
| `hxe_prealloc` | Finite loads and call arguments, stack aliases, dispatcher paths |

## 4. Ctree

At `CMAT_FINAL`:

| Order | Pass | Runs |
|---|---|---|
| 1 | Constant expressions | Function |
| 2 | `switch` with a constant or opaque selector | Function |
| 3 | Unused results of AArch64 pointer authentication helpers | Function |
| 4 | [Indirect calls](../specifications/hikari/indirect-control.md) | Function |
| 5 | Casts of functions with a known address become direct calls | Function |
| 6 | [Strings](../specifications/hikari/data.md), also those that [rax has seen](../specifications/emulation/strings.md) | Function, or when display strings exist |

`Ctrl+Shift+D` runs the string pass once more on the tree that it got.

## See what ran

The Output window lists the detected flags and the number of changes of each pass.
`CHERNOBOG_VERBOSE=1` adds messages, and `CHERNOBOG_DEBUG=1` writes
[log files](../reference/options/deobfuscation.md#logs). For the listing, compare
`chernobog_native_stats()` with a run under `CHERNOBOG_DISABLE=1`.
