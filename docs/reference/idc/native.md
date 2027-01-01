[← IDC functions](README.md) · [Native options](../options/native.md)

# Native analysis functions

What chernobog concludes from the machine code before Hex-Rays sees it. The rules are in
[x86](../../specifications/x86/README.md) and
[proof ownership](../../specifications/x86/proof-ownership.md).

## Run and count

| Function | Returns |
|---|---|
| `chernobog_native_analysis()` | Runs native analysis over the database. Returns the counters. Writes |
| `chernobog_native_stats()` | Object: the counters, without a new run |
| `chernobog_early_stats()` | Object: counters of the passes between flowchart and `MMAT_PREOPTIMIZED` |
| `chernobog_native_opaque()` | Runs the ARM64 [opaque branch pass](../options/deobfuscation.md#native-rewrites). Writes in the modes `patch` and `cfg` |
| `chernobog_hikari_cfg()` | Runs [cross-function dispatch recovery](../../specifications/hikari/cross-function-dispatch.md). Writes in the mode `rewrite` |

The counters of `chernobog_native_stats()`:

| Attributes | Count of |
|---|---|
| `enabled`, `ran` | Whether the analysis is on, and whether this call ran it |
| `redundant_prefixes`, `get_pc_gadgets`, `get_pc_tail_extensions`, `outlined_wrappers` | Recognized instruction sequences |
| `push_return_targets`, `indirect_targets` | Targets found for `RET` and indirect jumps |
| `zero_register_branches`, `opposite_branch_pairs`, `entry_predicates`, `known_flag_branches` | Branches with one possible direction |
| `gaps_retyped`, `orphan_functions` | Code found after auto-analysis |
| `extended_functions` | Functions that got the rest of their code, see [ends of functions](../../specifications/x86/control-flow-repair.md#known-conditions) |
| `direct_jump_decode_attempts`, `direct_jump_targets_decoded`, `direct_jump_heads_reanalyzed`, `direct_jump_decode_truncated` | Decoding at targets of direct jumps |
| `post_scan_heads`, `post_scan_functions`, `post_scan_truncated` | Size of the scan after auto-analysis, and whether it reached its limit |
| `function_updates_scoped`, `function_updates_global` | Notifications about one function, or about all |
| `proof_revalidation_calls`, `proof_revalidation_checks`, `proof_revalidation_skipped`, `proof_metadata_reuses`, `item_topology_invalidations` | Work to keep proofs current |

The counters of `chernobog_early_stats()` are `available`, `enabled`, `flowchart_edges`,
`codegen_returns`, `codegen_setcc`, `codegen_cmov`, `codegen_cmov_memory`,
`generated_gotos`, `folded_instructions`, `character_operands` and `bounded_skips`. They
grow for as long as the database is open.

`chernobog_native_opaque()` returns `ran`, `mode`, `functions_scanned`, `blocks_scanned`,
`conditional_branches`, `predicates_proved` and `branches_patched`.
`chernobog_hikari_cfg()` returns `ran`, `mode`, `root_state_slots`,
`terminal_indirect_branches`, `recovered_dispatchers`, `patched_dispatchers` and
`reachable_functions`. `ran` is `0` when the mode is `off`.

## Inspect

These functions return JSON and change nothing.

| Function | Returns |
|---|---|
| `chernobog_native_evidence(ea)` | The proofs that belong to the function. `fresh` tells whether bytes and recognizer still agree |
| `chernobog_native_condition_diagnostics(ea)` | Every `Jcc`, `SETcc` and `CMOVcc` of the function, with the decision of the flag model and its reason |
| `chernobog_native_region_facts(root_ea)` | Facts about code without a function, from this address on |
| `chernobog_native_candidate_region(data_head_ea)` | The same for a data item that lies in an executable segment. Decodes the bytes, does not create code |
| `chernobog_native_stream_preview(function_ea)` | Overlapping instruction streams of an AMD64 function, what is true in each, and possible repairs |

- A record of `chernobog_native_evidence` has `kind`, `source`, `site`, `target` or
  `value`, `conclusion`, `assumption`, `validation`, and the bytes that the proof depends
  on as `dependency_0`, `dependency_1` and so on.
- `chernobog_native_condition_diagnostics` calculates its rows for this call. A decision
  there is not a proof that something else uses.
- `published` is always `false` in the last three: their results are never turned into
  cross-references.

[Limits](../limits.md) has the size of each result. `omitted` and `truncated` tell when a
limit was reached.

## Create functions at jump targets

`chernobog_recover_indirect_regions(ea, flags)` looks at the proved targets of indirect
jumps in an AMD64 function. It takes the targets that belong to no function.

| `flags` | Effect |
|---|---|
| `0` | Lists the regions. Changes nothing |
| `1` | Creates code and a function at each region that is ready. Writes |
| `3` | Also where existing items without a function overlap the instructions. Writes |

The result has `recovered`, and `regions` with `site`, `target`, `end`, `clear_start`,
`clear_end`, `instructions`, `overlap` and `status`. The bytes of the program stay the
same; items and functions change. Decompile the function first, because the targets are
those of the last run.
