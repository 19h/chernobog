[← IDC functions](README.md) · [MBA rules](../../specifications/mba/rules.md)

# MBA rule functions

The rule catalog, how often its rules matched, and the counters of semantic analysis.

| Function | Returns |
|---|---|
| `chernobog_rule_count()` | Number of rules |
| `chernobog_rule_name(index)` | Name of a rule, or `""` |
| `chernobog_rule_hits(name)` | How often it was applied, or `-1` for an unknown name |
| `chernobog_rule_stats()` | Object, below |
| `chernobog_rule_reset_stats()` | `1`. Sets all counters of this page to zero, except those of semantic analysis |
| `chernobog_rule_patterns()` | JSON: the patterns of the catalog |
| `chernobog_rule_inputs()` | JSON: expressions that reached the matcher |
| `chernobog_mba_smt_stats(ea)` | JSON: semantic analysis of the function in its last decompilation |

The catalog and its counters belong to the process, not to a database. The catalog is
filled when chernobog attaches to Hex-Rays; before that, `initialized` is `0`.

| Attributes of `chernobog_rule_stats` | Meaning |
|---|---|
| `initialized`, `rules`, `patterns` | Size of the catalog |
| `verified`, `rejected` | Result of the proof of each rule at startup. Rejected rules are not used |
| `total_matches`, `successful_matches` | Instructions that reached the matcher, and those that a rule replaced |
| `instance_verified`, `instance_disproved`, `instance_unsupported`, `instance_unknown` | Proof of each replacement before it is applied |
| `instance_rejection_reasons`, `instance_unrecorded_rejections` | JSON: why replacements were refused |
| `matching_diagnostics` | JSON: how far instructions came in the matcher, with samples |

The counts in `matching_diagnostics` are `no_ast`, `no_indexed_pattern`,
`structural_mismatch`, `candidate_constraint`, `constant_constraint`,
`replacement_unavailable`, `instance_disproved`, `instance_unsupported`,
`instance_unknown` and `catalog_applied`. [Matching](../../specifications/mba/matching.md)
explains these steps.

`chernobog_rule_inputs` keeps up to `CHERNOBOG_MBA_INPUT_LIMIT`
[samples](../options/deobfuscation.md).

`chernobog_mba_smt_stats` counts `candidates`, `verified`, `applied`, `disproved`,
`unsupported` and `unknown` expressions, `invariants`, and with `exhausted` whether the
time was used up. `algebraic` has the counters of the
[CoBRA backend](../../specifications/mba/cobra.md).
