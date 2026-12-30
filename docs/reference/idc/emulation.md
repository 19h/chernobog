[← IDC functions](README.md) · [rax options](../options/rax.md)

# Emulation and evidence functions

Run a function with rax, and read what the runs showed. [Emulation](../../specifications/emulation/README.md)
explains the model, and [the evidence workspace](../../guides/evidence-workspace.md) shows
the same data in a window.

chernobog keeps the evidence of one function for each database. A new exploration
replaces it. Questions about another function answer that nothing is available.

## Run

| Function | Returns |
|---|---|
| `chernobog_rax_explore(ea)` | A code, below. Reuses evidence that is still current |
| `chernobog_rax_result_name(code)` | Its name |
| `chernobog_rax_fresh(ea)` | `1` when the evidence is about this function and the database has not changed since |
| `chernobog_rax_cancel()` | `1`. Stops running jobs at the next instruction |
| `chernobog_rax_clear()` | `1`. Removes the evidence |
| `chernobog_rax_show()` | `1`. Prints the last report |

| Code | Name | Meaning |
|---|---|---|
| 0 | `already_fresh` | Current evidence exists |
| 1 | `explored` | New evidence |
| 2 | `disabled` | rax is off |
| 3 | `unavailable` | No function, no session, or no Hex-Rays |
| 4 | `cancelled` | Stopped |
| 5 | `failed` | The diagnostic is in `chernobog_rax_summary` and in the Output window |

## Summary

`chernobog_rax_summary(ea)` returns an object.

| Attributes | Meaning |
|---|---|
| `available`, `fresh`, `generation`, `function_hash`, `image_hash` | Identity of the evidence |
| `arch`, `name`, `focus`, `objc_selector`, `explicit_arguments`, `explicit_arguments_known`, `diagnostic` | The function |
| `inputs`, `runs`, `completed_runs`, `returned_runs`, `entry_sites_visited`, `entry_inputs_truncated` | Runs |
| `instruction_budget_runs`, `timeout_runs`, `escaped_image_runs`, `function_boundary_runs`, `unmodeled_external_runs`, `environment_model_failure_runs`, `definitive_terminal_runs` | Why runs ended |
| `external_model_runs`, `synthetic_entry_context_runs`, `attempted_steps_unknown_runs`, `context_incomplete_runs`, `permission_violating_runs`, `summarized_calls` | Runs with models or gaps |
| `executed_instruction_addresses`, `branches`, `conditional_observations`, `conditional_sites`, `predicate_state_inputs`, `indirect_observations`, `indirect_targets`, `indirect_sites`, `unique_indirect_targets` | Control flow |
| `image_reads`, `image_writes`, `final_write_ranges`, `pointer_value_reads`, `executable_pointer_reads`, `self_modifying_ranges` | Memory of the program |
| `memory_observation_requested_runs`, `memory_observation_available_runs`, `allocation_lifetimes`, `use_snapshots`, `temporal_observation_available_runs`, `temporal_capture_complete_runs`, `temporal_capture_truncated_runs`, `temporal_prefix_complete_runs` | Recorded reads, objects and uses |
| `ida_instruction_heads`, `static_instructions`, `ida_macro_heads`, `ida_macro_components`, `smir_effects`, `context_identity_ranges`, `context_identity_bytes`, `executed_addresses_without_static_record` | Static analysis for the runs |
| `decoder_comparisons`, `decoder_disagreements`, `decoder_disagreement_flags`, `decoder_size_disagreements`, `decoder_flow_disagreements`, `decoder_target_disagreements`, `decoder_fallthrough_disagreements` | IDA's decoder compared with that of rax |

## Results of the runs

| Function | Returns |
|---|---|
| `chernobog_rax_string_count(ea)` | Number of strings that were the same in all usable runs |
| `chernobog_rax_string(ea, index)` | Object: `ok`, `address`, `value`, `length`, `observations`, `eligible_runs` |
| `chernobog_rax_use_string_count(ea)` | Number of strings that were seen where they are used |
| `chernobog_rax_use_string(ea, index)` | Object, below |
| `chernobog_rax_target_count(ea, insn_ea)` | Number of targets seen at an indirect call or jump |
| `chernobog_rax_target(ea, insn_ea, index)` | Object: `ok`, `target`, `kind`, `observations`, `runs` |
| `chernobog_rax_branch(ea, insn_ea, expected_taken)` | Compares the claim "always taken" (`1`) or "never taken" (`0`) with the runs |

- A string with a use has `value`, `site`, `context`, `callee`, `occurrence`, `argument`,
  `producer`, `first_sequence`, `last_sequence`, `read_count`, `observed_bytes`,
  `object_site`, `object_callee`, `object_occurrence`, `object_size`, `offset`,
  `model_kind`, `prefix_runs`, `observations` and `eligible_runs`.
- `chernobog_rax_branch` returns `verdict_name`: `no-observation`, `corroborated`,
  `counterexample` or `mixed`. `veto` is `1` when a run with a complete context
  contradicts the claim. `matching`, `opposing`, `opposing_context_complete` and `other`
  are numbers of runs.

All of these are observations. None says that another string, target or direction is
impossible.

## Evidence as JSON

| Function | Returns |
|---|---|
| `chernobog_evidence_view(ea)` | The records of the runs |
| `chernobog_evidence_state(ea)` | `available`, `fresh`, `revision` and `generation` only |
| `chernobog_solver_evidence(ea)` | The queries that Z3 answered for the function, with their models |
| `chernobog_solver_state(ea)` | The same without formulas and models |

`chernobog_evidence_view` has the lists `edges`, `events`, `lifetimes`, `runs`, `claims`,
`read_streams`, `use_strings` and `model_bindings`, and in `omitted` how many records did
not fit. Old evidence stays visible with `fresh: false`. Poll the two state functions, and
get the views when `revision` or `generation` changes.
