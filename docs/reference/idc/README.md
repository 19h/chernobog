[← Documentation home](../../../README.md) · [Scripting guide](../../guides/scripting.md)

# IDC functions

The IDC functions of chernobog cover everything the menus do, and much that has no menu.
IDAPython calls them through the IDC interpreter: the
[scripting guide](../../guides/scripting.md) has a helper for that.

| Page | Functions |
|---|---|
| [Deobfuscation](deobfuscation.md) | State, options, detection, transformation, requests, caches |
| [Native analysis](native.md) | Listing analysis, native proofs, regions without a function |
| [Emulation](emulation.md) | rax runs, evidence, strings, targets, solver transcripts |
| [VM regions](vm.md) | Regions, summaries, captures, transitions, WARBIRD |
| [Rules](rules.md) | The MBA rule catalog and its counters |
| [Recordings](recordings.md) | `chernobog_trace_*` |
| [Formulas](symbolic.md) | `chernobog_symbolic`, `chernobog_symbolic_*` |

`chernobog_help()` returns the list that the loaded build registers.

## Conventions

**Database.** A call works on the database that is current in IDA. The functions exist
while at least one database is open.

**Addresses.** An argument named `ea` accepts any address inside a function and means that
function. Other names, such as `insn_ea`, `root_ea` or `data_head_ea`, mean exactly this
address.

**Results.** A failure is a result, not an IDC error.

| Result | On failure |
|---|---|
| Number | `0`, or `-1` where `0` is a valid answer |
| String | `""` |
| Object | All attributes exist, and `ok`, `available` or `ran` is `0` |
| JSON text | `available` is `false`, or there is an `error` |

- Addresses and hashes in objects are signed 64-bit numbers. `BADADDR` is `-1`.
- JSON results of the evidence functions write addresses as text, for example
  `"0x4010c3"`.
- The object of `chernobog_status()` calls automatic mode `auto_mode`, because `auto` is
  a keyword of IDC.

**Hex-Rays.** Functions that need the decompiler attach to it when it is available. If it
is not, they fail as described above.

**Time.** A call returns when its work is done. Only `chernobog_trace_import` and
`chernobog_warbird_start` work in the background.

**Changes.** The tables mark functions that can change the database with *writes*. See
[proofs and mutation](../../architecture/proofs-and-mutation.md).

## Index

| Function | Page |
|---|---|
| `chernobog_activate()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_analyze(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_clear_all()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_clear_cache()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_clear_function(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_decompile(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deep_deobfuscate(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deep_deobfuscate_text(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deobfuscate(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deobfuscate_all()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deobfuscate_range(start, end)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_deobfuscate_text(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_detect(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_detect_flatten(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_early_stats()` | [Native analysis](native.md) |
| `chernobog_enabled_for(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_evidence_state(ea)` | [Emulation](emulation.md) |
| `chernobog_evidence_view(ea)` | [Emulation](emulation.md) |
| `chernobog_get_option(name)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_help()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_hikari_cfg()` | [Native analysis](native.md) |
| `chernobog_list_options()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_mba_smt_stats(ea)` | [Rules](rules.md) |
| `chernobog_native_analysis()` | [Native analysis](native.md) |
| `chernobog_native_candidate_region(data_head_ea)` | [Native analysis](native.md) |
| `chernobog_native_condition_diagnostics(ea)` | [Native analysis](native.md) |
| `chernobog_native_evidence(ea)` | [Native analysis](native.md) |
| `chernobog_native_opaque()` | [Native analysis](native.md) |
| `chernobog_native_region_facts(root_ea)` | [Native analysis](native.md) |
| `chernobog_native_stats()` | [Native analysis](native.md) |
| `chernobog_native_stream_preview(function_ea)` | [Native analysis](native.md) |
| `chernobog_obf_names(mask)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_pending(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_rax_branch(ea, insn_ea, expected_taken)` | [Emulation](emulation.md) |
| `chernobog_rax_cancel()` | [Emulation](emulation.md) |
| `chernobog_rax_clear()` | [Emulation](emulation.md) |
| `chernobog_rax_explore(ea)` | [Emulation](emulation.md) |
| `chernobog_rax_fresh(ea)` | [Emulation](emulation.md) |
| `chernobog_rax_result_name(code)` | [Emulation](emulation.md) |
| `chernobog_rax_show()` | [Emulation](emulation.md) |
| `chernobog_rax_string(ea, index)` | [Emulation](emulation.md) |
| `chernobog_rax_string_count(ea)` | [Emulation](emulation.md) |
| `chernobog_rax_summary(ea)` | [Emulation](emulation.md) |
| `chernobog_rax_target(ea, insn_ea, index)` | [Emulation](emulation.md) |
| `chernobog_rax_target_count(ea, insn_ea)` | [Emulation](emulation.md) |
| `chernobog_rax_use_string(ea, index)` | [Emulation](emulation.md) |
| `chernobog_rax_use_string_count(ea)` | [Emulation](emulation.md) |
| `chernobog_recover_indirect_regions(ea, flags)` | [Native analysis](native.md) |
| `chernobog_request(ea)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_rule_count()` | [Rules](rules.md) |
| `chernobog_rule_hits(name)` | [Rules](rules.md) |
| `chernobog_rule_inputs()` | [Rules](rules.md) |
| `chernobog_rule_name(index)` | [Rules](rules.md) |
| `chernobog_rule_patterns()` | [Rules](rules.md) |
| `chernobog_rule_reset_stats()` | [Rules](rules.md) |
| `chernobog_rule_stats()` | [Rules](rules.md) |
| `chernobog_set_option(name, value)` | [Deobfuscation](deobfuscation.md) |
| `chernobog_settings()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_solver_evidence(ea)` | [Emulation](emulation.md) |
| `chernobog_solver_state(ea)` | [Emulation](emulation.md) |
| `chernobog_status()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_symbolic(ea, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_cancel(view)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_close(view)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_code(ea, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_evidence(view)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_find(view, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_formulas(view, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_label(view, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_lines(view, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_open(ea, options)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_status(view)` | [Formulas](symbolic.md) |
| `chernobog_symbolic_variable(view, options)` | [Formulas](symbolic.md) |
| `chernobog_trace_allocations(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_annotations(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_bookmarks(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_cache(options)` | [Recordings](recordings.md) |
| `chernobog_trace_calls(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_cancel(recording)` | [Recordings](recordings.md) |
| `chernobog_trace_code(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_compare(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_consistency(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_contexts(recording)` | [Recordings](recordings.md) |
| `chernobog_trace_coverage(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_describe(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_detach(recording)` | [Recordings](recordings.md) |
| `chernobog_trace_events(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_import(path, options)` | [Recordings](recordings.md) |
| `chernobog_trace_known()` | [Recordings](recordings.md) |
| `chernobog_trace_list()` | [Recordings](recordings.md) |
| `chernobog_trace_memory(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_modules(recording)` | [Recordings](recordings.md) |
| `chernobog_trace_notes(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_overlay(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_priority(options)` | [Recordings](recordings.md) |
| `chernobog_trace_registers(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_select(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_status(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_strings(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_values(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_variables(recording, options)` | [Recordings](recordings.md) |
| `chernobog_trace_windows(recording)` | [Recordings](recordings.md) |
| `chernobog_version()` | [Deobfuscation](deobfuscation.md) |
| `chernobog_vm_regions(ea)` | [VM regions](vm.md) |
| `chernobog_vm_states(ea)` | [VM regions](vm.md) |
| `chernobog_vm_summaries(ea)` | [VM regions](vm.md) |
| `chernobog_vm_temporal_prefix_strings(ea, input_json, bindings_json)` | [VM regions](vm.md) |
| `chernobog_vm_temporal_string_state(ticket, lease)` | [VM regions](vm.md) |
| `chernobog_vm_temporal_strings(ea, input_json, bindings_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace(ea, seed)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate(data_head_ea, seed)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_input(data_head_ea, seed, input_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow(root_ea, seed, local_file_path)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow_checkpoint(observed_pc, seed, entry_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow_replay(data_head_ea, seed, entry_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow_replay_memory(data_head_or_observed_tail_ea, seed, entry_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow_states(data_head_ea, seed, local_file_path)` | [VM regions](vm.md) |
| `chernobog_vm_trace_candidate_shadow_use(root_ea, seed, local_file_path, use_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_check(ea, seed, input_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_input(ea, seed, input_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_owned_shadow_replay_memory(owned_code_head_ea, seed, entry_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_temporal(ea, seed, input_json, bindings_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_temporal_check(ea, seed, input_json, bindings_json)` | [VM regions](vm.md) |
| `chernobog_vm_trace_walk(ea, seed, input_json)` | [VM regions](vm.md) |
| `chernobog_vm_transitions(ea)` | [VM regions](vm.md) |
| `chernobog_warbird_cancel()` | [VM regions](vm.md) |
| `chernobog_warbird_poll()` | [VM regions](vm.md) |
| `chernobog_warbird_profiles()` | [VM regions](vm.md) |
| `chernobog_warbird_start(ea, profile_index, hexadecimal_key)` | [VM regions](vm.md) |
