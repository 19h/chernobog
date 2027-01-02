[← Architecture](README.md) · [Contributing](../../CONTRIBUTING.md)

# Source map

Where to find the code of a feature, and which parts may use IDA.

| Directory | Contents | Uses the SDK |
|---|---|---|
| `src/plugin/` | Plugin entry, hooks, options dialog, IDC functions | Yes |
| `src/ida_analysis/` | Native analysis, early Hex-Rays passes, writing of rax evidence | Yes, apart from `native_classifier`, `stack_stub` and `proof_receipt` |
| `src/deobf/handlers/` | One unit for each pass of the [optimizer and ctree phases](pipeline.md#3-optimizer) | Yes |
| `src/deobf/analysis/` | What handlers share: expressions, patterns, finite targets, Z3, semantic MBA | Partly |
| `src/deobf/rules/` | [MBA catalog](../specifications/mba/rules.md), its registry and its verifier | Yes |
| `src/hybrid/` | Program snapshot, rax runs, evidence, sessions | `session`, `program_model`, `static_analysis` and others. The runs themselves do not |
| `src/vm/` | VM regions, summaries, captures, transitions; WARBIRD in `src/vm/warbird/` | Only the units with `ida` in their name, and some glue |
| `src/trace/` | Recordings: format, queries, reports, command line | Only `src/trace/ida/` |
| `src/symbolic/` | [Steps of functions](../specifications/symbolic/steps.md), their comparison with recordings, [terms](../specifications/symbolic/terms.md), [models of functions](../specifications/symbolic/models.md), and their [text](../specifications/symbolic/text.md), also as [formulas for solvers](../specifications/symbolic/formulas.md) | Only `src/symbolic/ida/` |
| `src/common/` | Header-only parts: abstract x86, AArch64 encodings, finite domains, memory access | Partly |
| `python/` | Windows and [scripts](../reference/scripts.md) | IDAPython |
| `tests/` | Test programs, IDA probes, fixtures | [Testing](../development/testing.md) |

## Entry points

| To find | Start at |
|---|---|
| Hooks and life cycle | `src/plugin/deobf_plugin.cpp` |
| Order of the passes at `MMAT_LOCOPT` | `run_deobfuscation_passes` in `src/deobf/deobf_main.cpp` |
| Passes at later maturities | `chernobog_optblock_t::func` in `src/deobf/deobf_main.cpp` |
| Detection flags | `detect_obfuscations` in `src/deobf/deobf_main.cpp` |
| Menu actions | The action table in `src/deobf/deobf_main.cpp`, `src/hybrid/session.cpp`, `python/chernobog_trace/actions.py` |
| IDC functions | `idc_entries` in `src/plugin/idc_api.cpp`, `trace_entries` in `src/plugin/idc_trace_api.cpp`, `symbolic_entries` in `src/plugin/idc_symbolic_api.cpp` |
| Options and aliases | `src/plugin/idc_api.cpp`, `src/ida_analysis/analysis_config.cpp`, `src/hybrid/hybrid_config.cpp` |
| Evidence that is published | `src/hybrid/evidence.hpp` |

## Handlers by subject

| Subject | Units in `src/deobf/handlers/` |
|---|---|
| Flattening, dispatchers | `deflatten`, `recurrent_switch`, `dispatcher_thread`, `stack_alias`, `select_chain`, `block_merge` |
| Predicates | `bogus_cf`, `jump_optimizer`, `ctree_switch_fold`, `native_opaque` |
| Indirect control flow | `indirect_branch`, `indirect_call`, `ctree_indirect_call`, `ctree_direct_call`, `hikari_cfg` |
| Calls | `identity_call`, `hikari_wrapper`, `ptr_resolve`, `savedregs`, `objc_resolve`, `resolver_call_args` |
| Data | `string_decrypt`, `stack_string`, `const_decrypt`, `global_const`, `ctree_string_decrypt`, `ctree_const_fold`, `rotating_string_ctree` |
| MBA | `mba_simplify`, `mba_smt` and all `mba_smt_*`, `vm_mba`. `peephole` is built, but nothing calls it |
| AArch64 helpers | `ctree_helper_elide` |

## Rules for the code

- Units that do not use the SDK have tests that run without IDA. Keep a decision in such a
  unit, and the reading of microcode in another one.
- The worker thread of rax gets a copy of everything it needs. It never calls IDA.
- Nothing that changes the program uses `src/symbolic/`. In it, only `recordings/` uses
  `src/trace/`.
- A handler checks its conditions again directly before it changes something.
- Everything that belongs to a database is stored by its context number, because several
  databases can be open.

## Third-party code

| Part | Origin | Use |
|---|---|---|
| `vendor/rax` | Submodule, pinned in `CMakeLists.txt` | Emulator and decoder, linked statically |
| Z3 | Downloaded and built by CMake | Proofs |
| `vendor/cobra`, `vendor/abseil-cpp`, `vendor/highway` | Submodules. The changes to CoBRA are in `patches/cobra/` | [MBA candidates](../specifications/mba/cobra.md) |
| Zstandard, SQLite | Downloaded by `src/trace/CMakeLists.txt` | Recordings and their cache |
| `ida-cmake/` | In this repository, with its own license | CMake support for the SDK |
