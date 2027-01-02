[← Contributing](../../CONTRIBUTING.md) · [Verification](verification.md)

# Testing

Three kinds of tests: programs that run without IDA, probes that run inside IDA, and
measurements on larger inputs. Only the first kind runs in CI for every change.

## Test programs

```sh
cmake --preset native-release
cmake --build --preset native-release
ctest --test-dir build --output-on-failure
ctest --test-dir build -R 'chernobog\.x86' --output-on-failure    # a part of them
```

They need no IDA and no license. `chernobog.mba_catalog` and a few others use a small
replacement for the SDK classes that they touch.

| Targets | Test |
|---|---|
| `chernobog.core` | Bit vectors, native classification |
| `chernobog.x86_abstract`, `chernobog.x86_stream`, `chernobog.analysis_prefix` | [Native x86](../specifications/x86/README.md): transfer rules, streams, prefixes |
| `chernobog.finite_domain`, `chernobog.stack_stubs`, `chernobog.stream_repair` | Finite tables, stack stubs, repair of overlapping code |
| `chernobog.arm64e` | [Pointer authentication](../specifications/arm64/pointer-authentication.md) encodings |
| `chernobog.static_analysis`, `chernobog.block_merge`, `chernobog.shim_compiler_arguments` | Budgets of static decoding, detector for split blocks, and the compiler options of both |
| `chernobog.program_model`, `chernobog.evidence`, `chernobog.rax_hybrid` | [Emulation](../specifications/emulation/README.md): copy of the program, identity of evidence, runs |
| `chernobog.rotating_strings` | String transforms |
| `chernobog.z3`, `chernobog.symbolic_executor` | Solver queries, recurrences |
| `chernobog.mba_catalog`, `chernobog.mba_match_replay`, `chernobog.mba_diagnostics` | [MBA catalog](../specifications/mba/rules.md): proofs of all rules, matching, diagnostics |
| `chernobog.mba_smt`, `chernobog.mba_smt_context`, `chernobog.mba_generated` | [MBA synthesis](../specifications/mba/synthesis.md) |
| `chernobog.mba_cobra_candidates`, `chernobog.mba_cobra_manifest`, `chernobog.mba_cobra_provenance`, `chernobog.mba_cobra_budget`, `chernobog.mba_cobra_faults` | [CoBRA](../specifications/mba/cobra.md): candidates, frozen fixtures, origin of the source, budget, failures |
| `chernobog.mba_d810_runtime_fixture` | The program that IDA probes for MBA use |
| `chernobog.vm_boundaries`, `chernobog.vm_regions`, `chernobog.vm_semantics`, `chernobog.vm_push_handlers`, `chernobog.vm_observations`, `chernobog.vm_native_observations`, `chernobog.vm_transitions` | [VM regions](../specifications/vm/README.md) |
| `chernobog.warbird` | [WARBIRD](../specifications/vm/warbird.md) |
| `chernobog.trace_format`, `chernobog.trace_query`, `chernobog.trace_history`, `chernobog.trace_state`, `chernobog.trace_machine`, `chernobog.trace_value`, `chernobog.trace_note`, `chernobog.trace_flow`, `chernobog.trace_call`, `chernobog.trace_call_report`, `chernobog.trace_text`, `chernobog.trace_text_report`, `chernobog.trace_allocation`, `chernobog.trace_allocation_report`, `chernobog.trace_code`, `chernobog.trace_code_report`, `chernobog.trace_comparison`, `chernobog.trace_compared_value`, `chernobog.trace_comparison_report`, `chernobog.trace_claim`, `chernobog.trace_claim_report`, `chernobog.trace_baseline`, `chernobog.trace_priority`, `chernobog.trace_mapping`, `chernobog.trace_overlay`, `chernobog.trace_import`, `chernobog.trace_cache`, `chernobog.trace_session`, `chernobog.trace_symbols` | [Recordings](../guides/recordings/README.md): library |
| `chernobog.symbolic_code`, `chernobog.symbolic_helpers`, `chernobog.symbolic_rules`, `chernobog.symbolic_translation` | [Steps of functions](../specifications/symbolic/steps.md): numbers and text, helper functions, every micro operation, stored functions against recordings, also with mistakes |
| `chernobog.symbolic_terms`, `chernobog.symbolic_memory` | [Terms](../specifications/symbolic/terms.md): Z3 proves the rules, random programs, places that can be the same, searches in states of memory, questions with too little memory, solutions that are none, and those that are found without Z3 |
| `chernobog.symbolic_explore` | [Models of functions](../specifications/symbolic/models.md): random functions with loops, a frame, calls and tables are executed next to their models, also without the ways that Z3 excludes, and after all blocks were put into one loop. Their [text](../specifications/symbolic/text.md) is read again and executed, too, and each line as often as what it stands for in the model. Variables have the values that the code has at [their places](../specifications/symbolic/text.md#where-values-come-from). Z3 calculates [formulas](../specifications/symbolic/formulas.md) for some of them, and gets the same values |
| `chernobog.symbolic_print` | [Structure of the text](../specifications/symbolic/text.md#from-the-model-to-the-text): random graphs, where execution has to pass the same nodes in the same order, and where most regular ones need no `goto`. Random terms of all operations are written, read and calculated |
| `chernobog.symbolic_simplify` | [Sums and ranges](../specifications/symbolic/text.md#sums-and-ranges): hidden sums that the search has to find, conditions about 8 bits for every value, and wrong guesses that the proof has to refuse |
| `chernobog.symbolic_expected` | Texts of functions with a known source, which have to be equal to the [stored ones](../../tests/fixtures/symbolic/README.md), names of variables, and [assumptions in words](../specifications/symbolic/text.md#proof-and-assumptions) |
| `chernobog.symbolic_fixed` | Functions with [values for some inputs](../specifications/symbolic/text.md#values-of-inputs), against recordings: only calls that had the values count, for every register and every place in memory whose values the recordings show |
| `chernobog.symbolic_functions` | [Models against recordings](../specifications/symbolic/models.md#comparison-with-recorded-calls): recorded calls, also when a part was left out or when the database has the program somewhere else, and models with mistakes. [Labels](../specifications/symbolic/text.md#labels-of-lines) of ways, blocks and lines |
| `chernobog.symbolic_jobs` | [Views](../specifications/symbolic/text.md#views) that are made in the background: the same text as without threads, the order of quick and full ones, and work that is cancelled, fails or is closed. The same for the work on labels |
| `chernobog.symbolic_profiles` | Recordings that lack registers, memory or vectors, and a program that uses x87, which no recording has: the same counts and [labels](../specifications/symbolic/models.md#labels), nothing that contradicts a model, and a reason for each value that was not compared |
| `chernobog.symbolic_samples` | [Functions of known meaning](../../tests/fixtures/symbolic/README.md), with and without optimization: Z3 proves that their models are what the source says, and loops are executed next to the source |
| `chernobog.symbolic_solver_text` | [Expressions in SMT-LIB](../specifications/symbolic/formulas.md): Z3 reads random terms of all operations and sizes, and calculates the same numbers |
| `chernobog.trace_boundary` | No code that proves something uses a recording, and none that changes the program uses formulas. The headers of the reader can be used with those of IDA |
| `chernobog.trace_cli` | `chernobog-trace` |
| `chernobog.trace_timeline`, `chernobog.trace_cursor`, `chernobog.trace_coverage`, `chernobog.trace_state_windows`, `chernobog.trace_call_windows`, `chernobog.trace_evidence_window`, `chernobog.trace_symbolic_window` | Python part of the windows, without IDA |
| `chernobog.trace_python` | [Python interface](../reference/python.md), without IDA |
| `chernobog.ida_runner`, `chernobog.vmp_corpus` | The runner below, and rules for test corpora |

The recording tests can be built without the rest:
[chernobog-trace alone](../getting-started/building.md#chernobog-trace-alone).
`chernobog_trace_benchmark --check FILE...` fails when a query on a long recording is too
slow.

On Windows, CI runs only a part of them. The [verification page](verification.md) says what
is covered where.

## Probes in IDA

The scripts `tests/ida_*.py` run inside IDA and check the listing, the microcode or the
pseudocode of one input. Start them with the isolated runner:

```sh
python3 tests/run_ida_smoke.py \
    --ida "$(command -v idat)" --plugin build/local-plugins/chernobog.so \
    --set CHERNOBOG_SMOKE_EA=0x114b --set CHERNOBOG_WRITABLE_CONST=2 \
    --output-dir /tmp/probe \
    program tests/ida_decompile_probe.py
```

This probe decompiles the function at `CHERNOBOG_SMOKE_EA`.

The runner

- copies the input, and creates a new IDA user directory with only this plugin;
- removes all `CHERNOBOG_*` variables of your shell. `--set` passes the wanted ones;
- turns rax off, unless there is `--enable-rax`;
- fails without a line `[chernobog][...] PASS` in the log, because IDA does not always pass
  on an exit status. `--expect-log` changes the pattern;
- keeps the database, `ida.log` and a [report](../../tests/IDA_RUN_REPORT.md) `run.json`
  with `--output-dir`. This includes a copy of the plugin of more than 50 MB;
- refuses databases as input, unless there is `--allow-database`.

`CHERNOBOG_IDAT`, `CHERNOBOG_PLUGIN` and `IDA_LICENSE_FILE` can take the place of `--ida`,
`--plugin` and `--license`. Each probe describes in its first lines which input and
variables it wants. Many of them have a program `tests/run_*.py` that builds the input,
executes it, and starts the probe.

| Probes | Subject |
|---|---|
| `ida_native_*`, `ida_get_pc*`, `ida_stack_*`, `ida_x86_*`, `ida_*conditions*`, `ida_partial_*`, `ida_rep_*`, `ida_indirect_jump_*`, `ida_ownerless_*` | Native x86 |
| `ida_early_*`, `ida_arm64e_primitives_probe.py` | Early microcode |
| `ida_cff_*`, `ida_recurrent_guard_smoke.py`, `ida_hikari_*`, `ida_writable_dispatch_probe.py`, `ida_finite_*`, `ida_cfg_join_probe.py`, `ida_optblock_lifetime_probe.py` | Hikari control flow |
| `ida_mba_*`, `ida_protected_mba_probe.py` | MBA |
| `ida_rax_*`, `ida_*string*`, `ida_runtime_utf8_smoke.py`, `ida_numeric_cfstring_smoke.py` | Emulation and strings |
| `ida_vm_*`, `ida_vmp_*`, `ida_warbird_probe.py` | VM regions |
| `ida_trace_*` | Recordings. The windows need graphical IDA, for example below `xvfb-run` |
| `ida_trace_symbolic_probe.py` | The window [Z3 Pseudocode](../guides/z3-pseudocode.md), with and without recordings |
| `ida_symbolic_code.py` | Steps and texts of functions, [below](#steps-of-functions-against-recordings) |
| `ida_symbolic_names.py` | Names and types in the text of functions. The input is a program of [`samples.c`](../../tests/fixtures/symbolic/README.md) |
| `ida_symbolic_views.py` | Views in the background: every function of a program has the same text as without them, and how long each call keeps IDA busy |
| `ida_symbolic_labels.py` | Labels of views from attached recordings: each function that was called has the same calls and instructions as in the functions for recordings, also with a value for a parameter. The input is a program that ran in the recordings of `CHERNOBOG_SYMBOLIC_RECORDINGS` |
| `ida_idc_smoke.py` | All IDC functions |
| `ida_decompile_probe.py`, `ida_interr_scan.py` | Decompile one function, or a whole program, and look for internal errors |

The *Source and tests* section of each [specification](../specifications/README.md) names
the probes of its subject.

IDA keeps the plugin file that it has loaded. After a new build, restart IDA, and compare
the line `[chernobog] build=...` in the Output window with the build.

## Recordings from end to end

`tests/trace_acceptance.py` records two small programs and a small kernel with rax, one of
the programs with different arguments, and checks the answers instruction by instruction:

```sh
python3 tests/trace_acceptance.py --rax DIRECTORY --tool build-trace/chernobog-trace \
    --idat "$CHERNOBOG_IDAT" --plugin "$CHERNOBOG_PLUGIN"
```

`DIRECTORY` has `rax` and `rax-user`. The last two options add the check inside IDA.

`tests/trace_claims_acceptance.py` takes the same options and needs all of them. It
decompiles two small obfuscated programs and checks what chernobog concludes against
recordings of them. It lets a recording choose what the solver
[examines first](../guides/recordings/order.md), and calculates for many other values whether
the results are right. Then it changes the database to see that no old conclusion is left.

`tests/trace_interfaces_acceptance.py` asks `chernobog-trace`, the IDC functions and the
Python interface the same questions. Their rows, facts and refusals must be equal. It takes a
program and one or two recordings of it, or records one itself with `--rax`:

```sh
python3 tests/trace_interfaces_acceptance.py --tool build-trace/chernobog-trace \
    --idat "$CHERNOBOG_IDAT" --plugin "$CHERNOBOG_PLUGIN" PROGRAM a.rxt b.rxt
```

`tests/trace_scale_acceptance.py` takes the same options and one long recording. It attaches
the recording to a new database, opens the database again, and measures questions about
random places both times. It fails when the median of one is above its limit, when something
is indexed again, or when the recording needs more than 512 MiB of memory. Use a computer
that does nothing else.

`tests/trace_corpus.py` makes the [recordings for tests](../../tests/fixtures/trace/README.md)
again and compares them with those in the repository.

`tests/symbolic_corpus.py` builds and records
[programs with functions of known meaning](../../tests/fixtures/symbolic/README.md), and
lists the functions that they called.

## Steps of functions against recordings

`tests/symbolic_acceptance.py` translates every function of a program in IDA and executes
the [steps](../specifications/symbolic/steps.md) of each recorded instruction with the
recorded values. It fails when a function has no translation, when a result is another one
than recorded, when the steps do not tell where a recorded instruction leads, or when the
database or the pseudocode has changed:

```sh
env -i rax-user --record program.rxt --record-with vectors PROGRAM ARGUMENTS
python3 tests/symbolic_acceptance.py --idat "$CHERNOBOG_IDAT" \
    --plugin "$CHERNOBOG_PLUGIN" --check build/src/symbolic/chernobog_symbolic_check \
    --output DIRECTORY PROGRAM program.rxt
```

A recording contains the environment of its program; `env -i` leaves it out.

| Option | Effect |
|---|---|
| `--corpus` | Limits the functions to those in the `corpus.json` of `tests/symbolic_corpus.py` |
| `--options '{"part_size": 300}'` | Reads every function in parts, as chernobog does it for [functions that Hex-Rays refuses](../specifications/symbolic/steps.md#functions-that-hex-rays-refuses) |
| `--options '{"without_microcode": true}'` | Translates every function from its instructions alone |
| `--calls 0` | Leaves out the models below |
| `--texts 100` | Also writes the [text](../specifications/symbolic/text.md) of the first 100 functions, next to their steps. `functions.json` lists those that are [not complete](../specifications/symbolic/text.md#views) |

### Models of functions against recordings

The script then makes a [model](../specifications/symbolic/models.md) of every function that
was called, and follows
[recorded calls](../specifications/symbolic/models.md#comparison-with-recorded-calls) through
it. It fails when one of them contradicts its model. For each function, 16 calls of a
recording are followed, spread over its length; `--calls` takes another number. The file
`models.json` in the output directory has the result for each function, with the events where
something is not known.

`chernobog_symbolic_check --models` does the same with functions that are translated already:

```sh
build/src/symbolic/chernobog_symbolic_check --program PROGRAM \
    --functions DIRECTORY/functions --models --recording program.rxt
```

It writes how long each function took, and how many ways have which
[label](../specifications/symbolic/models.md#labels). It also fails when a recording has a step
that a model excludes. The search for inputs gets 2 seconds for each function;
`--search MILLISECONDS` takes another limit. With `--part 2/8`, it takes the second of eight
parts of a large program.

### Every kind of instruction

`tests/symbolic_instructions.py` writes an assembler program with one function for each form
of an x86-64 instruction, about 1,600 of them. It calls each one with numbers at the ends of
their range and with both carries. The script `symbolic_acceptance.py` then compares its
recording like any other:

```sh
python3 tests/symbolic_instructions.py > instructions.S
gcc -nostdlib -static -no-pie -o instructions instructions.S
env -i rax-user --record instructions.rxt --record-with vectors ./instructions
```

With an argument, the program also writes what each call has changed. This shows whether the
recorder does the same as the processor of the computer:

```sh
./instructions x > processor.bin
rax-user ./instructions x > rax.bin
python3 tests/symbolic_instructions.py --compare processor.bin rax.bin
```

Flags that the processor leaves undefined differ, and so do `shldw` and `shrdw` by more than
16 bits, and the environment that `fnstenv` stores. The program needs AVX2, BMI2, ADX, SHA,
x87 and MMX.

### Mistakes on purpose

`tests/symbolic_mistakes.py` changes one place of `src/symbolic/` at a time, as
`tests/fixtures/symbolic/mistakes.json` describes, and runs the test that has to notice it. It
fails when a test still passes, or when one fails without a mistake. The sources stay as they
are. The build directory needs Ninja, `compile_commands.json` and the finished tests:

```sh
python3 tests/symbolic_mistakes.py build
```

It sets the environment variable `SYMBOLIC_TESTS_STOP`, with which a test ends at its first
failure. A test that is not ready after 15 minutes counts as failed, and the last line tells how
many there were. `--only TEXT` takes the mistakes with this text in their file or name.

## Measurements and archives

| Scripts | Do |
|---|---|
| `tests/run_*.py` | Build inputs, run a native reference and probes, and write a manifest |
| `tests/verify_*.py` | Check a capture again, without chernobog |
| `tests/score_*.py` | Compare a capture with a frozen list of expected results |
| `tests/cobra_*.py` | Acceptance of the MBA backend on all platforms, started by hand in `.github/workflows/mba-cobra-runtime.yml` |

The results are [records](../records/README.md). Many of these scripts need inputs that are
not in the repository, and stop when they are missing.

## Notes beside the tests

| Note | Subject |
|---|---|
| [IDA_RUN_REPORT](../../tests/IDA_RUN_REPORT.md) | Fields of `run.json` |
| [CATALOG_HARNESS](../../tests/CATALOG_HARNESS.md) | How the MBA catalog is tested without IDA |
| [RECURRENT_SWITCH](../../tests/RECURRENT_SWITCH.md), [RECURRENT_GUARDS](../../tests/RECURRENT_GUARDS.md) | Encoded dispatchers and their guards |
| [SYMBOLIC_EXECUTOR](../../tests/SYMBOLIC_EXECUTOR.md) | Recurrences and feasibility queries |
| [EARLY_INDEXED_READ](../../tests/EARLY_INDEXED_READ.md), [EARLY_WRITABLE_READ](../../tests/EARLY_WRITABLE_READ.md) | Constant reads in early microcode |
| [RUNTIME_UTF8](../../tests/RUNTIME_UTF8.md), [NUMERIC_CFSTRING_DISPLAY](../../tests/NUMERIC_CFSTRING_DISPLAY.md), [BOUNDED_LIBC_MODELS](../../tests/BOUNDED_LIBC_MODELS.md) | Strings from runs |
| [NATIVE_PREFIX_GATE](../../tests/NATIVE_PREFIX_GATE.md), [STATIC_ANALYSIS_BUDGET](../../tests/STATIC_ANALYSIS_BUDGET.md), [BLOCK_MERGE_BENCHMARK](../../tests/BLOCK_MERGE_BENCHMARK.md) | Cost of native decoding and detection |
| [PROGRAM_MODEL_BENCHMARK](../../tests/PROGRAM_MODEL_BENCHMARK.md), [EVIDENCE_BENCHMARK](../../tests/EVIDENCE_BENCHMARK.md), [IDENTITY_COMPARISON_BENCHMARK](../../tests/IDENTITY_COMPARISON_BENCHMARK.md) | Cost of the identity of evidence |
| [VMP_NATIVE](../../tests/VMP_NATIVE.md) | A record of the first native analysis |
