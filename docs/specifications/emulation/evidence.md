[← Emulation](README.md) · [Execution model](execution-model.md) · [Strings](strings.md)

# Evidence

What the runs of a function leave behind, what each record is worth, how long it is
valid, and what chernobog writes to the database because of it.

The evidence of one function is kept per database. Exploring another function
replaces it.

## Records

| Record | What it says | Strength |
|---|---|---|
| Decoded instruction | rax decodes the bytes at an address to this size, flow, target and fall-through. Compared with what IDA has there | Fact about the bytes and this decoder |
| Instruction effects | Registers, flags and memory that an instruction reads and writes, from the intermediate form of rax (SMIR). Marked complete or partial | Fact about the bytes and this lifter |
| Executed instruction | An address was executed, in which order | Observed |
| Branch | A conditional branch was taken or not, in one run | Observed |
| Indirect target | An indirect jump or call went to this address, in one run | Observed |
| Register state | Integer registers before a conditional branch, and at the target of a transfer | Observed |
| Memory access | An instruction or a call model read or wrote these bytes. In the image, on the stack, or in the modeled heap | Observed |
| Final bytes | The contents, at the end of a run, of everything that the run wrote | Observed |
| Written code | Final bytes at an address in an executable segment | Observed |
| Allocation | A heap block with its call site, size, and time of allocation and release | Observed in the heap model |
| Use | The bytes that a read or a call model consumed at that moment. See [Strings](strings.md) | Observed |
| Outcome | Why a run stopped, how many instructions it executed, how the stack pointer changed | Observed |

Every observation names its run and its seed. A run that called a modeled function is
marked, because part of its behaviour comes from the model.

The instruction effects are kept, but nothing in chernobog uses them. The summary
reports their number.

### What the switches turn off

Some records depend on others:

- Branches and indirect targets need the decoded instructions. They are missing when
  `CHERNOBOG_RAX_STATIC` and `CHERNOBOG_RAX_SMIR` are both off, and for instructions
  beyond `CHERNOBOG_RAX_MAX_STATIC_INSNS`.
- Memory accesses are recorded while at least one of `CHERNOBOG_RAX_DREFS`,
  `CHERNOBOG_RAX_RUNTIME_STRINGS` and `CHERNOBOG_RAX_SMC_EVIDENCE` is on. One of them
  alone turns off no access record.
- `CHERNOBOG_RAX_RUNTIME_STRINGS=0` turns off allocations and uses. The final bytes
  stay, and so do the strings that are found in them.

## Strength

An observation proves that something can happen under the recorded input and model. It
does not prove that nothing else happens.

- Two targets of an indirect call are two targets. There can be more.
- A branch that went one way in every run can still go the other way.
- Agreement between runs counts runs, not different behaviour. A function without
  arguments, or a 32-bit x86 function without known call sites, does the same thing in
  each run. Four agreeing runs are then one observation, made four times.

One use of a run is strong: a counterexample. If someone claims that a branch is always
taken, one run that does not take it refutes the claim. chernobog accepts that only
from a run with **complete context**:

- memory accesses were recorded, and neither the executed instructions nor the bytes
  that were read from the image exceeded their limit;
- the run ended in `returned`, `halt`, `shutdown`, `instruction-budget` or `timeout`;
- no call was modeled, and no call left the function;
- no permission was violated;
- the entry was not a synthetic Objective-C entry.

## Checks against the solver

When chernobog decides that a condition always has the same value, by constant folding
or with Z3, it asks the evidence first. If a run with complete context took the other
side, the condition is treated as not opaque and the branch stays. The Output window
then contains `[z3][rax] Concrete counterexample vetoed universal predicate claim`.

This works only while the evidence is valid, and only for the address that the
condition has in the microcode. Agreement changes nothing; the verbose log mentions it.

Register states before a branch are translated to Hex-Rays registers for the solver, but
only their number is logged. A queue that would run a solver model as a new input
exists as well; nothing in the plugin fills it.

An indirect call keeps its form in the microcode, whatever the runs reached. The
observed targets appear as references, in the workspace, and in the verbose log.

## Validity

Evidence is valid only for the database that it was taken from. Before each use,
chernobog compares:

- the function: entry, name, selector, number of arguments, chunks, and every byte with
  its loaded state;
- the bytes outside the function that a run executed or read;
- the names of the modeled functions.

If one of them differs, the evidence is stale. It is then ignored: no string, no veto,
no answer from `chernobog_rax_string` or `chernobog_rax_target`. The evidence workspace
still shows it, marked as historical.

**Decompiling a function for the first time often makes its own evidence stale**,
because Hex-Rays then gives it a prototype, and the number of arguments becomes known.
`chernobog_rax_fresh(ea)` returns `0`, and `chernobog_rax_show()` prints
`Last evidence is stale: function or consumed context bytes changed`, although no byte
changed. Explore the function again before you ask for details.

The pseudocode is not affected. During a decompilation, a new prototype does not end the
display of strings. chernobog's own patches do not end it for
[strings in global memory](strings.md#strings-in-global-memory), but they do for strings
at their use. Any other changed byte ends both. The solver check has no exception.

## What is written to the database

After valid evidence is published, chernobog adds what it supports to the database.
This happens for every exploration, also for one that you start by hand or through IDC.
Bytes are never changed.

"Runs" means runs that agree. The default minimum is 2
(`CHERNOBOG_RAX_MIN_DYNAMIC_RUNS`).

| What | Condition | Default |
|---|---|---|
| Code reference for a direct jump or call that IDA lacks | rax decodes the target. No run is needed | on |
| Code reference for an indirect jump or call | Observed in enough runs | on |
| Instructions at an undefined target | The target of one of these references, in an executable segment | on |
| A function at a call target | Observed in enough runs, and the address belongs to no function | on |
| Data reference to the exact address of an access | Observed in enough runs, and the address is not code | on |
| Offset item | A pointer-sized read of undefined, loaded data, whose value equals the bytes in the database and is a mapped address | on |
| String item | Undefined, loaded data that a run read or wrote and that is a string of at least 4 ASCII characters. Also a [final string](strings.md#strings-in-global-memory) whose bytes the database already has | on |
| Scalar item of 1, 2, 4, 8 or 16 bytes | Undefined data that was accessed with this size and is neither of the two above | on |
| Purged bytes of a 32-bit x86 function | Every run returned with the same stack change, a multiple of 4 from 4 to 512 above the return address, and IDA has neither purge nor argument information | on |
| Comment: no returning outcome | At least 3 runs (`CHERNOBOG_RAX_MIN_NORET_RUNS`), all of them ended the process or halted | on |
| Comment: argument registers | Registers that the first instructions read before they write them. This is a static scan, not an observation | on |
| `FUNC_NORET` and a new analysis | As for the comment | off |
| Switch information | An indirect jump with at least 2 observed targets and no switch yet | off |
| Comment: only one successor observed | Every observation of the branch has complete context, and all went the same way | off |

An existing name, comment or item is not replaced. `CHERNOBOG_RAX_APPLY_ANALYSIS=0`
turns off the whole table; so do `CHERNOBOG_IDA_ANALYSIS=0` and `CHERNOBOG_DISABLE=1`.
[rax options](../../reference/options/rax.md) has one switch for each row.

What to keep in mind:

- **These entries stay.** References are ordinary user references. chernobog does not
  record them as its own and does not remove them when the evidence becomes stale.
  This differs from the [native proofs](../x86/proof-ownership.md).
- **They are observations.** Runs with modeled calls, synthetic Objective-C arguments
  or made-up argument values count like any other. A wrong argument can lead to an
  address that a real caller never uses.
- **Loops over buffers add one reference per byte.** The labels that IDA creates for
  them can change how an array is printed; [Emulation](README.md#example) shows a case.
- **Comments are repeatable comments.** A regular comment at the same address hides
  them in the listing, for example `DEOBF: Indirect call (unresolved)`.
- A segment without any permission counts as executable and as data here.
- The register scan reads `xor ecx, ecx` as a use of `rcx`, so its comment can name a
  register that carries no argument.

The Output window reports what was added:

```text
[chernobog][rax-analysis] applied to 401240: static-crefs=0 dynamic-crefs=2 drefs=1 …
```

## Example

`dispatch` from the [execution model](execution-model.md#example), after five runs:

```asm
401253  mov     edi, esi
401255  call    rax    ; [chernobog][rax-analysis] corroborated call target on_open (3 runs)
401257  inc     eax
```

| Emulation | Code references from `401255` |
|---|---|
| Off | `401257` |
| On | `401257`, `401220` (`on_open`), `401230` (`on_close`) |

The pseudocode is the same in both cases: the call goes through the table.

`classify` shows how little agreement means. Its branch tests for one value in eight:

```c
if ( (a1 & 7) == 5 )
  return (unsigned int)calls;
else
  return a1 >> 3;
```

None of the four generated arguments has 5 in its low three bits, so all four runs take
the jump.
`chernobog_rax_branch(ea, 0x401268, taken)` then answers:

| Claim | `verdict_name` | `matching` | `opposing_context_complete` | `veto` |
|---|---|---:|---:|---:|
| Always taken (`1`) | `corroborated` | 4 | 0 | 0 |
| Never taken (`0`) | `counterexample` | 0 | 4 | 1 |

The first claim is wrong, and the runs do not show it. The second is wrong, and the
runs refute it. Only the second answer has an effect.

## Reading the summary

The [evidence workspace](../../guides/evidence-workspace.md) shows all records.
`chernobog_rax_show()` prints a report, and
[IDC functions](../../reference/idc/emulation.md) answer single questions. In
`chernobog_rax_summary(ea)`:

- `completed_runs` counts runs that were started and finished, for whatever reason.
- `executed_instruction_addresses` of `static_instructions` is the coverage. It counts
  instructions of the function, not lines of pseudocode.
- `context_incomplete_runs` counts runs that cannot refute a claim. That is no failure.
- `decoder_disagreements` counts instructions where IDA and rax differ. A missing flow
  or a missing reference in the database appears here.

## Limits

| Limit | Value |
|---|---|
| Transfers, instructions, memory accesses, image reads per run | `CHERNOBOG_RAX_MAX_INSNS` each |
| Register states per run | 65536 |
| Final bytes per run | `CHERNOBOG_RAX_MAX_RUNTIME_BYTES`, 1 MiB by default |
| Decoded instructions | `CHERNOBOG_RAX_MAX_STATIC_INSNS`, 65536 by default |
| Effects per instruction | 4096 |
| Instructions in the register scan | 64, up to the first call |

Bytes beyond a limit are not recorded. A run that lost executed instructions or image
reads has no complete context.

## Source and tests

| Part | Place |
|---|---|
| Records and merging | `src/hybrid/evidence.cpp`: `hybrid_build_target_evidence`, `check_branch_claim` |
| Decoding and effects | `src/hybrid/static_analysis.cpp`, `decoder_core.cpp`, `smir_analysis.cpp` |
| Validity | `src/hybrid/z3_bridge.cpp`: `current_identity_matches`, `hybrid_publish_evidence` |
| Solver check | `src/deobf/analysis/opaque_eval.cpp`: `rax_vetoes_universal_branch_claim` |
| Database | `src/ida_analysis/evidence_apply.cpp`: `apply_evidence_to_ida` |
| Its options | `src/ida_analysis/analysis_config.cpp`: `load_evidence_apply_config` |

Tests: `chernobog.evidence`, `chernobog.static_analysis`, `chernobog.rax_hybrid`.
Probes for IDA: `tests/ida_rax_smoke.py`, `tests/ida_rax_deobf_smoke.py`,
`tests/ida_evidence_view_probe.py`. Of the table of
[database changes](#what-is-written-to-the-database), a probe covers the string items
only (`tests/ida_runtime_utf8_smoke.py`). The example shows indirect references and
their comments. The other rows are unverified.

Records: [evidence view and solver transcripts](../../records/vm-regions/README.md),
[strings](../../records/strings/README.md). `tests/EVIDENCE_BENCHMARK.md` has the
measurements of the identity capture.
