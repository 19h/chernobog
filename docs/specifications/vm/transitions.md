[← Virtualized code](README.md) · [Summaries](summaries.md) · [Capture](capture.md) · [Strings in memory](../emulation/strings.md)

# Transitions and temporal strings

A [summary](summaries.md) says what a handler does. A run shows what it did once. The
functions on this page join the two: they show the registers of a run with their roles,
and check with the solver that the step agrees with the summary. The second part of the
page collects strings that exist only while the code runs.

## States and transitions

### Form

There are two sources of observed steps:

| | From emulation evidence | From a native capture |
|---|---|---|
| Functions | `chernobog_vm_states`, `chernobog_vm_transitions` | `chernobog_vm_trace_check`, `chernobog_vm_trace_temporal_check` |
| Needs | `chernobog_rax_explore(ea)` first | Nothing |
| Runs | All runs of the function | One, with your input |
| Steps | Those that begin at the target of a taken transfer | All |
| Instruction bytes at run time | Not checked | Checked before every instruction |
| Rows | `states` | `native_observations.records` |

`chernobog_vm_states` shows the rows only. The other three also check them.

### Rows

| Field | Meaning |
|---|---|
| `vm_candidate`, `site`, `dispatch` | The [candidate](regions.md) |
| `run`, `seed`, `sequence` | The run and the position in it |
| `entry_vip`, `entry_key`, `entry_virtual_stack`, … | Registers by role, before the step |
| `output_vip`, `output_key`, `output_virtual_stack`, … | The same after the step |
| `target` | Address that the dispatch went to |
| `access_<n>_…` | Memory accesses of the step. Only in `states`, at most 16 |
| `path` | Whether the run took exactly the instructions of the candidate |
| `semantic_validation`, `transition_reason` | Result of the check |

These values are useful without the check: `entry_vip` and `target` of successive rows
are the order of the virtual instructions.

### Admission

A step is checked when all of these hold. Otherwise `semantic_validation` is
`transition not checked`, and `transition_reason` names the condition:

| `transition_reason` | Condition that failed |
|---|---|
| `recorded candidate code write` | No earlier write of the run touches the candidate |
| `complete direct data trace required` | Every memory access of the run is known. One modeled call in the run is enough to fail |
| `complete local path required`, `complete dispatch observation required` | The run took the path of the candidate, and its dispatch was recorded |
| `transition attempt budget exhausted` | At most 16 checks in one call |
| `transition access budget exceeded` | At most 64 memory accesses in the step |
| `candidate has no complete local model` | The candidate has a summary |

### Result

The check gives the formulas the observed registers, flags and first reads. It asks
whether this input is possible, and then whether any output of the summary can differ
from the observed one: general registers, defined flags, target, and all memory accesses
in order.

| `semantic_validation` | Meaning |
|---|---|
| `corroborated for captured transition` | The input is possible, and no output can differ. Summary and run agree |
| `modeled transition counterexample` | Summary and run differ. One of them is wrong about this step, or the code is not what the database shows |
| `inconsistent captured inputs` | The recorded values contradict each other, or the path condition |
| `solver unresolved` | No answer within 100 ms or 200000 solver steps |
| `transition not checked` | See above |

A corroborated step is one step with one input. Many of them do not make a proof for all
inputs; for the comparison of two handlers over all inputs see
[summaries](summaries.md#normal-form). The queries are in
`chernobog_solver_evidence(ea)`, with the phase `vm-observed-transition` or
`vm-native-observed-transition`.

Two rows are never merged. `vm_context` and `memory_epoch` are always `unknown`, and
`logical_state_complete` is `false`, because equal registers do not show that the
virtual machine is in the same state.

### Example

The [example program](README.md#example) with its own bytecode, in one capture:

```text
chernobog_vm_trace_check(0x201160, 0, {"args":["0x200158"],"objects":[]})

vm_candidate        target     semantic_validation
0x20117a:0x20118a   0x201192   corroborated for captured transition
0x201195:0x2011a5   0x2011b5   corroborated for captured transition
0x2011b5:0x2011de   0x201192   corroborated for captured transition
0x2011ce:0x2011de   0x201192   corroborated for captured transition
0x201195:0x2011a5   0x20118d   corroborated for captured transition

transition_attempts  5
queries              10
```

The third row is the handler that pushes. The virtual stack grows by two, and the
decoded immediate is `2a`:

```text
entry_vip            0x20015a     output_vip               0x20015c
entry_key            0x59         output_key               0x72
entry_virtual_stack  0x202290     output_virtual_stack     0x20228e
                                  output_payload_register  0x2a
```

The fourth row is the second half of the same handler, which is a candidate too.

The same program, built so that it loads the address of its bytecode itself, through
emulation evidence:

```text
chernobog_vm_states(0x201160)
  states_reason   no capture for selected function

chernobog_rax_explore(0x201160)
chernobog_vm_transitions(0x201160)
  states_reason   taken-transfer samples only; fallthrough entries are not sampled
  states          5 rows, one for each run, all for the handler that pushes
  each row        corroborated for captured transition
```

The other handlers are missing. The handler that adds one begins with the addition, so
its candidate begins after a fall-through and has no sample there.

## Temporal strings

A program can decode a string, use it, and erase it. The end of a run then no longer
shows it. `chernobog_vm_temporal_strings(ea, input_json, bindings_json)` records the
bytes at the moment of use.

### Admission

- `bindings_json` names at least one function that a [model](capture.md#call-models)
  replaces, for example `strlen`. The name must be the current name in the database. An
  empty list gives `invalid named environment bindings`.
- `input_json` has no memory objects.
- The four runs, with the seeds 0, 1, 17 and `c0ffee`, all return to the caller. For
  runs that stop at the end of the region use `chernobog_vm_temporal_prefix_strings`,
  which compares the part before the stop.
- No list of a run is truncated, and the program copy is the same for all runs.

When a condition fails, `available` or `consensus_available` is `false`, and `reason`
names it.

### Effect

A string is reported when all four runs use it at the same place with the same value. It
has at least 4 characters and at most 4096 bytes, and ends with a zero. There are three
kinds of use:

| `producer` | The string was |
|---|---|
| `modeled-argument` | An argument of a named function |
| `executed-read` | Read by one instruction |
| `executed-read-stream` | Read in several pieces that join without a gap |

| List | Content |
|---|---|
| `observations` | The strings, at most 64, with the address of the use |
| `witnesses` | One row for each string and run: address, allocation, position in the run |
| `fragments` | The recorded bytes, at most 16 pieces for each witness |
| `runs` | How each run ended |

### Example

This program decodes a string byte by byte in one handler, calls `strlen` in another
one, and clears the buffer with `memset`. The pseudocode shows the handlers and both
calls, but not the text. Deobfuscation makes it worse here: the
[handlers disappear](../../reference/limits.md#known-wrong-results).

The temporal strings have the text:

```text
chernobog_vm_temporal_strings(0x201174, {"args":[],"objects":[]},
    [{"address":"0x20121c","name":"strlen"},{"address":"0x20122b","name":"memset"}])

consensus_available  true
value                open sesame
producer             modeled-argument
site                 0x2011ba
eligible_runs        4
fragment             6f70656e20736573616d6500
```

`0x2011ba` is the call of `strlen`. A `chernobog_vm_trace_temporal_check` of the same
program finds 14 steps of handlers and checks none of them, because the two modeled
calls make the data trace incomplete.

### Is it still current?

The result has a `ticket` and a random `lease`.
`chernobog_vm_temporal_string_state(ticket, lease)` answers with `fresh: true` while
bytes, segments, function entries and the bound names are those of the capture. It does
not run anything. Only the last result can be asked for. The next request replaces it.

### Proof and assumptions

- **Observed:** the bytes, in four runs.
- **Assumed:** that the named functions behave like their models.
- **Unverified:** that another input gives the same string. Four seeds that agree are
  not a proof, and the code may not use its arguments at all.

## Source and tests

| Part | Place |
|---|---|
| Rows from evidence | `src/vm/observations.cpp`: `project_observations` |
| Rows from a capture | `src/vm/native_observations.cpp`: `project_native_observations` |
| Check | `src/vm/transition.cpp`: `check_transition` |
| Strings | `src/hybrid/native_read_strings.cpp`: `hybrid_native_temporal_strings`, `hybrid_native_temporal_prefix_strings` |
| Request and lease | `src/vm/ida_native_trace.cpp`: `native_temporal_string_state` |

Tests: `chernobog.vm_observations`, `chernobog.vm_native_observations`,
`chernobog.vm_transitions`, `chernobog.vm_push_handlers`. Probes for IDA:
`tests/ida_vm_observations_probe.py`, `tests/ida_vm_transitions_probe.py`,
`tests/ida_vm_observed_scaffold_probe.py`, `tests/ida_vm_temporal_state_probe.py`,
`tests/ida_native_read_strings_probe.py`, `tests/ida_native_string_lifecycle.py`.

Records: [checked states and transitions](../../records/vm-regions/README.md#checked-states-and-transitions),
[strings](../../records/strings/README.md).
