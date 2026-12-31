[← Documentation home](../../README.md) · [Emulation](../specifications/emulation/README.md) · [Actions](../reference/actions.md#evidence)

# Evidence workspace

Windows that show why chernobog changed something, or why it did not: what the runs of rax
observed, which conclusions of the native analysis are published, and what Z3 was asked. What
attached [recordings](recordings/README.md) have seen of the function is there, too.
They need IDA with a graphical interface and
[`chernobog_evidence.py`](../getting-started/installation.md#from-a-build) in the `plugins`
directory.

The windows only read. They run nothing in the program and change nothing in the
database.

## Open it

1. Put the cursor in a function.
2. For evidence from runs, press `Ctrl+Shift+E` in the pseudocode. Without it, the other
   tabs still work. In automatic mode this has already happened.
3. Choose *View > Open subviews > Chernobog evidence*, or *Show current-function rax
   evidence* in the context menu of the pseudocode.

The message *No captured evidence for this function* means that none of the tabs would have
a row.

## The window

On the left is a graph of addresses. An arrow is a transfer of control or a conclusion
about one. The addresses are arranged by value, not in the order of execution.

| Arrow | Meaning |
|---|---|
| Blue | Observed in a run |
| Amber, dashed | Encoded in the instruction, not observed |
| Green | Proved by the native analysis |
| Dimmed | No longer valid: the database has changed since |

On the right are the tables, and below them all fields of the selected row.

| Tab | A row is | Explained in |
|---|---|---|
| Event order | One step of a run: transfer, memory access, call | [Evidence](../specifications/emulation/evidence.md) |
| Read streams | Bytes that successive reads returned | [Strings](../specifications/emulation/strings.md) |
| Observed strings | A string at the call that used it. `recorded` in the third column: a text that this function used in the active [recording](recordings/strings.md) | [Strings](../specifications/emulation/strings.md) |
| Allocations | A memory object, from its allocation to its release | [Evidence](../specifications/emulation/evidence.md) |
| Run stops | A run and why it ended | [Execution model](../specifications/emulation/execution-model.md) |
| Branch claims | A static claim "always" or "never", compared with the runs | [Evidence](../specifications/emulation/evidence.md) |
| Native proofs | A conclusion that is published in the listing | [Proof ownership](../specifications/x86/proof-ownership.md) |
| Condition sites | A `Jcc`, `SETcc` or `CMOVcc`, decided or not | [Dataflow](../specifications/x86/dataflow.md#finding-out-why-nothing-happened) |
| SMT queries | A question to Z3 with its answer and model | [MBA synthesis](../specifications/mba/synthesis.md) |
| VM candidates | A dispatch of a virtual machine | [Regions](../specifications/vm/regions.md) |
| VM states | Registers at such a dispatch, with the check of the step | [Transitions](../specifications/vm/transitions.md) |
| Recorded observations | What a recording has seen of the function: how much of it ran, and what happened where chernobog or IDA concludes something | [Below](#recorded-observations) |
| Solver order | An expression that the solver examined, in its order, and which event of a recording was the reason for its place | [What is examined first](recordings/order.md) |

Selecting an address in the graph, or a row in a table, shows the events that belong to it.
*All events* removes this filter, and the list beside it limits the events to one run.
*Jump to source* goes to the address in IDA. It is disabled when the database no longer
matches the row.

## Recorded observations

These rows are about all attached recordings, not only about the active one, and are kept
apart from the runs of rax. The third column tells whether the observation agrees with the
conclusion in the first column, disagrees with it, or does not decide it. The
[same question](recordings/consistency.md) can be asked for the whole program.

Below the table is everything that is needed to judge an observation:

| Field | Meaning |
|---|---|
| `recording` | The recording, its identity, whether its file is still the same, and the part of it that was chosen |
| `event`, `lane`, `process`, `context`, `window` | When it happened, and in which thread or CPU |
| `address`, `module`, `database_address` | Where: in the recording, in the file that was loaded there, and in the database |
| `type`, `says`, `result` | What was looked at |
| `claim`, `executions` | What the conclusion is based on, and how many executions agree and disagree |
| `mapping` | How sure it is that the recording is about this program |
| `completeness` | Whether instructions are missing in the recording, and why |
| `captured`, `not_captured` | What the recorder was asked to keep |

An observation is no proof, however often it was made. No analysis of chernobog uses it, and
it changes nothing. A recording can only choose what the solver
[examines first](recordings/order.md), when you allow it.

The status line tells which recordings have nothing to say, and why: a function did not run,
or the program is not known in a recording.

## Old evidence

The window compares its content with the database once a second. When it does not match any
more, the status line begins with *STALE / SUPERSEDED / UNAVAILABLE*, and the rows stay for
reading. The status line also counts what did not fit into the lists. In the last two tabs,
each row that is out of date says *historical*: after a change of the code, of the conclusion,
of the recording or of the part of it that was chosen.

- *Reload capture* gets the current evidence. It does not start a run.
- After a change of the function, explore it again and reload.

chernobog keeps the evidence of one function for each database. Evidence of the function
that you explored before is therefore only in its open window. Up to eight windows stay
open.

## Questions

| Question | Where |
|---|---|
| Why is this branch still in the pseudocode? | *Condition sites*: `unresolved` with the flags that are known. For an MBA predicate: *SMT queries*, answer `sat` or `unknown` |
| Did a run ever go the other way? | *Branch claims*: `counterexample`. In a recording: *Recorded observations*, `disagrees` |
| Why did the emulation stop early? | *Run stops* |
| Which string does this call get? | *Observed strings*, or select the call in the graph |
| Where does this `[ida-analysis]` comment in the listing come from? | *Native proofs*: `kind` and `basis` |

## The other windows

They start at the cursor and belong to code without a function, or to code from a process.

| Entry | Cursor on | Asks for |
|---|---|---|
| Chernobog native region facts | An instruction that belongs to no function | Nothing. Shows [facts](../specifications/x86/dataflow.md#code-without-a-function), edges, and where the analysis stopped |
| Chernobog candidate byte region | Bytes that IDA shows as data | Nothing. The same, with the bytes read as code. The facts hold only if they are code |
| Chernobog temporal VM capture | The start of a region | A seed, the input, and the addresses of functions that have a model. See [capture](../specifications/vm/capture.md) |
| Chernobog shadow call use | A function | A file with captured memory, and the call. See [capture](../specifications/vm/capture.md) |

The input and the bindings are JSON texts:
[format](../reference/idc/vm.md#inputs).

## From a script

`chernobog_evidence_view(ea)`, `chernobog_native_evidence(ea)`,
`chernobog_native_condition_diagnostics(ea)`, `chernobog_solver_evidence(ea)`,
`chernobog_vm_regions(ea)` and `chernobog_vm_states(ea)` return the same data as JSON. See
[emulation functions](../reference/idc/emulation.md#evidence-as-json).
