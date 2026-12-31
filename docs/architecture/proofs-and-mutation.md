[← Architecture](README.md) · [Documentation policy](../documentation-policy.md#claims)

# Proofs and mutation

What chernobog accepts as a reason for a change, what it changes, and how to get back to
the original.

## Reasons

| Reason | Comes from | May change |
|---|---|---|
| **Proof** | An analysis of the code that covers every execution in its model: decoded instructions, dataflow, finite sets of values, a Z3 query with the answer *unsat* | Microcode, ctree, cross-references, and bytes where a pass is [documented](#bytes) to do so |
| **Observation** | Runs with rax, or a recording | What is displayed, comments, and metadata that says how often something was seen |
| **Assumption** | An option that you set | The pass that the option belongs to |

An observation never becomes a proof, no matter how many runs agree. It can do the
opposite: a run with a complete context that contradicts a claim stops the change. A
query that ends with *unknown*, or in a time limit, counts as no proof.

An attached recording has no influence on these decisions, and does not stop a change either.
Where it disagrees with one, you can [see it](../guides/recordings/consistency.md). An option
lets recordings decide what the solver [examines first](../guides/recordings/order.md). What
it accepts, and in which time, stays the same.

Every proof has a model with limits of its own. For example, most of them assume that
code does not modify itself, and that no other thread changes the memory in question. The
section *Proof and assumptions* of each [specification](../specifications/README.md)
chapter lists them.

## What changes

| Layer | Change | Lasts |
|---|---|---|
| Microcode, ctree | Everything in the [pipeline](pipeline.md) from the flowchart on | Until the function is decompiled again |
| Listing | Cross-references, items, functions, stack points, comments | In the database |
| Bytes | [Below](#bytes) | In the database, as patches |
| Input file | Never | |

### Listing

| Source | Writes | Comment begins with |
|---|---|---|
| Native analysis | Cross-references of proved transfers, code and functions at their targets, outlined flags, comments | `[chernobog][ida-analysis]` |
| rax evidence | References that at least two runs agree on, code, pointers, strings and data items at places without a definition, comments | `[chernobog][rax-analysis]` |
| Handlers | Comments at resolved calls, branches and strings. Names of pointers that still have an automatic name | Mostly `DEOBF:` |

Your names and cross-references are kept. Native analysis and rax evidence add their line
to a repeatable comment and keep yours. **Most handlers replace the comment that is
there**, also one of yours: the regular comment of an instruction, and the repeatable
comment of a string. Only the comment of a
[resolved jump](../specifications/x86/finite-dispatch.md) is restored, and only in the same
session.

Native analysis remembers which references and comments are its own, and removes them when
their proof no longer holds. What the other two sources write stays until you delete it.

`CHERNOBOG_IDA_ANALYSIS=0` turns off the first two sources, and
[`CHERNOBOG_RAX_APPLY_ANALYSIS=0`](../reference/options/rax.md) the second one.

### Bytes

| Pass | Patches | Runs |
|---|---|---|
| [Strings](../specifications/hikari/data.md) | The data of a string whose XOR initialization is proved, with the plaintext | For each deobfuscated function |
| [Dispatch between functions](../specifications/hikari/cross-function-dispatch.md) | AArch64 instructions that calculate the target, with direct branches | `CHERNOBOG_HIKARI_CFG=2` |
| [Native opaque branches](../specifications/hikari/predicates.md) | An AArch64 conditional branch, with `B` or `NOP` | `CHERNOBOG_NATIVE_OPAQUE` |

These are ordinary patches of IDA. No other pass patches bytes.

## Undo

| You want | Do |
|---|---|
| The pseudocode without chernobog | Start IDA with `CHERNOBOG_DISABLE=1`. In a running session: automatic mode off, `chernobog_clear_function(ea)`, then F5 |
| The original bytes | *Edit → Patch program → Patched bytes*, and revert them there. Or `ida_bytes.revert_byte(ea)` for each address |
| The listing as it was | A copy of the database from before. *Edit → Undo* works as long as IDA keeps the step |
| To know what was patched | `ida_bytes.visit_patched_bytes` |

Keep a copy of a database that has your work before you deobfuscate it with options that
rewrite instructions.

## Proofs in the database

Native proofs are checked again when something they depend on changes: bytes,
permissions, items, functions or cross-references. A proof that no longer holds is
removed together with its references and comments. A stored database contains the
annotations and a list of their owners, but no proof, so they are proved again after it
is opened. [Proof ownership](../specifications/x86/proof-ownership.md) has the rules,
also for undo and for moved segments.

## Look at the reasons

| Question | Answer |
|---|---|
| Why does the listing have this reference? | `chernobog_native_evidence(ea)`: conclusion, assumption, and the bytes it depends on |
| Why was this condition not decided? | `chernobog_native_condition_diagnostics(ea)` |
| What did Z3 answer? | `chernobog_solver_evidence(ea)` |
| What did the runs show? | The [evidence workspace](../guides/evidence-workspace.md) |
