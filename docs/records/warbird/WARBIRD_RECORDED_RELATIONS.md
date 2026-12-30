[← WARBIRD records](README.md)

# Recorded relations, loops and joins (models 9, 12 and 13)

This is a record of the versions that keep what a handler does, instead of only the keys
that it reaches. The current contract is in
[WARBIRD](../../specifications/vm/warbird.md). Models 10 and 11 are in
[native dispatch](WARBIRD_NATIVE_DISPATCH.md).

## Model 9: retain native semantics and guarded relations

Exploration returns an immutable recovery artifact alongside the diagnostic report.
Previously, the worker discarded its expressions after producing key edges and counters.
The artifact retains the material needed for subsequent summary comparison, control-flow
joins and detached lowering:

```text
Recovery: owning Z3 arena + lease
  +-- native bytes and complete SMIR records, indexed by address
  +-- ordered effect nodes: previous index + origin + address/value/width
  +-- snapshots: SMIR register bank, vectors, flags, byte memory, stack and pool state
  +-- relations: input snapshot -> output snapshot, guard, next-key expression
  +-- native control-flow edges and their path guards
```

A relation describes one normal handler-return path before the next dispatcher entry. It
retains a symbolic next key even when bounded key enumeration cannot finish. Memory
snapshots use the existing copy-on-write byte model. An output write cannot modify a
retained input snapshot. Immutable-image reads and intermediate writes remain explicit
effects even if their values simplify; this layer does not authorize dropping a
potentially faulting access.

Effect origins distinguish native instructions, admitted setup, dispatcher bookkeeping and
external models. Calls, branches and returns retain path guards. A return edge
specifically requires the saved return address to equal its target; a possible nonlocal
transfer remains a frontier. External edges identify an import slot, not an invented
runtime address. Native, modeled and unverified behavior therefore remain distinguishable
when constructing a later lowering.

Each artifact owns its Z3 context, declared before its expression-bearing members so it
outlives them. Arena ownership is immutable, and value assignment and move construction
are disabled: replacing the arena before old expressions are released would invalidate
those expressions. Copy construction retains the same owner. Publication occurs after the
worker finishes; consumers must serialize access to that context. The IDA session retains
the complete report after freshness checks and releases it on invalidation, cancellation
or replacement. Starting another job releases completed artifacts across sessions,
including ready but unpolled futures. Closing a database still joins its worker before
releasing its snapshot.

The default retention budget is 32 MiB of estimated storage, also capped at one quarter of
the job's workspace budget. A zero retention budget is supported. Exhaustion stops
capture, sets `capture_complete=false`, and records an omission; it does not silently
truncate a purported complete artifact or change the native diagnostic walk. The estimate
includes records and conservatively charges snapshot overlays; it is not a hard bound on
Z3's allocator or shared expression DAG storage. Existing job deadlines and expression
limits still apply.

Effect append and path fork cost O(1) amortized. Branches share a previous-effect index
rather than copying histories. Recovering one ordered path costs O(Ep), where Ep is that
path's effect count. A flat vector avoids recursive destruction of long histories. Native
instruction insertion costs O(log N). Structural validation checks expression
contexts/sorts, register-bank sizes and acyclic effect ancestry; it re-lifts native bytes
and compares the stored SMIR records. It does not prove instruction semantics,
memory-fault equivalence or eligibility for pseudocode replacement.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A32 | Expressions remain valid after the explorer is destroyed | Retain the owning arena; read output expressions and memory after worker-local owners have gone |
| A33 | Forked paths may concatenate their effect lists | Rejected; verify a common prefix, distinct successors, mutually exclusive guards and complete branch coverage |
| A34 | Every native return edge is unconditional | Rejected; require UNSAT for a retained return edge whose saved target differs |
| A35 | A full retention budget may silently drop records | Rejected; zero-budget capture is explicitly incomplete while diagnostic execution still runs |
| A36 | A well-formed retained artifact proves equivalence | Rejected; semantic, fault, coverage, ownership and lowering gates remain separate |
| A37 | A normalized native return address is interchangeable with the original callsite for address-sensitive handlers | Rejected by model-10 controls; admitted tail-dispatch snapshots now use the real callsite return address |

Validation retains the 39178 native comparisons and checks every compared next key against
its retained relation. Additional fixtures check input/output memory independence,
overwritten-write order, foreign-context rejection, malformed state banks, cyclic
ancestry, a 16384-effect chain, and guarded native returns. IDA probes verify retained
graph counts and eviction of a completed result after a comment-only edit, in addition to
the existing in-flight stale-result checks.

The development corpus reader structurally validates each retained artifact, re-lifts its
recorded instruction bytes, and checks its lease and exploration status against the report
before publishing a record. A retained relation is not proof that a selected caller
function invokes that entry key; caller binding and checked presentation remain separate
gates.

The exact source record and the partial eleven-entry sweep are
[`warbird-model9.json`](warbird-model9.json) and
[`warbird-model9.jsonl`](warbird-model9.jsonl). Loop/PHI construction, complete
helper/fault semantics, independent whole-entry equivalence and normal-view lowering
remain required. No retained artifact is authority to replace ordinary pseudocode.

Model-9 arena-ownership follow-up:
[`warbird-model9-ownership.json`](warbird-model9-ownership.json) and
[`warbird-model9-ownership.jsonl`](warbird-model9-ownership.jsonl) record the
non-assignable, non-movable owner contract and last-owner destruction checks. The original
model-9 source hashes and reports remain historical evidence for their revision.

## Model 12: bounded counted-store loop relations

The explorer recognizes the exact immutable byte sequence for
`MOVUPS [RCX],XMM0; ADD RCX,16; DEC R9; JNZ back`. This sequence occurs at PEAuth RVA
`0x29e90`. Recognition is independent of that address and requires all twelve bytes; a
changed stride, register, branch or instruction prevents summary admission. Other loops
retain ordinary instruction execution.

The normal loop relation carries the original 128-bit pattern, the symbolic iteration
count, input/output snapshots and the native instruction witnesses. It replaces the
ordered contiguous stores with a periodic byte-array update, sets RCX to its final modular
address and R9 to zero, and preserves untouched registers, vectors and DF. The final ADD
determines CF; the final DEC from one to zero determines the other arithmetic flags.
Memory-fault equivalence is not established by this normal-return relation, and no
pseudocode gate is enabled.

```text
exact native loop + count domain
              |
              +--> zero / excessive count --> explicit frontier
              |
              v
guarded byte span --> repeated-store effect --> exit register/flag state
```

Counts must be positive and at most 4096. They must also fit the remaining native
instruction and operation budgets. A bounded solver search can tighten the upper bound; an
unknown result never reduces it. The first iteration is counted as four instructions, and
the remaining upper-bound iterations are charged separately in
`loop_reserved_instructions` and `loop_reserved_operations`. Both reservations participate
in every later quota check. `Limits::summarize_loops = false` selects ordinary execution
for controls.

For c cached bytes, the periodic array update requires O(c + 16) expression construction,
independent of the iteration count. Protected-span formulas take O(r) work for r protected
ranges. Tightening a 4096-iteration bound requires at most twelve solver queries, each
with the existing 50 ms timeout and 200000 resource-unit limit; these limits do not
guarantee process-level isolation.

The whole modular store span is checked against immutable bytes, dispatch tables, imports
and the dispatcher transfer pointer. Possible protected writes retain a frontier and a
separately guarded continuation. Concrete changes to mutable bindings invalidate the
respective binding. An aliased stack-return slot remains visible to the existing
guarded-return machinery.

Byte-array lambda indices use fresh Z3 symbols for both repeated stores and allocation
havoc. A fixed internal symbol name could otherwise capture a caller-supplied address
variable with that same name. Tests explicitly use the former internal names as caller
variables.

| ID | Assumption or boundary | Falsification probe |
| --- | --- | --- |
| A46 | Any vector store loop can use this summary | Mutate the stride byte; recognition must fail |
| A47 | A zero initial counter means no work | The native loop is a do-while loop; zero retains an iteration-quota frontier |
| A48 | Summarization can bypass the execution budget | Limit the native instruction budget below the required iterations; no completed loop is published |
| A49 | Repeated stores preserve arbitrary aliases and modular wrap | Compare every symbolic queried byte against ordered stores for several counts, including zero |
| A50 | Internal lambda variable names cannot affect caller expressions | Supply caller addresses named `repeat_index` and `havoc_index`; require the original address relationship |
| A51 | A summarized store may silently cross protected native bytes | Use an immutable destination and a symbolic destination; reject the former and prove the latter's retained guard excludes the full protected span |

The native comparison matrix contains 41 programs with 1031 inputs each (42271
comparisons). The added loop fixture has an independent output formula and is also checked
with summarization disabled. Retained loop records reject malformed effect references.
These controls do not prove recovery of an entire corpus entry. Exact source and corpus
evidence are recorded in [`warbird-model12.json`](warbird-model12.json) and
[`warbird-model12.jsonl`](warbird-model12.jsonl).

## Model 13: guarded state joins and effect phis

Forward control-flow paths can join at a shared native address within one handler
invocation. Joining requires a proved-empty intersection of their path domains. Matching
keys and addresses alone are insufficient: the entry snapshot, native call stack,
scheduling epoch, protected-binding status and complete pool allocation history must also
agree. Unknown proof results retain both paths.

```text
                branch
                /    \
             state L  state R
                \    /
          prove domains disjoint
                    |
            one correlated state
                    |
          guarded effect predecessors
```

For left domain D, every scalar register, vector register, flag, stack-ledger field and
byte-memory array uses the same conditional selector. The output domain is the union of
the two input domains. The original snapshots remain unchanged. The entry and output
states, selector and domain are retained as a `StateJoin` record for later graph
construction; this record is not a semantic equivalence certificate.

Memory effects form a DAG. An effect phi retains both predecessors and the condition
selecting the left predecessor. `ordered_effects()` returns dependency order including
these phi nodes. Its consumers must retain their conditional meaning. Traversing both
predecessors as unconditional writes would alter the program. Validation rejects
forward/cyclic predecessor references, incompatible call contexts and allocation
histories, and broken handler-entry ancestry.

Native control transfers yield to an ordered worklist. Forward paths can reach a common
successor before it executes. Backward branches advance a scheduling epoch; different
epochs cannot join. This scheduling does not construct general loop invariants or fixed
points. Fork-state charges remain accounted even when their queued states join. Native
instruction and operation quotas are unchanged.

Joining is optional (`Limits::join_states = false` selects the unjoined control). It is
limited to 128 successful joins, 256 proof attempts and one eighth of the job's estimated
byte budget. Failed proof, simplification or retention attempts preserve both original
paths. No joins are made without complete effect capture. For S queued states, a
join-location lookup costs O(log S + K) comparisons for K states at that location; queue
insertion costs O(S). A join constructs O(cL + cR + 62) expression nodes for cL/cR cached
bytes and the fixed register/flag/stack state, excluding shared DAG storage. Effect
ancestry traversal is iterative and visits each ancestor once, then sorts its record IDs
in O(E log E) time for E ancestors.

| ID | Assumption or boundary | Falsification probe |
| --- | --- | --- |
| A52 | Equal native addresses identify interchangeable states | Retain distinct entry snapshots for two invocations with the same key and target |
| A53 | Joining registers alone preserves behavior | Prove scalar, vector, flag and byte-memory outputs share the same branch selector |
| A54 | A joined memory history can be flattened into one write list | Require both branch histories and their effect phi; reject a cyclic phi |
| A55 | Calls or allocations can be combined without preserving ownership | Reject changed call contexts and pool histories in retained join records |
| A56 | An incomplete recorder can publish a complete joined relation | Disable capture and require ordinary execution with zero joins |
| A57 | Independent forward diamonds preserve all branch alternatives | Require two joins and one complete output relation for nested diamonds |
| A58 | Byte-memory joins may mutate their input snapshots | Check conditional alias semantics and copy-on-write snapshot preservation |

The native matrix contains 42 programs with 1031 inputs each (43302 comparisons). The
additional native diamond has an independent memory-result check. Symbolic diamond tests
separately prove domain coverage and correlated outputs, and compare joined and unjoined
execution. These are controlled checks; all corpus equivalence and pseudocode-admission
gates remain separate. Exact source and snapshot reports are recorded in
[`warbird-model13.json`](warbird-model13.json) and
[`warbird-model13.jsonl`](warbird-model13.jsonl).
