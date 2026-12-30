[← WARBIRD records](README.md)

# Native setup, stack and dispatcher (models 7, 8, 10 and 11)

This is a record of the versions that replaced assumptions about the dispatcher by
execution of its native instructions. The current contract is in
[WARBIRD](../../specifications/vm/warbird.md). Model 9 is in
[recorded relations](WARBIRD_RECORDED_RELATIONS.md).

## Model 7: native initialization and shared stack storage

The three supplied AMD64 dispatchers clear `[RBP+0x1c8]` before their first handler call.
Their context starts at `RBP+0x10`, so this is context offset 440 bytes, slot 55.
Admission derives that destination from the actual `AND qword [RBP+disp32],0` instruction
and rejects a changed displacement, nonzero immediate, overlapping argument/stack slot, or
altered byte witness. No other context slot acquires an implicit zero value.

The native and virtual stacks share storage. The model preserves that relationship,
including the frame's position relative to the context. Admission retains the complete
entry-to-setup byte sequence as a dependency and checks the prologue, reservation
sequence, alignment and maintenance instructions. The following offsets apply on the
first handler entry:

| Profile | Context minus virtual floor (bytes) | Virtual floor minus handler RSP (bytes) |
| --- | ---: | ---: |
| ci | 96 | 40 |
| ClipSp | 112 | 40 |
| PEAuth | 96 | 40 |

```text
lower addresses                                       higher addresses
handler RSP -- 8-byte return -- 32-byte home area -- virtual floor -- context
```

The 40-byte relation is preserved when the dispatcher reserves more stack. For a nonzero
requested minimum below the current floor, it truncates the floor/minimum difference to
32 bits, adds 15, rounds down to a multiple of 16 bytes, and subtracts that size from the
native stack. The new virtual floor is the resulting handler-entry RSP plus 40 bytes. The
minimum slot is then cleared. A zero or higher minimum leaves these values unchanged. The
model preserves the native arithmetic while refusing diagnostic growth whose full 64-bit
distance or rounded reservation exceeds the remaining quota. Thus a large distance cannot
pass the quota by truncating to a small 32-bit value. Each update builds O(1) symbolic
expressions and allocates no guest stack.

Handler return checks retain a frontier if RBP, RBX or RSP could violate the admitted
frame relation. Every growing path also retains a frontier for the unverified native
stack-probe helper. The continuation models normal-return bookkeeping only; guard pages,
exception behavior, runtime binding and the initial setup's external effects remain
unverified. `memory_faults_checked`, `semantic_equivalence_checked` and
`pseudocode_eligible` remain false.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A24 | All initial context bytes may be zeroed | Rejected; derive only the native zero slot and retain an unknown neighboring slot in a controlled fixture |
| A25 | Native stack, virtual stack and context can use independent address spaces | Rejected; check their native frame offsets and test cross-alias reads after a 32-byte growth |
| A26 | Low 32-bit truncation suffices for resource accounting | Rejected; check the full distance and test requests beyond 2^32 bytes |
| A27 | Normal integer bookkeeping proves stack-probe fault behavior | Rejected; every growing path retains an unverified-probe frontier |

The controlled validation includes 33 native-handler programs with 1031 inputs each
(34023 comparisons), plus 1031 direct-RAX executions of a separate native integer sequence
for the stack bookkeeping. The latter cover zero/higher/lower minima, 16-byte rounding,
32-bit truncation, and quota rejection. These are fixture comparisons, not whole-corpus
equivalence results. A two-handler fixture checks shared stack/context aliases, minimum
clearing, and rejection of an insufficient quota. Mutated frame/maintenance witnesses and
inconsistent stack relations are rejected.

Model-7 source hashes, IDA lifecycle probes and the bounded eleven-entry sweep are
recorded in [`warbird-model7.json`](warbird-model7.json) and
[`warbird-model7.jsonl`](warbird-model7.jsonl). Every corpus entry remains partial. The
higher-priority next boundaries remain native helper/fault semantics, bounded loop
summaries, and the all-entry equivalence and ordinary-pseudocode gates.

## Model 8: execute the admitted native setup

The explorer runs the straight-line initialization window through the same RAX SMIR
interpreter used for handlers. It no longer assigns independent symbolic values to
native-profile argument slots. The first register argument, the remaining incoming
registers and the original caller-stack memory supply the setup's actual loads and
stores. A later read of a stack-passed argument therefore sees the same bytes as its
context-slot copy.

For ClipSp, the window includes the native 16-byte load/store followed by the 8-byte
load/store for its fifth argument. The second load happens after the first store. This
order matters when the source and destination overlap; it cannot be replaced by a
snapshot of all 24 source bytes. The copy remains an in-process symbolic memory operation
and never dereferences a host pointer. Uninitialized source bytes remain symbolic, with
their aliases retained.

The window starts after the wrapper's external setup and argument shuffle and ends before
dispatcher maintenance. Admission already retains exact frame and setup bytes. The new
execution path admits at most 256 bytes and 64 straight-line instructions, shares the
existing instruction/operation/time budgets, and requires the final key, RBP, RBX, RSP and
minimum-slot invariants before entering a handler. Branches, calls, incomplete lifts and
failed invariants leave an explicit frontier with no handler execution. Copy metadata must
agree with the admitted native frame. The small abstract fixtures retain their
explicit-input contract; actual corpus profiles use native setup execution.

This removes a specific initialization approximation. It does not verify the wrapper's
earlier external effects, arbitrary pointer fault behavior, native stack probes, helper
bindings or final whole-entry equivalence. The three checked-presentation flags remain
false.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A28 | A 24-byte copy can snapshot all source bytes before writing | Rejected; direct native comparisons include forward overlap that changes the second load |
| A29 | A context argument and its caller-stack source can be independent symbols | Rejected; a handler XORs both reads and must return zero |
| A30 | Matching setup bytes permit unrestricted execution | Rejected; an injected branch stops initialization, and an instruction-quota control reaches no handler |
| A31 | Native setup execution verifies earlier wrapper effects or pointer faults | Rejected; the execution window excludes those effects and checked presentation remains disabled |

The native comparison matrix contains 38 programs, each exercised with 1024 deterministic
inputs and seven boundary inputs (39178 comparisons). It includes the full admitted
initialization window for each of the three corpus profiles, plus overlapping and disjoint
16-byte/8-byte copies. The existing 1031 stack-bookkeeping and 48 overlap-formula
comparisons remain. These checks cover the controlled initialization and instruction
semantics, not complete corpus entries or kernel execution.

Instruction-dispatch overhead is O(I + M), where I <= 64 is the number of native
instructions and M is the number of exported SMIR operations, subject to the existing
global operation budget. Symbolic-expression and byte-memory work retains the existing
bounds and costs; this is not a constant-time solver guarantee. Copies use the same
copy-on-write storage and alias rules as handler execution. Native reads and stores are
performed in instruction order.

Source hashes, four isolated IDA probes and the partial eleven-entry sweep are recorded in
[`warbird-model8.json`](warbird-model8.json) and
[`warbird-model8.jsonl`](warbird-model8.jsonl). The IDA probes require native setup
execution on all three profiles and exactly 24 copied bytes on ClipSp. No whole-entry
recovery or normal-view lowering is claimed.

## Model 10: native dispatcher call-return addresses

The admitted corpus dispatchers call through a loaded pointer to an immutable `JMP RAX`
instruction. `CALL` pushes its fallthrough address; the tail jump does not push another
return address. The handler therefore observes the native callsite return address,
including when it reads `[RSP]`. The native profiles use this value instead of the
abstract fixture return marker.

| Profile | Dispatch pointer RVA | Tail-jump RVA | Handler return RVA |
| --- | --- | --- | --- |
| ci | 0x3e7d0 | 0x29670 | 0xb28d0 |
| ClipSp | 0xa72e8 | 0x31560 | 0xd9df5 |
| PEAuth | 0x41228 | 0x29a60 | 0xad11b |

```text
CALL [dispatch pointer] -> JMP RAX -> handler -> RET
push callsite return      no push               pop callsite return
```

Admission derives the pointer from the validated RIP-relative call, checks all eight
pointer bytes, requires an immutable executable `FF E0` target, and retains both regions
as dependencies. An unavailable pointer, another thunk shape or pointer-address overflow
rejects the contract. The return address is derived from the call's native fallthrough and
the current image base.

A writable dispatch pointer is handled conditionally: entry requires its value to equal
the admitted target. An unresolved alternative remains a frontier. Normalization under
that equality makes subsequent memory reads coherent; it is not recorded as a guest write.
An independent arbitrary-byte comparison is UNSAT under the binding equality and has a SAT
counterexample without it. Potential writes to the pointer retain their mutation frontier
and a guarded non-overlap continuation. A definite pointer write prevents entry into
another handler. The pointer's unchanged-state bit is retained in state identities and
recovery snapshots.

This proves the transfer shape for the current snapshot. It does not prove a Windows
loader or another external agent left the runtime CFG binding intact. Normal-view
admission still requires the broader runtime, fault and equivalence checks. Abstract
control fixtures explicitly select their separate handler ABI; that marker is not used for
native-profile admission.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A38 | A CALL through the admitted tail jump pushes a second return address | Rejected; native CALL/JMP RAX execution and an address-reading handler observe the call fallthrough |
| A39 | The dispatch pointer may be omitted from freshness and write checks | Rejected; changed bytes invalidate dependencies, and a definite write stops the next dispatch |
| A40 | Any executable thunk has the same calling behavior | Rejected; a RET thunk and an unloaded pointer fail admission |
| A41 | The stored CFG binding is necessarily the live kernel binding | Unproved; snapshot transfer evidence is not runtime binding evidence |

The direct native/SMIR matrix covers 39 programs with 1031 inputs each (40209
comparisons), including a CALL-to-JMP-RAX chain whose return-address observation
contributes to its result. A separate admitted-dispatch fixture reads its actual saved
return address. Further controls cover pointer mutation, missing bytes, unsuitable thunks
and guarded pointer writes. IDA probes assert the corpus-specific return addresses and
loaded tail-jump bytes.

The additional fixed contract read is eight pointer bytes plus two instruction bytes.
Pointer-overlap checks share the existing bounded range/alias machinery. Source hashes and
the eleven-entry snapshot validation are recorded in
[`warbird-model10.json`](warbird-model10.json) and
[`warbird-model10.jsonl`](warbird-model10.jsonl). All entries remain partial; no checked
pseudocode presentation is enabled.

## Model 11: execute dispatcher state propagation

The native profiles execute the five dispatcher instructions, the indirect call, and the
admitted `JMP RAX` tail transfer through the RAX SMIR interpreter. The return marker and
argument registers are no longer sufficient substitutes for these operations: registers
and XMM values untouched by the dispatcher must remain related to their preceding values,
while `AND EAX,mask` changes the arithmetic flags. Every completed dispatch accounts for
seven native instructions.

```text
handler return -> index-mask/table load -> CALL -> JMP RAX -> next handler
                 exact flag updates     push    no push
```

The selected table slot is bound to its admitted value under the unchanged-table contract.
For writable tables, that equality is retained in the path domain before the byte-memory
representation is normalized. Earlier aliases must agree with it. The indirect-call
pointer is read and checked at the call instruction, then the native return address is
pushed. The completed boundary must prove its handler target, RCX context, RDX key and RSP
relation before the next handler is queued. Unexpected control flow, unsupported
operations, quota exhaustion or failed output invariants stop that path.

The native dispatch window preserves R8-R11, XMM state and the direction flag unless an
earlier modeled operation changes them. On a stack-growth path, the unverified probe
helper still introduces conservative volatile GPR/XMM/flag values. These clobbers are
conditional on growth; the no-growth alternative keeps its exact relationships. Native
handler returns also check the frame-pointer and stack-pointer contract before another
dispatch. Bare abstract test fixtures retain their explicitly selected abstract ABI.

Native dispatch uses the existing job instruction, operation and time quotas. Its fixed
window contains five straight-line instructions and two transfers; work outside that
window is not silently included. Memory effects retain dispatcher origin tags;
control-flow edges retain source addresses and guards. The recovery artifact retains the
native bytes.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A42 | A call boundary automatically destroys every volatile register | Rejected for the admitted dispatcher; two-handler tests preserve R8-R11 and XMM0/XMM5 |
| A43 | Dispatcher flags can be copied from the preceding handler | Rejected; a handler sets CF, then the next handler observes the index mask's CF/ZF/SF/PF values |
| A44 | An unverified stack probe preserves the same values as a no-growth dispatch | Rejected; growth retains an uncertainty frontier and conservative clobbers |
| A45 | A partly executed dispatcher may be published as a handler entry | Rejected; a quota control stops inside the dispatch window before any handler is queued |

The native matrix contains 40 programs with 1031 inputs each (41240 comparisons). The
additional full dispatcher scaffold has an independent closed form checked against native
RAX execution and the retained SMIR relation. The fixture exercises both table indices,
flag-dependent output, indirect call, tail transfer and vector preservation. These are
controlled comparisons, not whole-entry or kernel-runtime equivalence claims.

The exact source, IDA probes and partial corpus sweep are recorded in
[`warbird-model11.json`](warbird-model11.json) and
[`warbird-model11.jsonl`](warbird-model11.jsonl). Runtime helper semantics, loop/PHI
construction, caller binding and checked normal-view lowering remain required. Pseudocode
replacement remains disabled.
