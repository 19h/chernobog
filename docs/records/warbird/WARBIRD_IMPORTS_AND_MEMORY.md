[← WARBIRD records](README.md)

# Imports, vector registers and guarded writes (models 4 to 6)

This is a record of three versions of the semantic model. The current contract is in
[WARBIRD](../../specifications/vm/warbird.md).

## Model 4: import identity and bounded pool effects

Import records contain the IAT slot, canonical module, case-sensitive export or ordinal,
and an eight-bit availability mask with the available pointer bytes. The IDA main thread
captures and rechecks these records. IDA deliberately leaves these corpus IAT slots
unloaded; their names remain available. Missing pointer bytes are never fabricated. The
PE development reader instead parses bounded import descriptors and lookup tables, with
ordinal, overflow, missing-terminator, name-length, and overlapping-slot checks. IDA's
`ntoskrnl` module spelling is normalized to `ntoskrnl.exe`. Other unknown imports remain
explicit frontiers. A possible IAT write invalidates import use on that path. Loaded
immutable local helper code remains eligible for native exploration.

The initial pool relation covers the following normal returns. Every modeled call also
retains a frontier for unresolved runtime binding, IRQL, and external kernel effects.
These relations are diagnostic assumptions, not checked helper summaries or authority to
replace calls in recovered pseudocode.

| Import | Normal-return relation | Retained boundaries |
| --- | --- | --- |
| ExAllocatePoolWithTag | Failure returns zero; success returns a fresh symbolic, aligned, non-wrapping region disjoint from live allocations and the image/private regions | Only base pool types 0, 1, 512; unsupported flags, zero size/tag, and environment effects remain frontiers |
| ExFreePoolWithTag | Match a live allocation's exact base and 32-bit tag; retire its lifetime; leave the void return register unconstrained | Unknown pointers, wrong tags, repeated free, and environment effects remain frontiers |

Allocation and free replace the affected byte interval with fresh symbolic contents.
Address reuse is possible after free. No allocator zero-fill is assumed. The model
preserves nonvolatile integer registers, invalidates volatile integer registers and
flags, invalidates the 32-byte Win64 home area, and checks saved return addresses through
the existing native-return path. IAT memory calls and native helpers ending in an IAT
memory tail jump share that return path. Handler entry RSP is eight modulo sixteen.
Floating-point/vector state, pool flags, exception paths, full lifetime-aware memory
fault checks, and kernel-global effects remain unsupported; `memory_faults_checked` stays
false.

The pool state retains at most 64 allocation generations per path. Allocation cost is
O(L), and free outcome construction is O(L^2) because each candidate copies up to L
lifetime records, where L <= 64. Import canonicalization and sorting cost O(B + N log N),
with N <= 4096 and at most 512 bytes per name. Range replacement builds a symbolic array
expression after O(M) materialization of the current concrete-byte overlay; it does not
allocate the guest region.

Additional assumptions and falsification probes:

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A9 | Import bytes are loaded whenever import names exist | Falsified by the IDA corpus; preserve availability masks and revalidate names and bytes |
| A10 | A declaration identifies the actual runtime helper | Unproven; retain a binding/environment frontier on every modeled call |
| A11 | Allocation returns initialized zeros or a permanent unique address | Rejected; fresh-array controls permit nonzero bytes and reuse after free |
| A12 | Pool ownership and ordinary returns suffice for memory-fault equivalence | Rejected; unknown frees, unsupported flags and unverified fault behavior remain boundaries |
| A13 | Handler entry stack is sixteen-byte aligned | Falsified by the Win64 call convention; regression requires entry RSP modulo 16 = 8 |

The new controls exercise 112 pool type/size/alignment combinations, live-region overlap,
free tag/lifetime checks, address reuse, exact and symbolic byte-range replacement,
unresolved IAT bytes, and native call/tail-call/allocate-free sequences. They supplement
the 19589 direct native-handler comparisons; they are not whole-corpus or
kernel-execution equivalence evidence.

Primary API/ABI references:

- [ExAllocatePoolWithTag](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtag)
- [ExFreePoolWithTag](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exfreepoolwithtag)
- [POOL_TYPE](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ne-wdm-_pool_type)
- [Microsoft x64 calling convention](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention)

Exact model-4 sources, test results, and the bounded eleven-entry corpus sweep are
recorded separately in [`warbird-model4.json`](warbird-model4.json) and
[`warbird-model4.jsonl`](warbird-model4.jsonl). Historical evidence remains unchanged.

## Model 5: legacy XMM memory paths

The RAX bridge has a distinct XMM operand bank and explicit operations for legacy 128-bit
moves, loads/stores, bitwise XOR, scalar lane insertion/extraction, MOVD/MOVQ, and
temporary broadcast. It retains ordered alignment checks before aligned accesses.
VEX/EVEX vector encodings, MMX, floating-point arithmetic, masked operations and
unrecognized widths remain unsupported as complete instructions; no executable prefix is
published. Existing SMIR record layouts and ABI version are unchanged. The public RAX C
API version is 1.6.

The explorer carries sixteen 128-bit values independently from integer registers.
Instruction-local vector temporaries are defined before use. Partial lane writes preserve
other bits, and legacy register writes preserve backing state above bit 127 by contract;
no instruction reading that upper state is admitted. The byte memory supports a full
16-byte access, including overlap with scalar stores. Immutable 128-bit reads are
assembled byte by byte rather than through a 64-bit host accumulator. External modeled
calls and handler boundaries invalidate XMM0-XMM5; XMM6-XMM15 remain nonvolatile.

Misalignment produces an explicit frontier; when alignment is symbolic, the ordinary
continuation carries an alignment guard and the possible fault remains visible. These
checks do not establish complete memory-fault equivalence or hardware feature-state
coverage. The native PEAuth memory-fill path at RVA `0x29e30` is no longer rejected
merely because it starts with a MOVQ into XMM0. It still requires bounded control-flow
and semantic-equivalence analysis.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A14 | XMM values can share the scalar register bank | Rejected; a distinct operand kind and sixteen 128-bit state values prevent aliasing |
| A15 | An aligned vector move can be split into unchecked scalar stores | Rejected; preserve the alignment check and full-width memory access |
| A16 | Legacy SSE and VEX/EVEX have identical upper-register effects | Rejected; VEX/EVEX remain unsupported, with atomic export rejection |
| A17 | A raw FFI byte array has the intended byte representation | Explicit u8 fixture types; capacity/unsupported tests exercise the actual encodings |

The architectural references are the local x86 specification entries `movd_movq.txt`,
`movlhps.txt`, `movaps.txt`, `movups.txt` and `movq.txt`, together with the RAX legacy SSE
lifter and interpreter. Comparisons against the direct RAX decoder/interpreter test the
separate exporter/symbolic-execution path; they are not a substitute for whole-corpus
equivalence.

The allocator range operation also preserves concrete overlays in explicitly excluded
image and private-stack/context intervals. The normal allocation relation already
constrains returned regions to be disjoint from those exact intervals; free retains those
constraints from its matching allocation. This avoids burying known context bytes inside
array conditionals. The general range operation still models aliases outside the excluded
intervals. An independent SMT comparison checks that the excluded form equals the
original operation at an arbitrary symbolic byte address under the same non-overlap
constraint.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A18 | Preserving excluded concrete bytes changes an allocator range effect | Compare both arrays at an arbitrary address under explicit disjointness; require UNSAT for a difference |

Primary architectural provenance is the bundled Intel SDM
`vendor/rax/docs/specifications/x86_64/325462-sdm-vol-1-2abcd-3abcd-4-1.pdf`, Volume 2B:
MOVAPS pp. 4-48 through 4-51; MOVD/MOVQ pp. 4-62 through 4-65; MOVLHPS pp. 4-86 through
4-87; MOVUPS pp. 4-134 through 4-137. The text entries listed above are convenience
extracts, not independent oracles.

Model-5 validation compares 32 controlled native programs against direct RAX execution on
1024 deterministic inputs and seven boundary inputs each (32992 comparisons). It includes
8/16/32/64-bit lane behavior, register aliasing, aligned and unaligned 128-bit transfers,
MOVSS/MOVQ zeroing and preservation, immutable wide reads, and flag preservation.
Additional controls exercise both ordinary and potentially faulting alignment paths,
overlapping 128-bit/scalar writes, XMM volatility across modeled pool calls, and
excluded-range equivalence.

A live PEAuth IDA probe requires a positive vector-operation count, rejects a lift
frontier at RVA `0x29e30`, verifies unchanged bytes/function ownership, and invalidates
the result after a comment-only edit. The first attempt exposed a next-key solver
frontier after allocation; preserving the proven-disjoint private overlay made this
actual in-IDA vector path reachable. That observation is distinct from claiming complete
entry recovery. All eleven entries remain incomplete. The exact record is
[`warbird-model5.json`](warbird-model5.json), with the bounded corpus reports in
[`warbird-model5.jsonl`](warbird-model5.jsonl).

## Model 6: guarded writes and alias proofs

The explorer separates possible writes to immutable image bytes, a writable handler
table, and writable import slots from a continuation constrained not to write those
regions. Each possible mutation/fault remains an explicit frontier. This extends the
existing guarded-native-return strategy; it does not treat an unproved mutation as
impossible. Concrete writes retain their previous behavior, including invalidating an
actually modified dispatch/import table.

A bounded alias oracle can additionally prove that a symbolic write does not intersect
the private context or stack regions. Only UNSAT authorizes retaining those concrete byte
cells. SAT and unknown leave the ordinary fully alias-aware memory update in place. The
no-overlap proof includes the entire write, rather than only its first address. A modular
interval expression is checked against an independent byte-by-byte definition for every
width from one through sixteen bytes, including ranges near address-space wraparound.

The oracle is local to one Z3 context and one job. Its proof cache holds the address and
domain AST references, and includes the access width and complete range set in its key.
The explorer also retains the AST roots used in visited state identities. Z3's
`ast_manager::delete_node` can recycle expression IDs when `RECYCLE_FREE_AST_INDICES` is
enabled; an unowned numeric ID cannot authenticate a persistent proof or state identity.
Retained roots are deduplicated, and their estimated storage is included in the existing
identity quota.

The alias oracle performs at most 256 solver checks per job. Each check requests a 10 ms
timeout and 20000 resource units. An unknown result never becomes a no-overlap proof.
Range matching costs O(R) for R merged ranges, with R <= 256; the separately tested
byte-by-byte definition costs O(RW) for W access bytes. The solver limits are bounded work
controls, not a process memory sandbox.

| ID | Assumption or boundary | Probe and disposition |
| --- | --- | --- |
| A19 | A possible table write invalidates all successors | Retain the mutation frontier and test a second keyed handler under the complementary guard |
| A20 | Checking a write's starting address proves no overlap | Rejected; compare modular intervals against all written byte addresses, including wraparound |
| A21 | Z3 AST IDs remain unique after referenced ASTs are destroyed | Rejected; hold AST roots in the proof cache and visited-state set; reject foreign contexts |
| A22 | A solver timeout authorizes no-alias treatment | Rejected; a zero-query-budget control returns unknown and authorizes no private-cell retention |
| A23 | Retaining concrete cells is correct without the guard | Counterexample deliberately aliases a retained cell; equivalence holds only with the no-overlap constraint |

These guards preserve the diagnostic status: potential dynamic table changes, unknown
imports, external effects and unproved memory faults still prevent checked pseudocode
admission. The all-entry recovery and lowering requirements remain open.

Model-6 validation retains all 32992 native comparisons and adds 48 symbolic comparisons
of the compact overlap formula with its byte-wise definition, proof-cache
context/lifetime controls, and a counterexample showing why the symbolic-write guard is
necessary. A controlled mutable-table fixture both continues under a no-write guard and
rejects a definite table mutation.

Live IDA probes cover guarded ClipSp continuation, PEAuth SIMD execution, and CI with RAX
enabled and disabled. Each checks preservation of bytes/functions and the applicable
stale-result behavior. Source hashes and the partial 11-entry sweep are recorded in
[`warbird-model6.json`](warbird-model6.json) and
[`warbird-model6.jsonl`](warbird-model6.jsonl). No corpus entry is claimed complete.
