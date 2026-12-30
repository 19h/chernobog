[← WARBIRD records](README.md)

# First version and scalar models (1 to 3)

This is a record of the first three versions of the semantic model. The current contract
is in [WARBIRD](../../specifications/vm/warbird.md).

The extension provides **diagnostic exploration only**. It does not replace Hex-Rays
pseudocode, certify equivalence, or claim complete recovery of any corpus entry.
`pseudocode_eligible` and `semantic_equivalence_checked` are always false. The
normal-view lowering and equivalence gates in the approved plan remain unimplemented.

## Implemented path

```text
IDA main thread: snapshot + profile admission + revision lease
                    |
                    v
in-process worker: RAX scalar SMIR -> symbolic native/VM exploration
                    |
                    v
IDA main thread: exact dependency recheck -> diagnostic JSON
```

There is no external worker, guest native execution, LLVM/Remill dependency, file
export, or recompilation in this path. The standalone corpus executable is a
development probe, not a runtime dependency.

The three profiles contain all eleven documented keys. Admission checks native dispatch
instructions, the table mask and entries, executable permissions, and exact
context-initialization instructions. Names and source-file hashes alone cannot admit a
profile. The native initialization does **not** zero all 56 context slots.
Uninitialized bytes remain symbolic.

The explorer distinguishes full 64-bit keys, follows bounded native calls with per-path
return stacks, retains unknown branch alternatives, and only closes a loop on an
identical complete symbolic state. It does not merge states merely because they share a
key or native address. A finite key may be split into several guarded successors.
Algebraic covers propagate constant alternatives through bit-vector operations; general
model enumeration is accepted only after a final UNSAT check proves that no other key
exists. Every edge retains its key-equality condition internally. A model prefix is
never treated as complete.

Byte memory uses a copy-on-write concrete-byte overlay. Symbolic reads see that overlay;
symbolic writes commit possibly aliased cells and retain only proven-disjoint cells,
preserving aliases and write order. Coalescing the memory state does not authorize
eliminating faulting or volatile instructions from a future recovered program; those
checks remain outstanding. Immutable loaded bytes may be folded; writable sections are
not concretized by section name. Potential writes to a writable dispatch table stop
subsequent dispatch. A zero key terminates without reading table slot zero. A
potentially corrupted native return retains an explicit nonlocal-transfer frontier while
the ordinary continuation is explored under an equality guard. No ordinary return is
assumed from an unknown return address.

The symbolic scalar interpreter covers ADC/SBB, rotate through carry, and complete AX
results from byte MUL/IMUL. Unselected flag updates are preserved. The semantic model
version is independent of the SMIR record ABI version.

The optional scalar SMIR ABI is versioned and pointer-free. Unsupported operations and
insufficient capacity publish no executable prefix. It retains instruction addresses,
widths, flags, operands, address-size/segment semantics, and the legacy high-byte
extension hint. It is a supported scalar subset, not a claim that every RAX operation is
exportable.

## Acceptance gates still outstanding

- Parametric handler summaries and sound joins/PHIs for loops.
- Memory-derived key specialization beyond the current bounded symbolic walk.
- Complete native-helper/environment semantics and fault/definedness models.
- Detached MBA lowering, normal-view switching, original-view restoration, and
  protection against persistence of generated locals.
- Independent original/SMIR/lowered-microcode equivalence checks for every entry,
  including at least 1024 deterministic inputs per key and edge coverage.
- Complete recovery of all eleven keys. The corpus results are partial.

## Assumption register

| ID | Assumption and dependent result | Probe | Status |
| --- | --- | --- | --- |
| A1 | Profile dispatch and initialization describe the loaded image | Reject modified mask, table, permissions, or setup bytes | Checked on fixtures and corpus |
| A2 | Snapshot is still current when results are consumed | IDB revision, rebase and exact dependency recheck | Passed IDA byte/function non-mutation and comment-change invalidation probes |
| A3 | Uninitialized context can be zero-filled | Compare native initialization stores | Falsified; no zero-fill |
| A4 | Writable table entries remain unchanged during a path | Track possible writes before every dispatch | Conditional; uncertain writes stop exploration |
| A5 | The current scalar pipeline covers all handlers | Run every key and retain unsupported frontiers | Falsified for complete recovery |
| A6 | A bounded diagnostic walk proves equivalence | Compare original and recovered behavior with independent execution | Rejected; no checked presentation |
| A7 | An enumerated key prefix covers every successor | Require algebraic coverage or a final UNSAT check; test unbounded keys | Rejected unless the completeness check succeeds |
| A8 | Concrete byte overlays preserve aliases after symbolic stores | Compare materialized arrays, overlapping writes, forked states and symbolic reads | Verified on representative SMT and byte-level controls |

## Bounded findings

| Impact | Finding | Consequence |
| --- | --- | --- |
| High | The zero-filled context of an earlier third-party WARBIRD lifter differs from native setup | Do not import this initialization |
| High | ClipSp's handler table is writable | Do not assume immutable dispatch |
| High | Partial/looping LLVM output of that lifter is not an oracle | Keep the all-entry equivalence gate |
| Medium | Z3 expression growth can precede the instruction limit | Per-rewrite limits and explicit frontiers; hard memory isolation remains unavailable |

Provenance: the binaries that were supplied together with that lifter, the native
dispatcher bytes checked by `model.cpp`, the RAX lifter/interpreter source, and the IDA
SDK headers. No implementation code of the lifter was imported. Its LLVM outputs are not
used as correctness references.

## Validation of the first version

[`warbird-initial.json`](warbird-initial.json) records the exact source hashes, RAX
revision, tested plugin hash, and all eleven partial corpus reports. The full 26-test
CTest suite and 63 RAX C API tests pass. A controlled key-transition fixture passes 1024
direct-interpreter comparisons. These 1024 cases are **not** corpus equivalence cases.
The isolated IDA probe confirms that diagnostics do not change bytes or function
ownership and that a comment edit invalidates an otherwise byte-identical result.

## Model 2: finite key domains and byte memory

The new finite-domain and byte-memory controls are exercised in the complete WARBIRD
test binary. Eleven scalar programs are each compared against direct RAX interpretation
for 1024 deterministic inputs and seven boundary inputs (11341 comparisons). These are
controlled native-handler comparisons, not whole-corpus equivalence checks. Additional
controls reject incomplete key sets, retain both conditional successors, preserve
aliased byte stores and forked memory states, and retain a nonlocal-return frontier.

The concrete-byte overlay uses O(w log n) lookup/update for an access of w bytes in n
cached bytes. A fork shares state until mutation; its first write may copy O(n) entries.
Symbolic access materializes O(n) byte stores. Finite key covers are capped at 4096 DAG
nodes and 10000 constant evaluations; fallback enumeration uses at most 17 solver checks
for the default 16-value limit.

The model-2 report set is [`warbird-model2.jsonl`](warbird-model2.jsonl), with source
hashes and validation metadata in [`warbird-model2.json`](warbird-model2.json). This
sweep uses an explicit 5 s per-entry deadline and discovers 294 keys summed across
entries; it does not establish complete recovery for any entry. The initial evidence
remains unchanged. Native `BTC` instructions at CI RVAs `0x79de6` and `0xa80bd` are
verified candidates for the next scalar-bridge extension. Native import/helper models
and loop summaries remain required.

## Model 3: bit-test instructions

The scalar bridge exports BT/BTS/BTR/BTC without changing the SMIR record layout,
including memory operands exported by RAX as ordered loads, updates and flag operations.
Locked memory forms remain unsupported and publish no prefix. Nineteen controlled native
programs are each compared against direct RAX interpretation for 1024 deterministic
inputs and seven boundary inputs (19589 comparisons). The new controls cover
16/32/64-bit register behavior, memory updates, negative memory bit indices, and carry
flags.

The full 26-test CTest suite, 65 RAX C API tests, C/C++ API examples, and enabled and
disabled IDA probes pass. The IDA probes confirm byte/function preservation and
invalidation after a comment-only change. The 5 s per-entry corpus sweep has no
scalar-lift-unavailable frontier; all eleven entries remain incomplete. Timed key counts
are workload-sensitive and are not a performance comparison. Exact source hashes and
reports are recorded in [`warbird-model3.json`](warbird-model3.json) and
[`warbird-model3.jsonl`](warbird-model3.jsonl).

The next verified boundary is import resolution. PEAuth's file IAT contains import-name
RVAs, including `0x41556` for `ExAllocatePoolWithTag`. Executing these as native
addresses would be incorrect. Import metadata and external effects must be modeled
explicitly before recovery can pass that boundary. That is the subject of
[model 4](WARBIRD_IMPORTS_AND_MEMORY.md).
