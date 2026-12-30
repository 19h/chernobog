[← MBA records](README.md)

# CoBRA validation and promotion

This record describes the validation that made CoBRA the default generator. The current
contract is in the [CoBRA chapter](../../specifications/mba/cobra.md) and in
[synthesis](../../specifications/mba/synthesis.md).

The runtime default is `cobra` when `CHERNOBOG_WITH_COBRA=ON`.
`CHERNOBOG_MBA_BACKEND=legacy` selects the retained generator. Builds with
`CHERNOBOG_WITH_COBRA=OFF` use Legacy; explicitly requesting unavailable CoBRA
records `cobra_unavailable`. Invalid overrides use the compiled release default
and record `invalid_backend`. A failed or exhausted CoBRA invocation never
reruns legacy candidate search for that region.

Production handlers and the licensed SDK bridge share the same microcode
emitter, frame checks, dual proof receipts, and final mutation functions. SDK receipts retain an immutable copy of the exact
emitted object lifted before Boundary 2; post-proof edits of temporary RHS values,
metadata, or parent targets reject before mutation.
The microcode adapter can reject a proved proposal that refers to operands it
cannot lower, then inspect other sites in the same immutable analysis. Admission
performs temporary lowering and a cost check; the accepted site's independent
emission proof, frame validation, and final eligibility gates remain mandatory.
The calls stage also runs contextual constant analysis after the SDK narrows
return values. Its CFG model executes physical register and ordinary memory
locations in order; value-number equality annotations add no assumptions.
This projection cannot enter algebraic generation. Local algebraic snapshots
retain their distinct value-number identities. Undefined flag writes and the
explicit carry/overflow flag operators do not invalidate unrelated scalar or
memory state; unresolved flag-dependent predicates still discard edge facts.
Caller constant and callee-expansion queries prepare unconditional word proofs
before algebraic search. Width-specific universal theorems are retained only
within that solver session, including later candidate and emitted-value queries.
Small word regions receive the same preparation; term cost does not determine
the difficulty of a bit-vector proof. Both backends try complete unmasked linear
word regions up to 32 bits before reconstructing their prefixes. Legacy retains
its existing linear reconstruction algorithm and defers prefix equality proofs
until a complete attempt fails. Leading truncations and extensions keep their
typed boundary while exposing the inner region to this ordering.
Final proof expressions, after retained-equality substitution, also normalize
complemented words to one arithmetic spelling,
including words introduced by parent rewrites or absent from the source. This
instantiates only the width-specific complement theorem already proved UNSAT in
that solver session. A memoized walk normalizes at most 512 DAG nodes with depth
64 and at most 512 arguments per admitted node; it polls cancellation and the
deadline. Z3 simplification has a 10,000-step bound. The walk uses expected
O(N + E) time and O(N + E) space for its N admitted DAG nodes and E outgoing
edges, in addition to the existing retained-equality substitutions. Neither a new assumption nor a
candidate is exported to CoBRA by this proof-only normalization.
Legacy also tries fixed constant-masked selector templates before general
reconstruction. Conjunctive and disjunctive forms become a masked XOR while
retaining fixed output bits; complementary masks reduce to one XOR. This bounded
walk retains typed conversions and proves every substituted template before
using it. Remaining Legacy proof preparation and both replacement boundaries
still run. CoBRA continues to obtain its candidate from its own engine.
Normal CoBRA ctree sites retain a 500 ms cap. Unmasked Legacy sites have a
750 ms cap; masked Legacy sites retain their 250 ms cap. The outer term cost
cannot bound proof cost when scalar bindings contain expanded expressions.
Bounded Legacy functions forming one unconditional chain through every block
reserve 750 ms for ctree when their body combines arithmetic with bitwise
operations or a direct call. Their microcode ceiling is 250 ms. Branches,
loops, pure Boolean helpers, and unclassified CFGs retain the 500 ms ceiling;
CoBRA retains its existing partition.
Every site shares the remaining charged 1,000 ms function allowance; individual
solver queries remain capped at 250 ms.
Deep sites retain their 1,000 ms cap inside the 30,000 ms function allowance.

| Function/profile | Microcode ceiling (ms) | Ctree reservation (ms) |
|---|---:|---:|
| Normal Legacy, qualifying unconditional chain | 250 | 750 |
| Normal Legacy, all other CFGs | 500 | 500 |
| Normal CoBRA | 500 | 500 |
| Deep, either backend | 27,000 | 3,000 |

These are nominal phase allocations inside the charged function allowance.
The existing early LOCOPT ceilings remain 250 ms in Normal and 10,000 ms in
Deep. Ctree receives the remaining function allowance; site limits and final
cooperative expiry checks still apply.
Microcode fixtures exercise all eight admitted byte widths. Ctree emission
admits the SDK's integral types at 8, 16, 32, and 64 bits. Neither a candidate-only
test nor the SDK bridge establishes installed-plugin corpus behavior.

```text
Frozen 42-fixture manifest
          |
          v
Candidate-only CTest --> actual SDK emission (Normal + Deep)
                                  |
                       injected faults and legacy control
                                  |
                    installed-plugin paired corpus capture
                                  |
                      independent unsigned native oracle
                                  |
                    six native targets, identical provenance
                                  |
                       fail-closed promotion aggregate
```

Windows acceptance is checked in the native HKCU registry: IDA does not use
`ida.reg` on Windows. Provisioning applies the pinned HCLI 9.x acceptance procedure through native
HKCU and verifies the readback. Startup failure artifacts contain fixed error
categories and numeric Windows error codes, excluding arbitrary license text.
Unix runners still require that file. The smoke runner
copies only platform-appropriate configuration and the selected Python startup
files. This follows the [SDK registry contract](https://python.docs.hex-rays.com/ida_registry/index.html); license and decompiler checks remain mandatory.

The native workflow is `.github/workflows/mba-cobra-runtime.yml`. Its `inventory`
operation reports only installer identity fields; `provision` validates the
selected `probe_target` without requiring a compiled test bundle; `resolve` computes installer
SHA-256 digests. `probe` exercises a successful trusted native artifact independently
of the other build jobs, using the current harness and recording both artifact
and harness revisions. Its report is always `diagnostic` and cannot qualify
promotion, including when both revisions match. `probe_sdk_only` isolates SDK
loading and faults; it omits installed-corpus qualification and is also rejected
by the aggregate.
`accept` requires the ID of a successful native build of the
same master revision, with the harness also at that revision. CMake embeds
`git --short=12`; that hexadecimal label must match the complete trusted bundle
commit, which remains bound to the exact checkout and artifact SHA-256 digests. It downloads the separate `cobra-sdk-*` test bundles and
the release plugin artifacts from that build. The protected `ida-runtime`
environment provides `HCLI_API_KEY` and `IDA_LICENSE_ID` only during provisioning.
Installer binaries, credentials, license files, databases, and provisioning
configuration are excluded from uploaded evidence. License resolution uses the
exact active ID across accessible accounts through the pinned official client;
it does not invoke the CLI's interactive customer picker. Native corpus inputs
are compiled with optimization disabled so the MBA source reaches the plugin.

`native_parallelism` selects one, two, three, or six concurrent acceptance
targets and defaults to one. Each target still runs its backend pair and
profiles sequentially. These labels use separate [GitHub-hosted virtual
machines](https://docs.github.com/en/actions/reference/runners/github-hosted-runners),
with runner-local runtime configuration and evidence paths. Concurrency changes
scheduling only; every target, provisioning check, proof, and oracle remains
mandatory. A failed concurrent run cannot qualify promotion; a serial retry
uses the same artifacts and source revision.

`tests/fixtures/ida_cobra_runtime_manifest.json` freezes six IDA 9.4 installers
by exact asset key, byte count, and SHA-256. HCLI 0.26.3 binaries are independently
pinned in `tests/fixtures/hcli_0.26.3.json`. The authenticated catalog visible
at fingerprint resolution contained the six 9.4 installers; 9.5 runtime
qualification remains separate from this matrix.

The aggregate checker requires 504 successful SDK positives (42 fixtures times
two profiles times six targets), 186 negative mutation rejections, six positive
legacy deadline-fallback controls, and the frozen legacy regression manifest for both backends on every target.
The latter requires six nested, seven semantic, 32 caller/context, and five
flag/store captures; semantic captures also restore the Normal profile. Independent
UBSan oracles check 607,986 nested, 1,176,672 flag/store, 1,437,084 contextual,
and 17,768,781 semantic comparisons per captured profile. The source fixtures
retain their historical bytes and SHA-256 identities. Missing reports, skipped targets, differing source
fingerprints, altered artifacts, and candidate-only evidence reject promotion.
The aggregate reports nearest-rank p50/p95 phase timing distributions, solved
and applied counts, corpus deadline overshoot, and peak RSS; injected-fault
overshoots are recorded separately. Timing is measured in ns and memory in B. SDK backend processes are separate;
process RSS is a lifetime high-water mark. The 64 MiB and 256 MiB scratch limits
apply to instrumented container and AST payloads, separately from process RSS.
Complete extraction, invocation, reconstruction, and cleanup intervals partition
candidate elapsed ns. Exceptional unwinding is charged to the active interval;
`timings_complete=false` identifies these partial splits. A failed clock callback
publishes no candidate and reports unavailable timing as zero with that flag.

Local validation on the implementation source exercised 33 CTest suites, 84 SDK
positive rows, 31 negative SDK probes, and the positive legacy fallback control.
The installed-plugin nested corpus passed with both backends and both profiles;
each independently compiled unsigned profile checked 607,986 values with UBSan.
The expanded local corpus also passed seven semantic, 32 caller/context, and
five flag/store captures with both backends. Compiled UBSan oracles checked
17,768,781 semantic, 1,437,084 caller/context, and 1,176,672 flag/store values per
profile, including restored Normal semantic captures. These local results do not qualify the other native release targets.
The Windows-compiled x64 corpus also passed local macOS captures and compiled
UBSan oracles for both semantic backends after calls-stage constant recovery;
its nested, caller/context, and mask groups passed local CoBRA captures and
their corresponding oracles. Loading a Windows input under macOS is distinct
from executing the Windows plugin in its native runtime.

The default-promotion basis is revision
`0e83dbb9a05dc13e252ace852f618fc6d91a19fe`, built in
[the six-target native build](https://github.com/19h/chernobog/actions/runs/39435391527)
and qualified by [native acceptance](https://github.com/19h/chernobog/actions/runs/39439056116).
All six IDA 9.4 targets passed the complete paired corpus and compiled oracles,
504 CoBRA SDK positives, 186 negative mutation rejections, and six Legacy
fallback controls. The [promotion receipt](MBA_COBRA_PROMOTION.json) preserves
the exact source, vendor, fixture, and per-target report digests, plus the
measured phase distributions. Full records are retained in that acceptance
run's `cobra-native-*` and `cobra-promotion-result` artifacts. These measurements
do not establish a universal speedup. Any later source revision requires its
own exact-revision build and acceptance evidence.

| Assumption | Dependent result | Falsification probe |
|---|---|---|
| A1: The shared SDK library is the production emission implementation. | SDK proof and frame evidence applies to the handlers. | Link both handlers and the bridge to `chernobog_mba_sdk`; inspect build provenance and artifact identity. |
| A2: Cancellation or a scheduling pause can follow an observed Z3 UNSAT. | Post-query and final eligibility gates reject late work. | Inject cancellation and a 150 ms pause against a 100 ms allowance; require unchanged microcode and ctree. |
| A3: A preverified legacy ctree fallback retains only its deadline exception. | Existing fallback behavior survives strict CoBRA gating. | Require the positive legacy expiry control and reject cancellation, stale frame, and CoBRA waiver probes. |
| A4: Native runtime compatibility and performance require measurements. | Default promotion depends on the complete matrix. | Run `accept`; the aggregate rejects a missing native report. |
| A5: Region scheduling affects generation cost and proof difficulty. | Unmasked linear arithmetic regions up to 32 bits try the complete region before its prefixes, after processing typed boundaries; wider, masked, and polynomial regions retain bottom-up proof lemmas. | Require all 42 frozen SDK positives in both profiles and the unchanged native Windows nested corpus; failed positives or retained nested MBAs reject the scheduling change. |
| A6: A single unconditional, acyclic path visiting every block has exact sequential semantics from one unconstrained initial state. | Propagate each block's exit registers and memory into the next block; no inferred invariant can add information. | Require replacement and counterexample proofs for a reordered chain, predecessor assignments, subsequent overwrites, register havoc, stores, and memory havoc. Guards, multiple successors, disconnected blocks, and cycles retain invariant inference. |
| A7: Universal word identities do not depend on the source operand values or path facts. | One accepted width-specific theorem can support repeated queries in its own solver session. | Query the captured complemented-word expression before synthesis, repeat the query without repeating universal proofs, reject an unrelated constant, and require a new analysis to reprove its identities. |
| A8: Target jobs have independent runtime configuration and process state. | Concurrent targets retain each target's sequential backend comparison. | Exercise all six native jobs with `native_parallelism=6`; require complete per-target provisioning, artifact identities, and paired oracles. A failed job rejects the aggregate and can be retried serially without changing fixtures or thresholds. |
| A9: Failed searches on local microcode prefixes can consume time needed by a complete ctree expression. | Normal Legacy functions with a complete unconditional chain containing arithmetic and either bitwise operations or a direct call limit microcode to 250 ms and reserve 750 ms for ctree. Pure Boolean, branching, cyclic, disconnected, and unclassified CFGs retain the existing microcode budget. | Re-run the unchanged nested, loop, semantic, caller/context, and mask corpus on all six targets with the 1,000 ms function allowance. Require the original masked known-bit reductions and unchanged late-proof rejection. |
| A10: Summary construction can retain a callee's MBA after its microcode allowance expires. | Legacy tries the complete unmasked linear word before prefix reconstruction, including regions below leading typed conversions; small regions prepare universal proofs before contextual queries. | Require the unchanged native nested caller and symbolic-add caller in both profiles. Prove small 8-, 16-, 24-, and 32-bit regions at both boundaries, reject a corrupted emitted value, and repeat post-proof cancellation probes. |
| A11: Parent rewrites can introduce new complemented words after earlier node-specific equalities have been applied. | Normalize final proof-only complements consistently using an accepted, same-session universal theorem at exactly its proved width; retain the original equality-matching keys. | Independently prove the complete normalized value at each of the eight byte widths, reject a corrupted value, and verify that complement substitution does not cross an unproved width. Require both SDK boundaries, all negative probes, and the unchanged native nested-solve fixture in both profiles. |
| A12: Constant-masked selectors can require repeated general search although one fixed Boolean template suffices. | Legacy proves the exact masked-XOR template before general reconstruction, preserving fixed output bits, signed promotions, and narrow return conversions. | Require conjunctive/disjunctive forms at all eight widths with a one-candidate grammar limit; prove partial-mask outputs and reject an invalid plain XOR. Re-run the unchanged native symbolic-selector and nested-caller fixtures in Normal and Deep, and require CoBRA to invoke its own engine. |

| Bounded finding | Impact | Contract |
|---|---|---|
| Same-generation edits can change proof context without changing the source expression. | High | Rebuild the typed microcode domain and compare the ctree body/local domain before the final clock gate. |
| A newly reconstructed polynomial can retain equal literal factors below its root. | Medium | Apply deterministic scalar factoring, then require the same proofs and strict emitted cost reduction. |
| Windows checkout newline conversion changes exact-byte patch and source digests. | Medium | Preserve patch bytes and normalize fingerprinted source checkout line endings. |
| Invariant-backed loop constants and Boolean-only selectors are outside an arithmetic-mixture-only admission rule. | High | Retain contextual constant proofs before generation and admit Boolean selectors to CoBRA without requiring an arithmetic node. |
| A canonical complement can inflate output cost despite reducing the algebraic core. | Medium | Prove local XOR-literal compaction; retain the fixed modular complemented-word sum identity before candidate acceptance. |
| An equal-cost local bit predicate can be discarded while simplifying a larger division. | Medium | Retain that local normalization inside the cheaper enclosing candidate; require strict cost reduction of both the complete term and actual emitted replacement, including 32-bit quotients. |
| A host cancellation callback can reset its signal after an earlier observation. | Medium | Latch positive cancellation for the session and verify that final commit and legacy fallback still reject it. |
| Complete-region generation can reduce repeated work but expose harder direct proofs. | High | Cache only instantiated fixed word identities proved UNSAT for arbitrary words in the same solver session; leave CoBRA inputs unchanged and retain both replacement proof boundaries. Wide, masked, and polynomial regions keep their established bottom-up schedule. |
| Legacy's existing search can also spend its Normal allowance reproving unmasked word identities. | High | Reuse the same universally proved identities and existing linear reconstruction, attempt the complete region before its prefixes, retain its deadline, and reject post-UNSAT cancellation for both engines. |
| A small unmasked outer term can contain expensive scalar bindings. | High | Retain the 750 ms Normal Legacy cap for every unmasked query, including small outer terms; distinguish partial masks independently of outer cost and require the original nested corpus and known-bit caller fixtures together. |
| An earlier masked call expansion can consume the allowance needed by a later known-bit reduction. | High | Preserve the 250 ms Legacy contextual/masked site cap; retain the larger cap for all unmasked MBAs and require the unchanged `mba_context_known_bits` capture to return zero while retaining its observer call. |
| Caller constant and callee-expansion proofs precede algebraic search and can miss its word lemmas. | High | Prepare unconditional word proofs before those queries and retain universal identities only in their solver session. Use a 500 ms Normal ctree cap for CoBRA and a 750 ms cap for unmasked Legacy queries, preserving the shorter 250 ms Legacy contextual/masked cap, the 1,000 ms charged function budget, the 250 ms solver-query cap, and both replacement proof boundaries. |
| A narrow source argument annotation can make IDA 9.4 ARM64 overlap a helper argument with its wide return register. | Medium | Retain the inferred native argument carrier for the designated signed helper; require the original signed-byte result and compiled contextual oracle. |
| Restored project objects can be newer than checked-out headers and preserve incompatible class layouts. | High | Discard top-level project compilation state after cache restore; retain dependency builds and content-checked compiler caches. |
| A canceled preliminary build can leave an incomplete immutable exact-key dependency cache. | Medium | Identify the partial entry by its key and recorded byte count, remove only that entry, and retry the pending target at the same source revision. Verify the warm dependency cache and retain the other successful target artifacts. |
| Removing an empty statement changes the domain after a proved replacement. | Medium | Advance the mutation epoch and refresh the domain snapshot after owned structural cleanup. |
| An unlowerable first proposal can hide later reductions and discard inference statistics. | High | Reject that site through the adapter admission predicate, continue in the same immutable analysis, and retain accumulated statistics; exercise both backends. |
| x64 local-stage return carriers can be wider than the declared result, while narrowed calls-stage expressions carry value-number annotations. | High | Prove constants over a sequential CFG at the calls stage, without using value-number equalities or algebraic generation; preserve full source/frame checks and both value proofs. |
| Repeating calls-stage analysis on straight-line functions can consume the Normal allowance without supplying loop facts. | High | Run that extra constant pass only for reachable CFG cycles; retain the prior LOCOPT and ctree allowances for acyclic functions. Cycle detection uses O(V + E) time and O(V) space, with V bounded by 64 blocks. |
| Unconditional chains with assignments in several blocks can consume invariant-search time before caller proofs. | High | Execute the entire validated chain from one initial state, forwarding registers and memory with ordinary assignment/store/havoc semantics. Skip inference only when that unconditional, acyclic path visits every block. Guards, cycles, multiple successors, and disconnected blocks retain inference. Chain detection uses O(V) time and O(V) space, with V bounded by 64; execution retains the existing statement/state bounds. |
| A fresh macOS x86-64 worker can exhaust Legacy Normal caller proofs after a previous worker completed them. | High | Preserve [both failed attempts](https://github.com/19h/chernobog/actions/runs/39448113815) and their source identities. Remove the measured invariant-search work through exact chain execution; retain the 1,000 ms function allowance, unchanged site/query limits, both value proofs, frame checks, and final expiry rejection. Requalify the resulting source across all six native targets. |
| Local microcode prefixes and ordinary conversion trees can exhaust Normal search before a cheap complete ctree proof. | High | Preserve [the failed source qualification](https://github.com/19h/chernobog/actions/runs/39458294026). Reserve 750 ms for ctree in qualifying unconditional Legacy Normal chains, admit unmasked Legacy sites up to that remaining allowance, and preserve masked sites at 250 ms. CoBRA, pure Boolean and guarded/loop analysis, Deep, total function budgets, proof gates, and fixture thresholds are unchanged. |
| A phase reservation alone can leave an unsimplified callee body for the caller's remaining allowance. | High | Preserve [the failed reservation qualification](https://github.com/19h/chernobog/actions/runs/39471635395). Attempt complete unmasked linear words before expensive prefix equalities, including below typed boundaries. Preserve both backends' candidate and emitted proofs, total and site deadlines, frozen fixture thresholds, and failure artifacts; requalify the resulting source on all six targets. |
| Equivalent complemented words can retain different SMT spellings and require expensive bit-vector proofs. | High | Preserve [the failed native diagnostic](https://github.com/19h/chernobog/actions/runs/39480157836). Instantiate only an independently proved, width-specific complement theorem in the same solver session, normalize the bounded proof DAG, and retain the 250 ms Normal query limit, function/site deadlines, both replacement proofs, and unchanged fixture thresholds. Diagnostic probes cannot qualify promotion. |
| General Legacy search can retain reducible masked-selector calls on a slower native worker. | High | Preserve [the failed exact-revision acceptance](https://github.com/19h/chernobog/actions/runs/39488755076). Prove the fixed constant-mask template before general search, retaining fixed bits and typed boundaries; preserve all query/site/function limits, both SDK proofs, frame checks, and the unchanged native caller corpus. CoBRA does not use this Legacy template. |
| GCC loop-counter copies can carry `DONT_COMB` and split metadata without changing their copy semantics. | High | Model only direct propagatable ordinary copies, preserve the original instruction and flags, exclude protected copies from replacement, and continue rejecting `DONT_PROP`, assertions, persistence, floating-point instructions, and memory barriers. |
| Native installer identity does not establish license or decompiler entitlement. | High | Require actual provisioning, plugin loading, SDK execution, and unsigned oracle completion. |

The implementation follows the descriptive scope and assumptions of its integration
specification (QG1-QG2), separates candidate/SDK/installed boundaries (QG3),
uses explicit ns/B/bit units (QG4), rejects stale/late/malformed emissions (QG5),
records source, dependency, installer, and artifact identities (QG6), and bounds
the additional findings above (QG7). Native promotion is an independently
executed gate; its qualifying receipt and subsequent exact-revision CI evidence
remain distinct.

## Frozen positive fixture set

This section freezes 42 cases in six categories. A later implementation
transcribes them into `tests/fixtures/mba_cobra_positive_manifest.json` with each
ID's exact typed input AST, typed reference AST, widths, profile limits, counting
rules, and thresholds. Freeze that manifest and its source hash before collecting
promotion results; do not substitute easier inputs or relax thresholds in response
to failures. The definitions here, not a backend's rendered text, identify the cases.

All variables are unconstrained at their stated widths, and every arithmetic
operation wraps at its own result width. Distinct names denote distinct variables.
Define the following AST constructors at width `w`:

```text
M_w         = 2^w - 1
A_w         = sum(2^j for even j in [0, w))
S_w(a,b)    = (a ^ b) + (2 * (a & b))
J_w(a)      = (a + ~a) + 1
L_w(x,y)    = (((x | y) + (x & y)) - x) - y
P_w(u)      = (u & A_w) + (u & (M_w ^ A_w))
R_w(x,y,z)  = (x + y) + z
```

All constructor constants have width `w`. `M_w`, `A_w`, and `M_w ^ A_w` are
precomputed constant literals, not runtime mask-construction ASTs. Construct them
without undefined host shifts. The other helpers expand literally into typed
terms; they are not opaque calls or pre-simplified identities. Sums associate
left, `a^2` as a power means `a*a`, and
`a^3` as a power means `(a*a)*a`; table degree parameters use those multiplications,
not XOR. Materialized nodes count every occurrence, including constants and
conversions, even when the input uses shared DAG nodes. Reference ASTs are fixed
oracles; a backend can produce a different equivalent output meeting every gate.

Input families and their reference ASTs are:

| Family | Exact input | Reference |
|---|---|---|
| LIN | Start with `S_w(S_w(x,y),z)`; for `j=4..t`, append `+ J_w(q_j)` in increasing `j` | `R_w(x,y,z)` |
| SEMI | `P_w(u)`; `u=x:w` for `native`, or `u=zext(y:w-8 -> w)` for `zext` | The complete typed term `u` |
| POLY | Degree `d` power of `S_w(x,y)` expanded as above | Same expanded power of `(x+y)` |
| MIXP-A | `(x ^ y) * ((x & z) + (x \| z))` | `(x ^ y) * (x + z)` |
| MIXP-B | `S_w(x,y) * S_w(z,q)` | `(x+y) * (z+q)` |
| OPAQ | `L_w(x,y) + k`, including the explicit addition when `k=0` | `Constant(k,w)` |
| NEST-Z | `S_W(zext(S_w(x,y):w -> W), z:W)` | `zext((x+y):w -> W) + z` |
| NEST-S | `S_W(sar_W(sext(S_w(x,y):w -> W),1), z:W)` | `sar_W(sext((x+y):w -> W),1) + z` |

For NEST, `x` and `y` have inner width `w`, `z` has outer width `W`, and the
SAR count is the 8-bit constant one. The `1` is a bit shift count, not a byte
displacement. NEST-Z and NEST-S preserve their conversion and SAR boundaries.

The following term costs use the current core model: constants/variables cost
zero; each operator, including a conversion, costs one. The node column counts
the reference AST before SDK emission. Emitted costs use the existing site model
on both sides; ctree integer casts cost zero. Do not compare costs from different
models or count CoBRA's opaque variables instead of the restored typed terms.

| Fixture ID | Width `w` or `w -> W` | Family and parameter | Input term cost | Reference term cost | Reference nodes |
|---|---|---|---:|---:|---:|
| POS-LIN-01 | 8 | LIN, t=3 | 12 | 2 | 5 |
| POS-LIN-02 | 16 | LIN, t=4 | 16 | 2 | 5 |
| POS-LIN-03 | 24 | LIN, t=5 | 20 | 2 | 5 |
| POS-LIN-04 | 32 | LIN, t=6 | 24 | 2 | 5 |
| POS-LIN-05 | 40 | LIN, t=7 | 28 | 2 | 5 |
| POS-LIN-06 | 48 | LIN, t=8 | 32 | 2 | 5 |
| POS-LIN-07 | 56 | LIN, t=7 | 28 | 2 | 5 |
| POS-LIN-08 | 64 | LIN, t=8 | 32 | 2 | 5 |
| POS-SEMI-01 | 8 | SEMI, native | 3 | 0 | 1 |
| POS-SEMI-02 | 16 | SEMI, zext | 5 | 1 | 2 |
| POS-SEMI-03 | 24 | SEMI, native | 3 | 0 | 1 |
| POS-SEMI-04 | 32 | SEMI, zext | 5 | 1 | 2 |
| POS-SEMI-05 | 40 | SEMI, native | 3 | 0 | 1 |
| POS-SEMI-06 | 48 | SEMI, zext | 5 | 1 | 2 |
| POS-SEMI-07 | 56 | SEMI, native | 3 | 0 | 1 |
| POS-SEMI-08 | 64 | SEMI, zext | 5 | 1 | 2 |
| POS-POLY-01 | 8 | POLY, d=2 | 9 | 3 | 7 |
| POS-POLY-02 | 16 | POLY, d=3 | 14 | 5 | 11 |
| POS-POLY-03 | 24 | POLY, d=2 | 9 | 3 | 7 |
| POS-POLY-04 | 32 | POLY, d=3 | 14 | 5 | 11 |
| POS-POLY-05 | 40 | POLY, d=2 | 9 | 3 | 7 |
| POS-POLY-06 | 48 | POLY, d=3 | 14 | 5 | 11 |
| POS-POLY-07 | 56 | POLY, d=2 | 9 | 3 | 7 |
| POS-POLY-08 | 64 | POLY, d=3 | 14 | 5 | 11 |
| POS-MIXP-01 | 16 | MIXP-A | 5 | 3 | 7 |
| POS-MIXP-02 | 16 | MIXP-B | 9 | 3 | 7 |
| POS-MIXP-03 | 32 | MIXP-A | 5 | 3 | 7 |
| POS-MIXP-04 | 32 | MIXP-B | 9 | 3 | 7 |
| POS-MIXP-05 | 64 | MIXP-A | 5 | 3 | 7 |
| POS-MIXP-06 | 64 | MIXP-B | 9 | 3 | 7 |
| POS-OPAQ-01 | 8 | OPAQ, k=0 | 6 | 0 | 1 |
| POS-OPAQ-02 | 16 | OPAQ, k=0x5A | 6 | 0 | 1 |
| POS-OPAQ-03 | 32 | OPAQ, k=0 | 6 | 0 | 1 |
| POS-OPAQ-04 | 64 | OPAQ, k=0xA5 | 6 | 0 | 1 |
| POS-OPAQ-05 | 32 | OPAQ, k=M_32 | 6 | 0 | 1 |
| POS-OPAQ-06 | 64 | OPAQ, k=M_64 | 6 | 0 | 1 |
| POS-NEST-01 | 8 -> 64 | NEST-Z | 14 | 3 | 6 |
| POS-NEST-02 | 8 -> 64 | NEST-S | 16 | 4 | 8 |
| POS-NEST-03 | 16 -> 32 | NEST-Z | 14 | 3 | 6 |
| POS-NEST-04 | 16 -> 32 | NEST-S | 16 | 4 | 8 |
| POS-NEST-05 | 32 -> 64 | NEST-Z | 14 | 3 | 6 |
| POS-NEST-06 | 32 -> 64 | NEST-S | 16 | 4 | 8 |

For every case, require an attributed CoBRA candidate (`has_candidate=true`),
accepted UNSAT mismatches at the candidate and actual emitted-expression
boundaries, strict reduction under both term and emitted cost models, and
preserved effects. A catalog hit or retained specialized reduction alone does
not count as a CoBRA success. The fixed raw input costs above precede optimization;
also check strict reduction against the actual unchanged site at application.
Use actual SDK emission for the emitted boundary, not a second term renderer.
Report each exercised emission route and its widths; an unsupported required
case is a failed promotion gate, not a pass or an unreported skip.

LIN outputs have at most seven restored materialized nodes. Their extra raw
inputs cancel, so this bound does not require representing eight surviving
independent inputs in seven nodes. SEMI outputs retain the full typed input and
contain no redundant zero-extension mask after restoration. POLY requires
`2 * C_out <= C_in` separately in both cost models, without floating-point ratios.
MIXP requires strict reduction, with no additional ratio. OPAQ outputs have one
restored node and empty canonical adapter support; raw upstream names remain
subject to validation. NEST requires independently proved inner and outer region
reductions and a proof of the actual emitted complete expression; arithmetic
cannot move across conversions or SAR to satisfy the node/cost target.

During specification planning, a transient independent word evaluator checked
212,992 comparisons: all 65,536 byte pairs for each of POS-POLY-01 and
POS-OPAQ-01, plus 2,048 deterministic word assignments for each other fixture.
For replay, visit the table in order with one Python `random.Random(0xC0B4A)`;
generate each non-exhaustive assignment with `getrandbits(native_width)` in
variable order `x,y,z,q` or `x,y,z,q_4,...,q_t`, omitting absent names. Exhaustive
byte pairs visit `x` then `y` in increasing order and do not consume RNG values.
These checks establish neither CoBRA coverage nor emitted-code equivalence.
The harness was transient; this observation is not a source-hashed validation
receipt and does not update historical artifacts. The implementation must obtain
its own formal and shipped-path evidence for the frozen definitions.

Compare legacy and CoBRA on identical immutable fixtures, IDA versions, analysis
profiles, and machine conditions. Report solved/applied counts, proof outcomes,
phase timing distributions, maximum observed overshoot, and peak memory. Existing
required reductions must remain covered by CoBRA or the retained specialized
paths. An expression whose proof times out remains unchanged.

Upstream aggregate simplification rates are not acceptance thresholds for
chernobog. Runtime improvement and corpus coverage are unknown until measured.
Do not require a global speedup as a mathematical property of a smaller candidate.
