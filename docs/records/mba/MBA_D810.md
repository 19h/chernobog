[← MBA records](README.md)

# Changes from the d810 corpus review

This record holds the results and assumption registers of the changes that a review of
four binaries prompted. The current contracts are in
[synthesis](../../specifications/mba/synthesis.md) (memory reads, loops, statistics) and
[CoBRA](../../specifications/mba/cobra.md) (compound words).

The original review artifacts remain historical evidence. The frozen 42-fixture CoBRA
promotion manifest is unchanged; additional shapes are supplemental fixtures.

## Compound arithmetic words

CoBRA candidate preparation can expose repeated pure arithmetic operands as virtual
words.

| ID | Assumption / dependent result | Falsification probe |
|---|---|---|
| W1 | A compound word is only a candidate abstraction; its actual operands remain immutable and typed. | Prove the arbitrary-word theorem and actual restoration bridge separately; require both original-site and actual SDK emission proofs. Reject corrupted references at every admitted byte width. |
| W2 | Arithmetic regrouping preserves modular coefficients, including wraparound. | Exercise reassociated sums, products, complementary subtraction constants, and `UINT64_MAX` at the admitted widths. No division of modular coefficients is used. |
| W3 | The view cannot hide source effects or evade raw admission limits. | Refuse a hidden `Load`, excessive real inputs, excessive materialization, cancellation and expiry. Keep typed boundaries and constant-mask preparation. |
| W4 | Earlier proved equalities are valid only in their owning solver session and snapshot. | Repeat the complete reference proof in a fresh analysis; retain cancellation, stale-generation, malformed mapping, wrong-destination and corrupted-emission negative probes. |

Bounded additional risks are admission drift (high: retain the frozen fixture and fault
matrix), loss of useful correlations from abstraction (medium: keep masked and inner MBA
structure visible), and misleading single-run performance conclusions (low: distinguish
proof/search time from full decompilation time). Coverage is reported separately for
core, SDK, installed plugin and native targets. A successful core test is not a claim of
native corpus completion.

The candidate-view changes pass all 33 portable CTest suites, including the unchanged
42-fixture candidate matrix in both profiles. The licensed production SDK bridge passes
CoBRA Normal, CoBRA Deep, all existing negative fault probes, Legacy Normal and Legacy
Deep. New core cases cover five compound/reassociated shapes at all eight admitted
widths, both proof boundaries, a separately proved reference in a fresh analysis, and
corrupted-reference rejection.

The four original input files were also re-captured with the resulting build. All six
ARM64 hard-MBA fixtures have compact value forms in Normal and Deep. `test_xor` and
`test_mba_guessing` reduce to their XOR forms in both profiles in each of the three
x86-64 inputs. These observations address candidate preparation; they do not claim that
memory-value admission or small CFG coverage is complete.

## Ordered memory-value slices

A bounded straight-line ctree pass gives each admitted ordinary read a private local,
ordered by its original native instruction address. The six `test_chained_add` reads
illustrate why AST preorder is insufficient: the required element order is
`0, 2, 1, 1, 0, 2`.

| ID | Assumption / dependent result | Falsification probe |
|---|---|---|
| M1 | Ordinary memory follows the existing sequential byte-array snapshot model. No asynchronous writer changes an ordinary read between modeled events. | Keep volatile observations and unknown calls outside admission; havoc splits memory versions in core tests. Concurrent/external mutation requires an independent observation model and is not silently correlated. |
| M2 | IDA's safe nonescaping scalar locals denote accessible private frame storage. Parameter accesses do not alias that private storage. | Require SDK safety flags and native spill/frame recognition; refuse unrepresented accesses, overlapping locals and address escape. All parameter-to-parameter aliases remain possible in the SMT array. |
| M3 | Native instruction order is the relevant observable external-memory order within the admitted straight-line range. | Decode unique read addresses and widths; reject branches, calls, RMW, hidden effects and reordered/dropped/duplicated staged events. |
| M4 | Previously proved staged definitions remain equal under subsequent memory versions. | Keep exact store order and independently prove source/emitted RHS values; test possibly aliased partial writes, endian-dependent forwarding and havoc. |
| M5 | The source and actual emitted SDK frames remain immutable through commit. | Inject read address/width/EA, destination, body, local frame, generation, cancellation and post-proof expiry faults; require unchanged body and locals on rejection. |

Additional bounded risks are concurrent-memory assumptions (high, M1), private frame
interpretation (high, M2), and expression growth during store forwarding (medium,
bounded nodes/resources/deadlines). This pass does not claim an alias partition beyond
the private-frame contract or whole-native-function equivalence for arbitrary external
interleavings.

The memory changes pass all 33 CTest suites and the three core suites with CoBRA
excluded. The unchanged licensed five-mode SDK matrix passes, together with 44
supplemental memory probes (two controls and 42 negative probes). The latter include
malformed emitted frames, stale generations, volatile/unsupported source admission,
cancellation, and a deterministic 150 ms late proof under a 100 ms allowance. Rejected
probes preserve both body and local-variable table. The raw source-input cap is checked
before generation-only value correlation.

Both memory fixtures simplify in Normal and Deep in each of the three original x86-64
binaries. `tests/verify_mba_d810_memory.py` compiles those 12 actual captured outputs
with UBSan and checks 39936 deterministic result, store and memory-event fault-prefix
cases. This is an emitted-C oracle under M1-M2, separate from SDK frame proofs and
native instruction-byte immutability; it is not a claim of arbitrary concurrent native
execution equivalence.

## Bounded control-flow specialization

A separate ctree interpreter follows typed scalar state through complete paths.
Unresolved loop/switch state, labels/gotos/assembly, resource limits, or any failed
proof discard the whole staged body.

| ID | Assumption / dependent result | Falsification probe |
|---|---|---|
| C1 | Safe scalar locals retain their values between copied statements unless an unsupported effect invalidates the context. | Address-taken/shared/overlapping/volatile state is excluded; mutable escaped-state and dynamic-loop controls reject the complete transformation. |
| C2 | A complete finite path can be specialized without changing its ordered data/effect expressions. | Replay every certificate against the same query and compare the complete staged body/locals; reject dropped, duplicated, changed and reordered frames, stale generations, cancellation and expiry. |
| C3 | Fixture references are specific to their binary and typed arithmetic. | The PE opaque-helper fixture uses XOR constant `0xCC8CAC2CD812A432`; Mach-O uses `0xCD455C2CD812A432`. Compile actual captured code under separate controlled helper bindings. Do not infer native equivalence from the C spelling of a signed literal. |
| C4 | Unbounded and unknown-state programs must retain their source behavior. | Reject real dynamic loops/switches, typed volatile state, escaped mutable state and an observable nonterminating cycle; no prefix of a failed specialization is installed. |
| C5 | Printed signed literals preserve the SDK expression's widening semantics. | Independently prove and compile actual SDK emissions for `0xFFFFFFFF`, `0x80000000`, and `0xADC07CB7` sign-extended from 32 to 64 bits. |

All 20 designated CFG functions in each of the original PE and large Mach-O inputs lose
their loops/switches in Normal and Deep (80 captures). The emitted-C oracle checks 42496
cases with UBSan, using scalar inputs in `[-10000, 10000]` to avoid signed C overflow in
retained arithmetic. Its opaque helper reads use controlled readable objects. The SDK
path proofs use the complete admitted bit-vector domain; the compiled oracle is a
distinct, bounded check.

The original sample passes 116 supplemental SDK cases. The compiled ARM64 fixture passes
121 cases, including five rejection controls, plus three independently proved
signed-literal emissions. Cancellation/expiry injected after the final emitted proof
leaves the complete body and local-variable table unchanged.

## Region diagnostics and commit accounting

`tests/verify_mba_d810_diagnostics.py` checks actual capture schemas, complete
counter/detail/overflow accounting, and agreement between application events and catalog
plus semantic mutations.

The complement view's arbitrary-word theorem retains a purely Boolean miter as bitwise
logic. Expanding that miter into modular products made the 64-bit selector sensitive to
native solver search scheduling on x86-64. Arithmetic views retain the separately proved
word identities. This changes proof preparation, with no change to either proof
boundary, site allowance, emission frame, or cost test.

| ID | Assumption / dependent result | Falsification probe |
|---|---|---|
| D1 | Diagnostics describe individual immutable attempts and actual commits, not final-output quality by themselves. | Validate event coordinates/snapshot, exact counters plus overflow, and catalog-only rewrites in actual captures. Keep explicit compact-form and emitted-C oracles. |
| D2 | Expensive identity validation can observe cancellation or advance the deadline. | Cancel inside the unchanged callback, including the legacy-waived path; advance a deterministic clock by 150 ms under a 100 ms allowance. Require rejection. |
| D3 | Memory preflight/snapshot work consumes the same phase allowance. | Inject 150 ms before snapshot construction under a 100 ms budget; require no proof/emission visitation and unchanged body/locals. |
| D4 | SDK mutations occur on the owning analysis thread with generation changes for project-owned edits. | Revalidate complete frames/native bytes and the generation/owner immediately before commit; reject stale generations and changed source frames. This does not establish thread-safe mutation by arbitrary external plugins. |
| D5 | Native evidence must correspond to the exact artifact source and runtime. | Bind supplemental bridge/fixture hashes, embedded revision and source fingerprint, kernel/decompiler version, OS/architecture, exact 124-case matrix and three literal cases. Reject missing, duplicate, failed or mismatched evidence. |

The supplemental SDK matrix consists of 47 memory cases, 72 control cases and five
rejection controls, plus three signed-literal emissions. The native bundle and strict
six-target promotion checker require that matrix in addition to the unchanged frozen
42-fixture Normal/Deep and legacy acceptance evidence. Synthetic checker fixtures only
test fail-closed validation; they are not native evidence.

Additional bounded risks are truncated detail history (medium: exact counts and explicit
overflow), accidental diagnostic influence (medium: isolated resolver and fixed
storage), and native solver scheduling sensitivity (medium: retain the Boolean proof
shape and qualify each native target). Core, SDK, corpus, emitted-C oracle,
installed-artifact and six-target results remain separate evidence boundaries.
Historical review artifacts retain their original source identities.

## Write anchors and literals

Native write-event matching uses the assignment expression's instruction EA. A lvalue's
EA can identify a separate address calculation, including GCC's LEA; that metadata
remains unchanged in the emitted frame. The supplemental constant-store fixture includes
a corrupted-assignment-EA rejection probe.

This write-anchor follow-up passes all 34 CTest suites and 37 runtime/checker unit
cases. Local licensed SDK probes pass the 124-case matrix on the compiled Mach-O ARM64
and GCC-produced ELF x86-64/ARM64 fixtures. Production integration captures cover both
memory fixtures in Normal/Deep across the three supplied x86-64 binaries and both ELF
fixtures (20 captures); their emitted-C value, store, ordered-read and fault-prefix
oracle passes 66560 UBSan checks. Native host execution remains a separate six-target
qualification boundary.

MSVC ARM64 can load large immediate masks from a literal pool that ctree has already
folded into constants. Such unrepresented native reads remain outside this adapter and
cause refusal; they are not exempted as readable image data. The supplemental fixture
constructs its mask constants with bounded 16-bit immediate steps so its positive shape
tests ordinary parameter reads and stores on every compiler. Its algebraic values and
expected stores remain unchanged. Fault injection locates the actual staged reads
independently of pure scalar prefixes. The original MSVC literal-pool refusal is
retained as diagnostic evidence, not relabeled as a successful native transformation.

Canonical Boolean literals `0` and `1` retain numeric ctree form when converted to
`bool`, allowing ordinary constant-branch cleanup and legacy caller-context fixtures to
retain their previous compact results. Three supplemental SDK cases prove and re-lift
Boolean conversions of `0`, `1`, and `2`, independently of the three signed-literal
cases. The six-target gate requires both sets. The unchanged legacy caller-context
capture checks also reject an impossible branch or redundant cast left behind.
