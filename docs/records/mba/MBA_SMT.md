[← MBA records](README.md)

# Semantic MBA synthesis: fixtures and validation

This record holds the fixtures, the checks and the assumption register of the semantic
MBA pass. The current contract is in [synthesis](../../specifications/mba/synthesis.md),
and the generators are in [CoBRA and Legacy](../../specifications/mba/cobra.md).

## Symbolic expressions

`x`, `y`, and `z` denote unconstrained input values; byte results are truncated to
8 bits.

| Fixture | Equivalent result |
|---|---|
| `mba_transform_2` | `(uint8_t)(x ^ y)` |
| `mba_transform_1` | `(uint8_t)~(y ^ (x & (y ^ z)))` |
| `opaque_predicate_2` | `(0x5A75D737u * ((x ^ 0xC6C0AACCu) & (y ^ 0x5E909F27u))) \| 0x55588C79u` |
| `opaque_predicate_1` | `2 + ((difference & 0x50000000u) == 0x50000000u)` |

For the last row, `difference` is the 32-bit value
`((y ^ 0x3FA3EB91u) | (x ^ 0x29D81B96u)) - 0x1F206DEDu`. Only bits 30 and 28 affect its
quotient. Both opaque examples are nonzero but value-dependent; replacing either
complete result with a single constant would be incorrect. In particular,
`opaque_predicate_1` returns 2 for `(0xE3A1F254, 0x3FA3EB91)` and 3 for
`(0x36F8767A, 0x3FA3EB91)`. `opaque_predicate_2` returns `0x55588C79` for
`(0xC6C0AACC, 0x5E909F27)` and `0xFFFFFFFF` for `(0xC5E2DBB5, 0x5DB2EE5E)`.

## Nested expressions

The fixtures in `tests/vmp_native/mba_nested.c` model 32-bit wrapping arithmetic
followed by a zero extension to the 64-bit return value:

| Fixture | Equivalent 32-bit result before zero extension |
|---|---|
| `mba_nested_1` | `2*z - x` |
| `mba_nested_2` | `2*x + y` |
| `mba_nested_3` | `x + y - z` |
| `mba_nested_combined` | `2*(x+y) + z` |
| `mba_nested_solve` | `2*(2*(x+y) + z)` |
| `mba_nested_caller` | `2*(2*(x+y) + z)` |

These are bit-vector equalities, including overflow; they do not assume C signed
overflow is defined. The standalone core regressions require compact results at 8, 16,
32 and 64 bits and reject a nested nonlinear sampling collision. The IDA probe
`tests/ida_mba_nested_probe.py` requires both normal and deep pseudocode to remove the
bitwise encoding and the pure helper call.

`tests/verify_mba_nested.py CAPTURE --output-dir OUTPUT` compiles both captured profiles
and checks 607,986 full-return comparisons per profile against an unsigned arithmetic
oracle, including all combinations of 11 boundary values and 100,000 deterministic input
triples. This tests generated C promotions and return conversions separately from the
solver's expression model.

## Calls and caller context

| Caller expression | Proved result |
|---|---|
| `mba_transform_1(77, 169, 86)` | `27` |
| `mba_transform_2(19, 19)` | `0` |
| `opaque_predicate_1(0xDEADBEEF, 0xCAFEBABE)` | `3` |
| `opaque_predicate_2(0x12345678, 0x9ABCDEF0)` | `0x75FAAFFD` |
| `opaque_predicate_1(x, y) == 0x9E432F2E` | `false` |
| `opaque_predicate_2(x, y) != 0` | `true` |

`tests/ida_mba_calls_probe.py` checks caller constants, symbolic replacements, return
ranges across calls, both branch edges, joins, overwritten values, conversion order, and
retained varying/impure/memory calls. `tests/mba_smt_context_tests.cpp` independently
checks value versioning, guarded proof queries, contradictory paths, merge behavior,
query compaction and limits.

`tests/verify_mba_context_capture.py` compiles the captured normal/deep pseudocode and
compares its return values, observer effects, and pointer updates with the original
native functions over all byte pairs, boundary values, and deterministic 32-bit inputs.
It tests the emitted C, not a separately reconstructed replacement.
`CHERNOBOG_MBA_CALL_VIEWS=1` exercises actual pseudocode views instead of the text APIs;
that probe navigates forward and backward through its function list.
`CHERNOBOG_MBA_CALL_PROBE=foo` checks `main` and `block_decrypt_strings` in a supplied
binary.

## Masks and field updates

With `low = input & 1` and `high = (input & 0x11) == 0x11`, the expression
`(high << 6) | (((flags & 0xFFFFFFF7u) ^ (8u * (input & 1))) & 0xFFFFFFBFu)` becomes
`(flags & 0xFFFFFFB7u) | (low << 3) | (high << 6)`. Only bits 3 and 6 change. If an
insertion can overlap a retained bit, its XOR semantics remain necessary.

The native mask fixtures test both cases, preserve conditional stores and observer
calls, and check destinations aliased by an observer as well as volatile destinations.
Captured normal and deep pseudocode is compiled by `tests/verify_mba_masks.py` and
checked against a separate oracle. `tests/ida_mba_flag_store_probe.py` captures an
extracted function's baseline, normal and deep field store. Run it through the isolated
smoke runner with `--allow-database`; the runner copies the supplied IDB and verifies
the original input hash, while the probe checks that the function's native instruction
bytes remain unchanged.

## Core and native controls

`chernobog.mba_smt` tests scalar byte widths, CFG joins and guards, quadratic induction
and invalid bases/backedges, symbolic aliases, partial writes, byte order, cancellation,
exhaustion and solver UNKNOWN. The native control in `tests/vmp_native/mba_smt.c` checks
arithmetic, arbitrary loop counts and equal/distinct pointer cases, including the
two-bit quotient identity. Threshold tests cover both comparison directions, both
fixed-bit outcomes, exact boundaries, and 8-, 16-, 32- and 64-bit operands.

`tests/ida_mba_smt_probe.py` exercises the installed plugin, both profiles and
restoration in a fresh fixture database. Native control execution alone does not prove
that the plugin rewrote these functions. `CHERNOBOG_MBA_PROBE_FUNCTIONS` accepts a
comma-separated subset of the fixture names.

## Generated and packed forms

`chernobog.mba_generated` tests saturation, lane ordering, altered masks, moduli,
cancellation and staleness. The following ELF fixture runs the native oracle and
compares the generated stores, reads and indices with the pass off and on:

```sh
work=$(mktemp -d)
gcc -O0 -msse2 tests/mba_generated_fixture.c -o "$work/generated"
"$work/generated"
for backend in cobra legacy; do
    python3 -I tests/run_ida_smoke.py "$work/generated" tests/ida_mba_generated_probe.py \
        --ida "$(command -v idat)" --plugin "$PLUGIN" --output-dir "$work/$backend" \
        --set CHERNOBOG_IDA_GENERATED_GOTOS=0 --set CHERNOBOG_MBA_BACKEND="$backend"
done
```

Packed addition, standalone packed subtraction and two-register returns on x86-64 Linux:

```sh
work=$(mktemp -d)
gcc -O0 -fno-omit-frame-pointer -fstack-protector-strong -msse2 \
    tests/mba_packed_words_fixture.c -o "$work/packed"
"$work/packed"
for backend in cobra legacy; do
    python3 -I tests/run_ida_smoke.py "$work/packed" tests/ida_mba_packed_words_probe.py \
        --ida "$(command -v idat)" --plugin "$PLUGIN" \
        --set CHERNOBOG_MBA_BACKEND="$backend" --output-dir "$work/$backend"
done
```

The native loop checks 4,096 inputs. The IDA probe checks both profiles, compares
against the disabled pass, and rejects return widening after a partial register write or
an explicit scalar declaration. It then marks the helper outlined in the disposable
database and checks a single call, a call inside a loop, and a separate example with a
pointer spill read in a later block.

## Assumption register

| ID | Assumption / dependent results | Falsification probe |
|---|---|---|
| A1 | SDK scalar semantics match the adapter; all rewrites depend on this. | Differential widths, conversions, overlapping registers and shift boundaries. |
| A2 | Memory is ordinary sequential, normal-completion memory. | Preserve accesses; invalidate barriers/calls and reject unresolved selectors and volatile properties. |
| A3 | Completed Z3 results are correct; SMT admission depends on this. | Replay bounded queries, inspect SAT witnesses, force UNKNOWN and resource exhaustion. |
| A4 | The bounded search finds useful reductions. Coverage remains corpus-specific. | Compare catalog-only and semantic modes, report unsupported and exhausted populations. |
| A5 | Admitted callee ctrees completely represent their scalar effects and ABI. Caller specialization depends on this. | Reject unsupported statements and width mismatches; test volatile writes, pointer reads, escaped locals, loops and narrow results. |
| A6 | A caller fact refers to the correct immutable value version and every incoming path. Contextual rewrites depend on this. | Test overwrites, equal and unequal joins, false edges, contradictory guards, labels, and loop barriers; retranslate every emitted expression against the same snapshot. |
| A7 | The supplied nested examples use 32-bit wrapping arithmetic and zero-extend their final result to 64 bits. The example reductions depend on this interpretation. | Compile unsigned fixtures, inspect captured return conversions, and compare complete 64-bit results at overflow boundaries; a different width or sign extension in the original binary would invalidate this interpretation. |
| A8 | The flag-store example uses a 32-bit field and the shown definitions of its two Boolean flags. Its compact displayed form depends on A1, A3, A6 and this interpretation. | Prove the masked identity at every scalar byte width; test all byte inputs, retained-bit overlap, boundary words, observer aliases and volatile destinations; compile captured ARM64 and x86-64 pseudocode. |
| A9 | Removing a signed cast from a field shift requires a nonnegative operand and a result representable in the promoted signed type. Readable field emission depends on this bound. | Test all flag-byte inputs, negative signed bytes, full-width boundary patterns, and two-bit fields shifted into the sign bit; compile and execute captured normal/deep pseudocode with undefined-behavior sanitization. |
| A10 | The legacy fallback stays tied to the same source/context and is rejected on cancellation. The CoBRA integration preserves only its deadline exception. | Exhaust search after both fallback proofs complete, then independently cancel or change its source/frame; only the unchanged, uncancelled legacy fallback may commit after expiry. |
| A11 | The final eligibility check and swap run serially on the owning IDA thread. Cooperative commit semantics depend on this ownership. | Inject reentrant and same-generation edits before the check, then cancellation on each side of the final poll; reject stale receipts without claiming atomic cancellation. |

Bounded findings:

- **High:** incomplete effects or predecessors can manufacture proofs and must
  invalidate facts.
- **Medium:** nonlinear/array queries may exhaust the budget without a rewrite.
- **Low:** sample collisions can reduce search coverage but cannot authorize an unproved
  replacement.
- **High,** for field presentation: dropping an unsigned conversion can introduce C
  signed-shift undefined behavior even when bitvector equality holds. The range check
  and compiled sanitizer probes cover that distinction.
- **Medium:** a proof timeout can leave an expression unchanged. Structural emission
  shares the existing budget and never bypasses proof admission.
- **Medium:** rewriting arbitrary multiplication as shifts before synthesis can obscure
  algebraic MBA identities. Presentation converts multiplication only inside recognized
  field updates, and the nested-MBA regression checks both profiles.
- **High,** for the CoBRA integration: phase partitioning alone does not reserve
  candidate-versus-proof time, and a successful proof of the right-hand side alone does
  not establish destination identity. The explicit site split and the structural frame
  gate enforce those separate boundaries.
- **Medium:** compatibility and reduction coverage outside the qualified IDA 9.4 targets
  and the frozen corpus remain unknown. The 42 frozen promotion fixtures and the
  six-target native matrix passed as recorded in
  [CoBRA validation](MBA_COBRA_VALIDATION.md). Other runtime versions require separate
  qualification.

## Receipt and references

The source-hashed [validation receipt](MBA_SMT_VALIDATION.json) records the native
control comparisons, complete CTest result, and actual IDA normal/deep/normal captures.
It describes the recorded artifact, including remaining unsupported cases; it is not an
assertion about every protected binary.

Primary references: [SMT-LIB bitvectors](https://smt-lib.org/theories-FixedSizeBitVectors.shtml),
[functional arrays](https://smt-lib.org/theories-ArraysEx.shtml), and
[counterexample-guided synthesis](https://people.csail.mit.edu/asolar/SynthesisCourse2020/Lecture10.htm).
