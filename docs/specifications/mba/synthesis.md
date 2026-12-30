[← MBA](README.md) · [CoBRA](cobra.md) · [Address values](address-values.md)

# Synthesis

The engine behind `CHERNOBOG_MBA_SMT`, on by default. It translates an expression to
bit-vectors, looks for a cheaper expression with the same value, and lets the solver Z3
decide. It works on microcode, and after decompilation on the pseudocode.

| Part | Changes |
|---|---|
| [Expressions in microcode](#expressions-in-microcode) | The value of one instruction |
| [Slices in generated microcode](#slices-in-generated-microcode) | Two forms that later stages take apart |
| [Expressions and calls in pseudocode](#expressions-and-calls-in-pseudocode) | Expressions, calls of small functions, conditions with one outcome |
| [Ordered memory reads](#ordered-memory-reads) | The body of a function without branches |
| [Loops with a constant course](#loops-with-a-constant-course) | Loops and switches whose path does not depend on data |

`CHERNOBOG_MBA_SMT=0` turns off all five.

## Proof

Every change passes two proofs. Each asks the solver for an input that makes the
original and the replacement different, and only the answer "there is none" is accepted:

1. **Candidate.** The proposed expression, before anything is built.
2. **Emitted code.** The microcode or pseudocode that was built from it, translated back
   from the start. This covers widths, casts and operands.

A counterexample, no answer, or no time left means no change. Before the swap, chernobog
checks again that the instruction and its surroundings are the ones that were proved,
that destination, address and properties are the same, and that the user has not
cancelled.

The replacement must also be cheaper. An operation costs 1 and a division by a constant
8. A constant or a variable costs nothing, and so does a cast in pseudocode, where a
call costs 4. The cost is a measure of length, not of speed. In microcode, a form with
the same cost is not installed. In pseudocode, a tie is decided by readability.

**Assumed:** Z3 answers correctly. The model of the operations agrees with Hex-Rays.
Memory changes only through the instructions of the function: no other thread, device or
exception handler writes to it.

## The model

| | |
|---|---|
| Widths | 1 to 8 bytes |
| Operations | `add`, `sub`, `mul`, `and`, `or`, `xor`, `bnot`, `neg`, `shl`, `shr`, `sar`, `xdu`, `xds`, `low`, `high`, `udiv` by a constant that is not zero, `setz`, `setnz`, `setb`, `setl` |
| Not in the model | Floating point, vectors, signed division, remainders, division by a variable |
| Size | 512 visited operations, 64 levels |

An instruction outside the model is not an error. Its result becomes unknown, and an
unknown value has no relation to any other.

## Search

For each expression, from the most expensive to the cheapest:

1. Is it a constant? One solver model proposes the value, and a proof decides.
2. Fixed identities: terms that cancel, common factors, masks that change nothing, a
   comparison or a quotient that depends on a few bits only. Each use is proved.
3. The [generator](cobra.md): CoBRA, or the Legacy search.

Sampled values only filter candidates. They never justify one.

## Expressions in microcode

### Admission

- The function has no parameter with a `volatile` type, also behind pointers and arrays.
- An expression that is nested in one instruction, also in a call argument, is analyzed
  on its own. It costs at least 2, and it reads no memory. Registers, stack variables,
  locals and [addresses](address-values.md) in it are independent unknowns.
- Only the first 256 microcode instructions of a function are visited this way, nested
  ones included and in the order of the blocks. In a longer function, later expressions
  are left to the catalog and to the
  [pseudocode part](#expressions-and-calls-in-pseudocode), which tries up to 128
  expressions.
- For relations between instructions, the function has at most 64 blocks, 256
  instructions and 64 storage locations. It has no computed jump (`ijmp`).
- Memory reads and writes are followed only with the segment selectors of flat 64-bit
  code. `FS`, `GS` and 32-bit selectors make all memory unknown, and so does a call.
- Only a register that is assigned a computed value is rewritten. Loads and stores stay.

When every block has exactly one successor and all are on one path, the function is
executed as one sequence. In all other functions a block starts with unknown values and
with the relations that were proved for its entry.

### Loops

Relations at a block entry are guessed from conditions, assignments and stores:
polynomials of degree 2 or less over up to four values, known bits, zero, equality, and
squares. There are at most 256 guesses. A relation is kept only when it holds at the
function entry and across every edge, together with the others. If the time ends during
this step, all of them are dropped.

`mba_smt_quadratic` in `tests/vmp_native/mba_smt.c` keeps `t == x * x` through a loop
with an unknown number of rounds:

```c
uint8_t t = (uint8_t)(x * x);
while (count-- != 0)
{
    t = (uint8_t)(t + 2U * x + 1U);
    x = (uint8_t)(x + 1U);
}
return (uint8_t)(t - x * x);
```

| Run | Last line of the pseudocode |
|---|---|
| `CHERNOBOG_DISABLE=1` | `return i - v6 * v6;` |
| Default | `return i - v6 * v6;` The time of Normal was not enough |
| Deep | `return 0;` |

For these runs the function had a declared result of one byte. Without it, nothing
changes in either profile: the pseudocode then returns 64 bits, and only the low byte is
zero.

### Stages

A function with a loop is also analyzed at `MMAT_CALLS`, for constants only. If the
operands of a packed helper are still spilled to the stack at `MMAT_LOCOPT`, the
analysis waits for `MMAT_GLBOPT1`.

### Packed helpers

On little-endian targets, the low 64 bits of `_mm_add_epi64`, `_mm_sub_epi64`,
`_mm_and_si128`, `_mm_or_si128` and `_mm_xor_si128` count as the 64-bit operation, if
both inputs are 64-bit values extended with zeros:

| Run | `packed_difference` |
|---|---|
| Off | `return _mm_sub_epi64((__m128i)(unsigned __int64)(-173 * ~a1), (__m128i)(unsigned __int64)(173 * a1)).m128i_u64[0];` |
| On | `return 173;` |

## Slices in generated microcode

Before the first optimization, on x86-64 only, two forms are recognized that later
stages split into pieces.

| Form | Becomes |
|---|---|
| A 64-bit value that is spread into words with `PSRL` and masks, packed again with `PACKUSWB`, inverted and combined with a word | `~x ^ word` |
| `((byte * a + b) * c) >> 32` | `(byte + 1) % divisor` |

```c
// off
return (5 * (unsigned __int64)(858993460 * (unsigned int)*a1 + 858993460)) >> 32;
// on
return ((unsigned __int64)*a1 + 1) % 5;
```

- `CHERNOBOG_IDA_EARLY_HEXRAYS` and `CHERNOBOG_IDA_EARLY_CONSTANTS` are on, and the
  function is within `CHERNOBOG_IDA_EARLY_MAX_BLOCKS` and `…_MAX_INSNS`. See
  [native options](../../reference/options/native.md).
- At most 1024 blocks and 32768 instructions, and 12 attempts for one function. The
  definitions are in the same block, at most 384 instructions back.
- The mask of the first form is 16 bytes in one read-only segment.
- For the second form, all 256 byte values must agree with a divisor. That is only the
  guess, and the solver then proves it.

Only the stored value or the shift changes. Reads, stores and the other instructions
stay, and Hex-Rays removes what is no longer used.

The register with the input must still hold it where the new expression goes. In
`tests/mba_generated_fixture.c`, `changed_byte` computes the same remainder but
overwrites that register, and stays as it is. So do the variants with another mask, a
writable mask or one changed shift.

## Expressions and calls in pseudocode

This part runs on a private copy of the decompiled function. See
[where it runs](README.md#order).

### Values and conditions

Assignments to private scalar locals are followed, and so are the conditions of `if`,
up to 16 at a time. Where two branches meet, only what holds on both remains. A label,
`goto`, a loop, or a write whose order is unclear drops everything that was known.

A local is private when it is an integer of 1, 2, 4 or 8 bytes, its address is not
taken, and it is not `volatile`, shared or overlapped. Enumerations are left alone.

An `if` with a condition that is proved constant loses its other branch, unless that
branch contains a label.

A general search starts only for an expression with a followed value or a call, or for
one that mixes arithmetic and bitwise operations and costs at least 4.

### Calls

A call can be replaced by the value of the function. All of these must hold:

- The function has at most 4096 bytes, is not a library function or a thunk, and has a
  fixed list of integer parameters, an integer result and a standard calling convention.
- Its pseudocode is only assignments to private locals and one `return`. No branch,
  loop, store, memory read, global or call with effects.
- Number and width of the arguments agree with its prototype.
- At most 16 functions and three levels of calls for one caller.

```c
return opaque_predicate_1(-559038737, -889275714);   // off
return 3uLL;                                         // on
```

The function itself keeps its general form. `mba_transform_2(a1, a1)`, which computes an
`xor`, becomes `0u`. A function that reads memory or changes a global stays a call.

When the analysis of a callee improves its guessed prototype, the caller is decompiled
once more. A prototype that the user has set is never changed.

## Ordered memory reads

A rule or a proof on `*p` cannot assume that two reads return the same value.
This part gives each read a local of its own, in the order of the native instructions,
and then simplifies the value.

```c
return (unsigned int)(a1[2] + *a1 + a1[1] + a1[1] - a1[2] - *a1 + 51);   // off
```

```c
mba_load0 = a1[2];                                                       // on
mba_load1 = *a1;
mba_load2 = a1[1];
mba_load3 = a1[1];
mba_load4 = a1[2];
mba_load5 = *a1;
return 2u * (unsigned int)mba_load2 + 51u;
```

No read disappears, also when its value is not needed. The values may be combined
because memory changes only through the stores of the function. Two pointers may
overlap: a store through one of them is taken into account for the other.

- The body has at most 64 assignments and one `return`. No branch, loop, label or call.
- Every local is a private scalar, and there are fewer than 64.
- Reads and writes use a pointer variable that does not change, with a constant offset.
  Nothing is `volatile`.
- The function has no tail chunks and at most 16384 bytes. Each instruction that touches
  memory is a plain move or a simple arithmetic instruction, and the native reads and
  writes agree one by one with the pseudocode.
- The total cost falls.

## Loops with a constant course

A loop or `switch` whose path does not depend on unknown data is followed step by step
and replaced by the statements that it runs.

```c
for ( i = 0; i < 3; ++i )        // off
  a1 = i + 33 * a1;
return a1;
```

```c
i = 0;                           // on
a1 = 0u + 33 * a1;
++i;
a1 = 1u + 33 * a1;
++i;
a1 = 2u + 33 * a1;
++i;
return a1;
```

- Every loop condition and every `switch` value is proved constant at that point. One
  that is not leaves the whole function as it is. `while ( n-- )` stays.
- An `if` on unknown data is kept, and both ways are followed, up to 16 times.
- No label, `goto`, assembly or `try`, at most 64 locals, and no tail chunks. The
  function has at most 16384 bytes. A `switch` compares at least 32 bits and has at most
  256 cases.
- At most 256 steps and 128 proofs. The new body has at most twice the size of the old
  one plus 64 nodes, and never more than 4096.
- It contains no loop or `switch` any more.

This is also a second chance for [flattened](../hikari/flattening.md) functions that the
microcode passes did not restore.

## Time

The budget of one decompilation is in the [overview](README.md#time). Within it:

| | Normal | Deep |
|---|---:|---:|
| One solver query in microcode | 250 ms | 2 s |
| One expression in pseudocode, CoBRA | 500 ms | 1 s |
| One expression in pseudocode, Legacy | 750 ms, with constant masks 250 ms | 1 s |
| One value with memory reads | 500 ms | 1 s |
| All loops of the function | 250 ms | 1 s |

Work of the solver is limited as well, so a slow machine gets a smaller result, not a
different one. The time for decompiling callees is not counted. These limits are checked
between steps. A step that is running is not interrupted at the exact moment.

## Statistics

`chernobog_mba_smt_stats(ea)` describes the last decompilation of a function.

| Field | Meaning |
|---|---|
| `candidates`, `verified`, `disproved`, `unknown` | Proposals and the answers of the solver |
| `applied` | Changes that were installed |
| `unsupported` | Expressions outside the model |
| `exhausted` | Attempts that ran out of time |
| `invariants`, `invariants_rejected` | Relations at loop entries |
| `algebraic` | The [generator](cobra.md) |
| `regions.events` | The first 32 steps with `phase`, `stage`, `outcome`, `source_ea` and maturity. `regions.counts` is complete |

`phase` is `core`, `microcode`, `calls` (expressions and calls in pseudocode), `memory`,
`control` or `catalog`. The numbers count attempts. One expression can appear several
times.

## Source and tests

- Model, proofs and search: `src/deobf/analysis/mba_smt.cpp`, `mba_smt_semantics.cpp`,
  `mba_smt_synthesis.cpp`, `mba_smt_algebra.cpp`, `mba_smt_invariants.cpp`,
  `mba_smt_masks.cpp`, `mba_smt_context.cpp`
- Microcode: `src/deobf/handlers/mba_smt.cpp` (`simplify`), `mba_smt_microcode.hpp`,
  `mba_smt_packed.hpp`, `mba_smt_emission.cpp`, `mba_smt_generated.cpp`
- Pseudocode: `src/deobf/handlers/mba_smt_calls.cpp` (`simplify_calls`),
  `mba_smt_ctree.cpp`, `mba_smt_scalar.cpp`, `mba_smt_memory.cpp`
  (`simplify_memory_values`), `mba_smt_control.cpp` (`simplify_bounded_control_flow`)
- Order and budgets: `src/deobf/deobf_main.cpp` (`run_semantic_mba`)
- CTest: `chernobog.mba_smt`, `chernobog.mba_smt_context`, `chernobog.mba_generated`,
  `chernobog.mba_d810_runtime_fixture`
- Probes: `tests/ida_mba_smt_probe.py`, `tests/ida_mba_nested_probe.py`,
  `tests/ida_mba_calls_probe.py`, `tests/ida_mba_masks_probe.py`,
  `tests/ida_mba_flag_store_probe.py`, `tests/ida_mba_generated_probe.py`,
  `tests/ida_mba_packed_words_probe.py`, `tests/ida_mba_d810_sdk_probe.py`
- Records: [semantic synthesis](../../records/mba/MBA_SMT.md),
  [memory and control flow](../../records/mba/MBA_D810.md),
  [receipt](../../records/mba/MBA_SMT_VALIDATION.json)
