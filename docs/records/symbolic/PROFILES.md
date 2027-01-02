[← Formulas of functions](README.md) · [Comparison with recorded calls](../../specifications/symbolic/models.md#comparison-with-recorded-calls)

# Recordings that lack something, and x87

Does a formula, or a label, depend on what a recording has? And what about x87, whose registers
no recording has? This record compares one run of a program with five contents, and every
instruction of x87 with the processor and a recording.

No comparison fails because something is missing. The steps of 1,644 forms of instructions
agree with the recording in 902,492 executions, and their functions in 2,130,233 values. Before
this, x87 had mistakes, which these comparisons found.

| | |
|---|---|
| Date | 2027-01-02 |
| Computer | Intel Core i9-13900KF, Linux 7.3 |
| Recorder | `rax-user`, recording format 0.1 |
| Programs | [`pair.c`](../../../tests/fixtures/trace/pair.c), [`x87.c`](../../../tests/fixtures/symbolic/x87.c), [`symbolic_instructions.py`](../../../tests/symbolic_instructions.py) |
| Repeat | `chernobog.symbolic_profiles` for the first two, [every kind of instruction](../../development/testing.md#every-kind-of-instruction) for the last |

## One run with other contents

The eight functions of `pair.c` with the same arguments. "Ways" are the counted ways between
blocks, each with its first event.

| Recorded with | Size | Calls followed | Ways | Labels |
|---|---|---|---|---|
| The standard profile | 3,363 bytes | 26 | | |
| `--record-profile full` | 4,738 bytes | 26, and the vectors are equal, too | The same | The same |
| `--record-without memory` | 3,093 bytes | "the recording has no memory accesses" | The same | The same, as far as they come from counting |
| `--record-profile instructions` | 2,331 bytes | "the recording has no registers" | The same | The same, as far as they come from counting |
| `--record-profile coverage` | 1,878 bytes | "the recording has no registers" | The same | The same, as far as they come from counting |

The model of a function is made before anybody looks at a recording.

## A program with x87

All nine calls of the eight functions of `x87.c` are followed. What comes from registers that
the recording lacks is named, and everything else is equal:

| Function | Not compared |
|---|---|
| `average`, `keep_half` | The ten bytes of a `long double` in memory |
| `order` | The result, because it has other bits of the status word of x87 |
| `is_larger` | The result. The standard profile lacks the vectors, and with `full`, the addition has only a name |
| `half`, `reset`, `run`, `_start` | Nothing |

## Every x87 instruction

117 of the 1,644 forms use x87. The same forms ran on the processor and in the recorder. 210 of
all forms have another result there: in flags that the processor leaves undefined, in the last
digits of `fptan`, and in the addresses and unused bytes that `fnstenv` stores.

| | Before | Now |
|---|---|---|
| Instructions compared | 3,887 | 3,887 |
| Different | 96 | 0 |
| Instructions with something unknown | 721 | 687 |
| Functions that contradict a recorded call | 76 | 0 |
| Equal values of the functions | 2,082,375 | 2,130,233 |

These mistakes are corrected:

- A `long double` had 16 bytes in memory, so a store also changed the six bytes behind it.
- `fnstenv` and `fnsave` stored one byte.
- `fnstsw` after a comparison did not have C0, C2 and C3.
- The status word stayed the same after `fninit`, `fnclex`, `fxam`, `fldcw`, `fldenv` and
  `frstor`.
- The registers stayed the same after `fincstp`, `fdecstp` and `fxtract`. No recording can show
  this one.
- `shld` and `shrd` of 16 bits by more than 16 had flags that fit the result. The processor
  leaves both undefined, and they do not fit each other.
- An instruction that Hex-Rays has twice, inside of a block and alone in another one, seemed to
  run without a way to it. The recording of `_start` in `x87.c` shows this.

## Other programs

The comparison of [VIEWS](VIEWS.md#every-function-of-a-program) with the new steps:

| Program | Instructions compared | Calls followed | Equal values | Different |
|---|---|---|---|---|
| `obfuscated.c`, the corpus | 5,233 | 1,053 | 298,776 | 0 |
| `samples.c`, `-O0` | 660 | 85 | 31,544 | 0 |
| `samples.c`, `-O2` | 572 | 64 | 15,333 | 0 |
| `pair.c` | 131 | 51 | 7,700 | 0 |
| `gzip` | 3,016 | 149 | 264,870 | 0 |
| `bzip2` | 765 | 110 | 16,854 | 0 |
| `sort` | 1,630 | 307 | 78,569 | 0 |
| `libbz2` | 8,857 | 168 | 620,183 | 0 |
| C library | 4,884 | 778 | 151,695 | 0 |

## Mistakes on purpose

28 of the [mistakes](../../development/testing.md#mistakes-on-purpose) are about all this. The
tests notice each of them. One was missed first: an instruction without a model left the status
word of x87 alone.

## Not shown

- The registers of x87 are compared only where they get into memory or other registers.
- The rounding mode is not in the steps. Two equal operations have the same result, also when
  it changed in between.
- A function that returns a number in ST(0) without a type in the database has no result there
  in its text.
