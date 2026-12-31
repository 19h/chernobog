[← Formulas of functions](README.md) · [Steps of a function](../../specifications/symbolic/steps.md)

# Steps of functions, compared with recordings

Does the translation of a machine instruction do what the processor did? This record
compares the [steps](../../specifications/symbolic/steps.md) of eight programs for x86-64
with recordings of them.

All 14,308 functions have a translation. 220,345 instructions were compared, in 40 million
executions, and none gave another result than the recorded one.

| | |
|---|---|
| Date | 2026-12-31 |
| Computer | Intel Core i9-13900KF, Linux 7.3 |
| Recorder | `rax-user --record NAME.rxt --record-with vectors`, recording format 0.1 |
| Check | [`tests/symbolic_acceptance.py`](../../../tests/symbolic_acceptance.py) ([how](../../development/testing.md#steps-of-functions-against-recordings)) |

## Programs

| Program | SHA-256 | What ran |
|---|---|---|
| `gzip` 1.14 | `0898a042070e39e4d6cb738f9b63269e270250d06938db182a5276dc1a81d4d2` | `-c -9` for a text of 400 lines |
| `bzip2` 1.0.8 | `fb3569a03ceaa8900455b2f21c51ef63df9fe2500aaba9761ae4332cc795243c` | `-c` for the same text |
| `sort` of GNU coreutils 9.10 | `7b055d8fd61cc3081f315b876c06ed12ea899897ea6f7d7bd5cda11db7a96620` | The same text |
| `gawk` 5.3.2 | `3047add48d332a38844f2fc330c78f4ebb2029dd94fb80d9150143549f9599b6` | A script with arrays, square roots and text, for the same text |
| `python3.14` | `6afce98b1e5ce89dc1c5dfca9672276a9486bc318855c7554cbe6da62d073e10` | `-I -S -B`, regular expressions and JSON |
| [`obfuscated.c`](../../../tests/fixtures/symbolic/obfuscated.c) | `a893de7d4f02b4e4d4e89f7f0eb092d9ff2503e682f90a37e64d1a3d11ff918b` | The four runs of `tests/symbolic_corpus.py`, and one with vectors |
| [`limits.c`](../../../tests/fixtures/symbolic/limits.c) | `2529c4d97880fb64f4fd022adfaee2b08fabba40d6c23f8633f349abd7f95477` | Each function once |
| [`symbolic_instructions.py`](../../../tests/symbolic_instructions.py) | `5a8f238048eb0d888a01e105aec7f7877fc4cb400ee29bc20d42dab6de27c3df` | 1,524 forms of instructions, each with numbers at the ends of their range |

The first five are files of the system. The recordings have only the code of the program
itself, and not that of its libraries. For `bzip2`, nearly all of the work is in a library.
`obfuscated.c` is linked with the C library, so its program has 1,118 functions. The corpus
is the 127 of them that the four runs called.

## Results

| Program | Functions | Instructions compared | Executions | Different | Exact | Some flags unknown | Another result unknown |
|---|---|---|---|---|---|---|---|
| `gzip` | 207 | 3,016 | 572,188 | 0 | 2,949 | 37 | 30 |
| `bzip2` | 127 | 765 | 1,376 | 0 | 763 | 2 | 0 |
| `sort` | 384 | 1,630 | 60,576 | 0 | 1,586 | 32 | 12 |
| `gawk` | 1,198 | 10,786 | 1,083,260 | 0 | 10,647 | 101 | 38 |
| `python3.14` | 9,732 | 155,956 | 37,917,933 | 0 | 153,527 | 2,376 | 53 |
| `obfuscated.c`, all functions | 1,118 | 6,034 | 38,670 | 0 | 5,920 | 87 | 27 |
| `obfuscated.c`, the corpus | 127 | 5,216 | 84,116 | 0 | 5,091 | 72 | 53 |
| `limits.c` | 16 | 38,860 | 38,860 | 0 | 27,578 | 11,282 | 0 |
| `symbolic_instructions.py` | 1,526 | 3,298 | 857,984 | 0 | 2,771 | 256 | 271 |

"Instructions compared" counts addresses. The registers and flags that a recording has are
compared, and the memory that the instruction wrote. "Exact" means that every result is
known. The recordings do not have `cs`, `ds`, `es`, `fs` and `ss`.

- **Unknown flags** are those that the processor leaves undefined, for example after `mul`,
  `div` and shifts, and those of comparisons of floating-point numbers.
- **Other unknown results** are those of floating point, `cpuid`, `xgetbv`, mask registers,
  the multiplication of polynomials, and operations on vectors that have only a name. The
  recordings of the corpus have no vectors, so there the memory that vectors are written to
  is unknown, too.

Every row was also done with each function in parts of 300 bytes, and with no microcode at
all, except that Python was only done whole. These runs have no difference either. Without
microcode, more results are unknown: 380 instead of 139 for `gawk`, and 1,021 instead of 527
for `symbolic_instructions.py`.

The run found the database and the pseudocode of the functions the same before and after.

### Functions that Hex-Rays refuses

| Function | Reason | Parts | Without microcode |
|---|---|---|---|
| `large` of `limits.c` | 158 KB of code | 4 | 0 |
| `deep` of `limits.c` | The stack frame is too big | 1 | 1 |
| `_PyEval_EvalFrameDefault` of `python3.14` | 79 KB of code | 54 | 0 |
| `sub_4FF900` of `python3.14` | The stack frame is too big | 3 | 1 |

### Instructions without a translation

Only `fnstcw` and `fldcw`, 15 of them in all programs, are a `call` with their name.

### Time

Half of the functions of `python3.14` need less than 0.69 ms in the thread of IDA, with the
generation of the microcode. The longest one needs 357 ms. The longest one of all programs is
`large` with 1.5 s.

## What the comparison found

The translation had mistakes at first, and the microcode is not exact for some instructions.

- `python3.14`: The carry of `sbb rdx, -1` was lost, and so were the flags of `lock and`,
  `lock xadd` and `cmpxchg`. 27 instructions were different.
- `symbolic_instructions.py`: 101 forms were different, among them all that the
  [list in the specification](../../specifications/symbolic/steps.md#where-the-microcode-is-not-exact)
  names. All of them have a rule of their own now.
- The same program ran on the processor and in the recorder. 196 of the 1,524 forms were
  different. In 192 of them, only flags that the processor leaves undefined are. The other
  four are `shldw` and `shrdw` by CL, for distances above 16 bits, whose result is undefined.

## Conclusion

Microcode is a sound base for formulas, together with the rules for the instructions that it
leaves out or does not translate exactly. Only a comparison with recordings showed which
ones these are, so a new version of Hex-Rays needs a new one.

Not tested here:

- Other architectures, and 32-bit code.
- Tables of jumps in the form that the microcode of IDA 9.3 has for them.
- Results that the recorder does not have: mask registers, `zmm`, x87 and MXCSR.
