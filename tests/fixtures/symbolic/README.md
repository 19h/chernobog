[← Tests](../../../docs/development/testing.md)

# Programs with functions of known meaning

Small programs for checks of formulas that describe a whole function. The comment above each
function says what it calculates, and the head of each file has the command that builds it.

| Source | Functions |
|---|---|
| `obfuscated.c` | `mixed`: a condition that is always true, a path for one value out of 2^32, one for two values, and a setting in memory. `digest`: a loop over a buffer. `flat`: a flattened `if` |
| `limits.c` | `large`: more code than Hex-Rays accepts. `deep`: a larger frame than it accepts |
| `samples.c` | 23 functions for what a model has to show: a setting that is always zero in the recordings, a result for one input of 2^64, a condition that never holds, loops in loops, recursion, functions that never return, and values from the processor and the system |
| `x87.c` | 8 functions with numbers of 80 bits, the status word of x87, and a result in ST(0), which no recording has |
| `inputs.c` | 4 functions: one with parameters on the stack, and two that read a setting before or after another function changes it |

[`tests/symbolic_corpus.py`](../../symbolic_corpus.py) builds and records `obfuscated.c`:

```sh
python3 tests/symbolic_corpus.py --rax DIRECTORY --tool chernobog-trace --output DIRECTORY
```

It also lists the functions that the recorded programs called, those of the C library
included. Their number depends on the version of the library.

`pair/` has the [steps](../../../docs/specifications/symbolic/steps.md) of the functions of
[`pair.c`](../trace/pair.c), as `tests/ida_symbolic_code.py` writes them. The program has the
SHA-256 of the recordings `pair-a.rxt`, `pair-b.rxt` and `pair-part.rxt`.
`chernobog.symbolic_translation` compares the steps of each instruction with the first two.
`chernobog.symbolic_functions` follows every recorded call from its start to its end, also
in `pair-part.rxt`, which lacks some of the functions.

`pair/` also has recordings of the run of `pair-a.rxt` with other contents. The option
`--record-profile` gave `coverage.rxt`, `instructions.rxt` and `full.rxt`, and
`--record-without memory` gave `lean.rxt`. `x87/` has the steps of `x87.c`, and two
recordings. `chernobog.symbolic_profiles` uses all of them.

`samples/` has the same for `samples.c`, without optimization in `o0` and with it in `o2`, and
two recordings of each program. `chernobog.symbolic_samples` proves that the models of the
functions are what the source says. This is how the programs and recordings were made, in
`/tmp/fixture` with clang 23:

```sh
clang --target=x86_64-linux-gnu -O0 -ffreestanding -fno-stack-protector -fno-vectorize \
  -fno-slp-vectorize -nostdlib -static -fuse-ld=lld -Wl,--build-id=sha1 -o samples-o0 samples.c
env -i rax-user --record o0-a.rxt ./samples-o0 word
env -i rax-user --record o0-b.rxt ./samples-o0 another text
```

`obfuscated/` has the steps of the three functions of `obfuscated.c`, from the program that
`tests/symbolic_corpus.py` builds. `inputs/` has those of `inputs.c`, and a recording.

`obfuscated.txt`, `inputs.txt`, `samples/o0.txt` and `samples/o2.txt` have the
[text](../../../docs/specifications/symbolic/text.md) of each function, and `fixed.txt` that
of some functions with
[values for inputs](../../../docs/specifications/symbolic/text.md#values-of-inputs).
`formulas.txt` has four of them as
[formulas for solvers](../../../docs/specifications/symbolic/formulas.md): a loop, a
value in memory, calls, and a table in a program that can be anywhere. Each one ends
with a question.
Somebody has read them next to the source. `chernobog.symbolic_expected` compares them with
the texts of now, and writes those into a directory when it gets one:

```sh
chernobog_symbolic_expected_tests tests/fixtures/symbolic DIRECTORY
```

`mistakes.json` has small changes of `src/symbolic`, and the tests that have to fail with
them. [`tests/symbolic_mistakes.py`](../../symbolic_mistakes.py) tries each one.
