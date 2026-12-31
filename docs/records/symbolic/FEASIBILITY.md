[← Formulas of functions](README.md) · [Limitations](LIMITATIONS.md)

# Formulas from recorded calls: an experiment

Can recorded calls of a function be turned into a formula for every input, short enough to
read? This record has the answers of an experiment before anything was built, and the
limits that it ran into. [Limitations](LIMITATIONS.md) numbers them.

| | |
|---|---|
| Date | 2026-12-31 |
| `chernobog-trace` | commit `bf58d5c`, recording format 0.1 |
| Program | [`obfuscated.c`](../../../tests/fixtures/symbolic/obfuscated.c), GCC 15.3.0, glibc 2.44, `-O0 -static -no-pie -fno-stack-protector -fcf-protection=none` |
| SHA-256 of the program | `4b57d4d85d7f240081c3701a8c582a250ea5afa0f0a5468d82a6d73d1d6b324d` |
| Recordings | Four, with registers and memory, of about 139,000 instructions and 55 KB each |
| Solver | Z3 5.5.0 for the questions about paths, and the one in chernobog for simplification |

The source had other comments then. The code of `mixed`, `digest` and `flat` is the same.

## Method

The experiment began with the state of a recorded call: its registers, and the memory that
it read before it wrote it. Arguments and writable memory became variables. It then followed
the executed instructions of x86-64, calculated with formulas instead of numbers, and asked
Z3 for inputs that leave the path. Other recorded calls supplied other paths.

The scripts of the experiment are not in this repository. The program and its recordings
can be made again with [`tests/symbolic_corpus.py`](../../../tests/symbolic_corpus.py).

## What worked

### `flat`: a flattened `if`

87 instructions of one call became this, for every input, in 0.1 seconds:

```
if b < a {
    result = u32((u32(a - b) ^ 5) + u32((u32(a - b) & 5) + (u32(a - b) & 5)))
    return result
} else {
    difference = u32(u32(concat(u30(b), 0, 2) - b) - b)
    result = u32((difference ^ 5) + u32((difference & 5) + (difference & 5)))
    return result
}
```

Semantic MBA simplification of chernobog, applied by hand, made `a - b + 5` and `2 * b + 5`
of the two results and `x + y` of the first one of `mixed`. It proved each of them in 8 to
56 ms.

### `mixed`: paths that no recording took

All four recordings took the same path of 37 instructions. Z3 found inputs for the two
others and proved that there are no more, and that the condition about `opaque_x` holds for
every value. Three runs for each path, with new inputs, gave the calculated result: 9 of 9.

### Several recordings instead of one

`bias` is 0 in three of the recordings and 77 in one. When a value that is the same in all
calls counted as a constant, three recordings gave a formula without `bias`, which
was wrong and still claimed to hold for every input. The fourth recording made it a variable.

## What did not work

### `digest`: a loop over a buffer

The formula was right, but it repeated the loop instead of keeping it: 357 lines, for at most
64 bytes, and only for a buffer at the address of the recorded one. It took 1.4 to 3.2 seconds.

### Functions of the C library

Every function that the program called was tried, with a limit of 20 seconds: 126, among them
the three above. The whole run took 47 seconds with 18 to 20 processes.

| Functions | End |
|---|---|
| 30 | A formula for every input |
| 17 | A formula for a part of the inputs |
| 72 | Refused because of an instruction without a translation |
| 5 | Refused because the function does not return: `exit`, `_exit`, `__run_exit_handlers`, `__libc_start_main`, `__libc_start_call_main` |
| 1 | Refused because it has no input: `_init` |
| 1 | No answer in 20 seconds: `_itoa_word` |

Of the 47 with a formula, 22 only choose an implementation for the processor and 3 are the
functions above. So 22 of the other 101 were successful. The median time was 0.08 seconds
and the longest 11.5 seconds, for 514 lines.

The instructions that ended a refused function first:

- `syscall`
- `lock cmpxchg` and other locked changes of memory
- `leave`
- moves between general and vector registers, and every instruction with an EVEX prefix
- `xgetbv`, `rdsspq`

A refusal names only the first such instruction. The number of functions that would be
refused again behind it is not known.

46 of the 47 results were equal to the recorded ones. `handle_intel` gave 0 instead of 32768.
It executes `cpuid`. The likely reason is that the experiment assumed another processor than
the recording had; this was not confirmed.

## What this does not show

- Only one program was used, linked statically, for Linux on x86-64.
- Only `rax` was compared, not the memory that a function changes.
- Functions were found by name. Of two functions with the same name, only one was tried.
  `tests/symbolic_corpus.py` lists 127 for the same program.
- Nothing checked the translation of the instructions on its own.
- No virtualized function was tried.
