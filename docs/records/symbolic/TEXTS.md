[← Formulas of functions](README.md) · [Text of a function](../../specifications/symbolic/text.md)

# Texts of whole programs

Does every function get a text, and does the text say what the function does? This record has
the [texts](../../specifications/symbolic/text.md) of seven programs for x86-64, and of random
functions that were executed next to their text.

All 1,891 functions have one. 4,814,648 executions of 494,700 texts of random functions had no
difference.

| | |
|---|---|
| Date | 2027-01-01 |
| Computer | Intel Core i9-13900KF, Linux 7.3. Everything ran on the efficiency cores, which are slower than the others |
| Programs and recordings | `samples.c` with two degrees of optimization and `pair.c` from [the fixtures](../../../tests/fixtures/symbolic/README.md), and those of [TRANSLATION](TRANSLATION.md#programs) |
| Texts | `tests/symbolic_acceptance.py --texts`, which calls `chernobog_symbolic` in IDA |
| Random functions | `chernobog_symbolic_explore_tests --long`, 8 min 49 s with eight threads |

## Programs

| Program | Texts | Lines | In the middle | 95 % up to | Longest | Texts with `goto` |
|---|---|---|---|---|---|---|
| `samples.c`, `-O0` | 25 | 254 | 7 | 23 | 62 | 0 |
| `samples.c`, `-O2` | 24 | 434 | 7 | 56 | 100 | 3 |
| `pair.c` | 8 | 129 | 19 | 38 | 38 | 0 |
| `bzip2` | 127 | 3,763 | 4 | 153 | 1,013 | 10 |
| `gzip` | 207 | 24,716 | 4 | 437 | 7,319 | 29 |
| `sort` | 384 | 31,016 | 4 | 166 | 10,109 | 41 |
| `obfuscated.c`, all functions | 1,116 | 490,866 | 36 | 945 | 101,956 | 405 |
| The corpus, which is a part of it | 127 | 41,183 | 29 | 895 | 12,788 | 38 |

A text whose lines do not fit their addresses, or that comes from no function, is a failure.
There was none. The database was the same before and after, and so was the pseudocode of the
first 25 functions of each program.

The steps of the same runs were compared with recordings, and so were models of the functions:

| Program | Recordings | Functions that ran | Calls followed | Values compared | Different |
|---|---|---|---|---|---|
| `samples.c`, `-O0` | 2 | 23 | 85 | 31,544 | 0 |
| `samples.c`, `-O2` | 2 | 21 | 64 | 15,333 | 0 |
| `pair.c` | 2 | 8 | 51 | 7,700 | 0 |
| `bzip2` | 1 | 37 | 110 | 16,854 | 0 |
| `gzip` | 1 | 51 | 149 | 264,870 | 0 |
| `sort` | 1 | 74 | 307 | 78,569 | 0 |
| `obfuscated.c`, all functions | 1 | 153 | 339 | 109,308 | 0 |
| The corpus | 4 | 127 | 1,053 | 298,788 | 0 |

## Time

This is the time for one function inside `chernobog_symbolic`. The microcode that Hex-Rays
generates for it is a part of that.

| Program | In the middle | 95 % within | Longest | More than 5 s |
|---|---|---|---|---|
| `samples.c`, `pair.c` | 1 to 2 ms | 12 ms | 31 ms | 0 |
| `bzip2` | less than 1 ms | 19 ms | 876 ms, `main` | 0 |
| `gzip` | less than 1 ms | 286 ms | 4.1 s, `sub_E600` | 0 |
| `sort` | less than 1 ms | 64 ms | 9.2 s, `sub_C840` | 1 |
| `obfuscated.c`, all functions | 5 ms | 1.6 s | 155 s, `printf_positional` | 17 |
| The corpus | 6 ms | 644 ms | 10.6 s, `_int_malloc` | 2 |

Seven programs ran at the same time, and other work on the computer. In a second run, single
functions took up to a third longer, such as `main` of `sort` with 6.4 s instead of 4.8 s.

Nothing stops the work on a function after a time. IDA waits for `printf_positional` for more
than two minutes, and for `_dl_relocate_object_no_relro` as well.

## Random functions

| | |
|---|---|
| Functions | 247,350, with nested loops, loops with several entries, a frame, calls and tables of jumps |
| Texts | 494,700 with 9,511,042 lines. Half of them have random names and types |
| Executions | 4,814,648. Every store that others can see, every call, argument and result was the same |
| Variables without a value | In 1,413 executions. They got a random one |

## What the executions found

Two mistakes were left that only the long run finds. Both are corrected, each of them has a
function with a fixed form now, and the numbers above are from after that.

| Mistake | Found in |
|---|---|
| A store to the frame in a loop was left out, although a load through a pointer could meet it in a later round | One function of 247,350 |
| A called function got the address of a saved register through a variable of a loop with two entries, and the model assumed that the register is kept | One function of 247,350 |

## Not shown

- Texts of real functions were not executed. What was compared with recordings is the model
  that they are written from.
- Long texts are correct, but not readable: in `obfuscated.c`, 38,222 lines have more than 200
  letters, and the longest one has 507,141. They come from stores through pointers that can
  meet each other.
- Other processors were not tried.
