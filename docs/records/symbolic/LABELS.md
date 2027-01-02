[← Formulas of functions](README.md) · [Labels of lines](../../specifications/symbolic/text.md#labels-of-lines) · [Functions in IDA](../../reference/idc/symbolic.md#labels)

# Labels of lines against the recordings

Does each line of a text have the label that the recordings give it, with the right count? And
do the programs count that are somewhere else in memory than in the database, such as libraries?
This record has the labels for ten programs for x86-64, and counts for random functions.

No label contradicts a recording, in 400 functions with 32,360 calls. The models and the
recordings agree in 2,370,990 values, and differ in none.

| | |
|---|---|
| Date | 2027-01-02 |
| Computer | Intel Core i9-13900KF, Linux 7.3. Everything ran on the efficiency cores, which are slower than the others |
| Programs and recordings | Those of [VIEWS](VIEWS.md), three functions of `python3.14`, and two libraries: `libbz2` and the C library of the computer, from two runs of a program that compresses a small text with `libbz2` and gets it back. These two recordings have the code of the libraries |
| Addresses | `obfuscated.c` and `python3.14` are where the database has them. All others were somewhere else when they ran |
| Labels | `tests/ida_symbolic_labels.py`, one program after the other for the large ones |
| Random functions | `chernobog_symbolic_explore_tests --long` |

## Programs

Each function that somebody called in the recordings has a view with labels. The probe counts
the executions of each instruction with the functions for recordings, which know nothing about
formulas.

| Program | Functions | Calls | Calls followed | Equal values | Recorded lines | Proved lines | Unknown lines |
|---|---|---|---|---|---|---|---|
| `pair.c` | 7 | 49 | 49 | 7,658 | 69 | 4 | 0 |
| `samples.c`, `-O0` | 22 | 83 | 83 | 31,502 | 139 | 4 | 0 |
| `samples.c`, `-O2` | 20 | 62 | 62 | 15,291 | 237 | 56 | 0 |
| `bzip2` | 6 | 12 | 12 | 4,023 | 122 | 395 | 2 |
| `sort` | 18 | 3,677 | 75 | 44,851 | 369 | 394 | 16 |
| `gzip` | 26 | 13,909 | 104 | 247,250 | 1,474 | 1,982 | 716 |
| `obfuscated.c` | 132 | 9,914 | 1,166 | 310,698 | 3,364 | 10,209 | 2,938 |
| `libbz2` | 30 | 326 | 95 | 616,732 | 6,655 | 2,294 | 1,142 |
| C library | 136 | 1,286 | 636 | 124,108 | 2,511 | 9,370 | 703 |
| `python3.14` | 3 | 3,042 | 141 | 968,877 | 11,114 | 363 | 381,784 |

What holds for every line:

- The start of each function has exactly the recorded number of calls.
- No line with an exact count has more executions than its instruction. 18,684 of the 24,589
  recorded lines with an address have exactly as many. The instructions of most others are in
  several lines, which share the executions.
- The first event of each recorded line is in the function.
- The labels from each recording alone have the calls of all together, and the text never
  depends on them.
- What was recorded is possible. Without any recording, 11,683 of the 26,054 recorded lines are
  `proved`, and the others `unknown`. No such line is `impossible`. Of the 11,114 lines of
  `python3.14`, 454 are `proved` then, and of the 14,940 others, 11,229.

One assumption does not hold, in all four recordings of `obfuscated.c`:
`__libc_start_main` calls a function that sets the start of FS. The labels say so, and compare
nothing after this call. The text does not show this assumption yet.

## Libraries

The steps and models of both libraries were compared with the recordings as in
[VIEWS](VIEWS.md#every-function-of-a-program):

| | `libbz2` | C library |
|---|---|---|
| Functions | 87 | 3,939 |
| Executed instructions that were compared | 1,496,280 | 33,896 |
| Different | 0 | 0 |
| Functions that ran | 44 | 166 |
| Calls followed | 168 | 778 |
| Values compared | 620,183 | 151,695 |
| Different | 0 | 0 |
| Texts | 87 | the first 2,000 |
| In the middle, 95 % within | 4 ms, 322 ms | 5 ms, 314 ms |
| More than 5 s | 2 | 19 |
| Not complete | `BZ2_compressBlock` | `strtof128`, `vfscanf`, `strxfrm_l`, `stpncpy` |

Every function has steps. Eleven of the C library use `fnstcw` or `fldcw`, which have only a
name. Other tests ran at the same time, so the texts took longer than they would alone.

Hex-Rays marked four functions of the C library that return a `long double`. It does that
without chernobog, too, and the comparison of the database leaves it out.

## Time

From the moment when the view is opened, with the work of Hex-Rays. The first number is for the
function in the middle, the second for the slowest one.

| Program | Last text | Addresses were counted | Calls were followed | Inputs were searched |
|---|---|---|---|---|
| `pair.c` | 5 and 8 ms | 7 and 10 ms | 9 and 14 ms | 9 and 14 ms |
| `samples.c`, `-O0` | 5 and 21 ms | 7 and 23 ms | 9 and 95 ms | 9 and 99 ms |
| `samples.c`, `-O2` | 5 and 29 ms | 7 and 31 ms | 7 and 52 ms | 7 and 157 ms |
| `bzip2` | 17 and 67 ms | 19 and 69 ms | 21 and 86 ms | 74 ms and 2.1 s |
| `sort` | 7 and 38 ms | 9 and 40 ms | 31 and 715 ms | 65 and 730 ms |
| `gzip` | 13 ms and 2.1 s | 15 ms and 2.1 s | 55 ms and 11.9 s | 80 ms and 11.9 s |
| `obfuscated.c` | 10 ms and 1.6 s | 12 ms and 1.6 s | 37 ms and 3.4 s | 39 ms and 5.5 s |
| `libbz2` | 19 ms and 8.6 s | 21 ms and 8.6 s | 105 ms and 9.2 s | 126 ms and 11.5 s |
| C library | 13 ms and 3.3 s | 15 ms and 3.3 s | 56 ms and 5.7 s | 60 ms and 7.8 s |
| `_PyEval_EvalFrameDefault` | 34.5 s | 35.0 s | 67.1 s | 71.9 s |
| `sub_53DD60` of `python3.14` | 2.5 s | 2.5 s | 31.7 s | 34.0 s |
| `sub_5409B0` of `python3.14` | 0.2 s | 0.2 s | 2.0 s | 4.3 s |

All of this happens beside IDA. The longest call of `chernobog_symbolic_label` took 1 ms, of
`chernobog_symbolic_evidence` 10 ms, of `chernobog_symbolic_status` 59 ms and of
`chernobog_symbolic_lines` 66 ms.

## Random functions

The functions of [VIEWS](VIEWS.md#work-that-is-stopped) are executed next to their text. Each
run now counts the lines, and compares that with the blocks and ways of the model.

| | |
|---|---|
| Runs of the texts | 6,114,291 of 621,561 texts with 12,404,403 lines |
| Different | 0 |
| Small functions whose view is stopped at every place | 35 |

## What the tests found

All of these are corrected.

| Mistake | Found by |
|---|---|
| A condition that decides nothing is not in the text. Blocks behind it counted for the lines that other ways lead to, although execution passes them there, too | Random functions: 10 in the long run, and one in the short run with another compiler |
| A loop that changes nothing is not in the text. What comes after it counted once for each round | Random functions: 3 in the long run |
| What such a loop calculates counted once for each round | Random functions: 1 in the long run |
| A function that begins with a loop had no label for its start | A mistake on purpose that nobody noticed |

## Mistakes on purpose

[`tests/symbolic_mistakes.py`](../../development/testing.md#mistakes-on-purpose) planted 369
mistakes, one at a time, and a test noticed each of them: 367 in one run of 29 minutes, and two
that were added later. Before that, five were not noticed:

| Mistakes | What was missing |
|---|---|
| A function that begins with a loop is called in every round. A recording that cannot be used makes the start uncertain. Calls are chosen without the ways that the recording has | A test for each of them |
| A program ran where the database has it, for functions and for single instructions | The program of these tests did run there. The same tests now also have a database with the program somewhere else |

## Not shown

- Labels come for the functions that somebody called. For others, only `proved` and `unknown`
  are possible, and the probe does not look at them.
- The recordings are of the same programs for which the comparison of models was made, apart
  from the two libraries.
- A function with many memory accesses in one call takes long until its calls were followed,
  such as `sub_6E80` of `gzip` with 11.9 seconds for one call.
- A view that is not complete can have other lines in another run, because its time ends
  somewhere else. The numbers for `_PyEval_EvalFrameDefault` change with it.
