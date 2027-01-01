[← Formulas of functions](README.md) · [Views](../../specifications/symbolic/text.md#views) · [Functions in IDA](../../reference/idc/symbolic.md)

# How long somebody waits for a text

How long does a text take, and how long can IDA do nothing else meanwhile? This record has the
time for every function of seven programs for x86-64, and for eight of the largest functions of
a Python interpreter. In [TEXTS](TEXTS.md), the same programs had no limits and no
[views](../../specifications/symbolic/text.md#views) in the background.

Every function has a complete text, apart from two of the large ones. The longest time in the
seven programs is 5.9 seconds, where it was 155 seconds before. IDA waits for chernobog for 87
milliseconds at most.

| | |
|---|---|
| Date | 2027-01-01 |
| Computer | Intel Core i9-13900KF, Linux 7.3. Everything ran on the efficiency cores, which are slower than the others |
| Programs and recordings | Those of [TEXTS](TEXTS.md), and the functions of `python3.14` from [TRANSLATION](TRANSLATION.md#programs) that have the longest texts |
| Texts | `tests/symbolic_acceptance.py --texts`, which calls `chernobog_symbolic` in IDA |
| Views | `tests/ida_symbolic_views.py`. It opens eight functions at a time, and the large ones alone |

## Every function of a program

| Program | Texts | Lines | In the middle | 95 % within | Longest | More than 5 s |
|---|---|---|---|---|---|---|
| `samples.c`, `-O0` | 25 | 254 | 1 ms | 6 ms | 19 ms, `run` | 0 |
| `samples.c`, `-O2` | 24 | 436 | 1 ms | 10 ms | 29 ms, `run` | 0 |
| `pair.c` | 8 | 127 | 2 ms | 5 ms | 5 ms, `report` | 0 |
| `bzip2` | 127 | 3,440 | less than 1 ms | 14 ms | 515 ms, `main` | 0 |
| `gzip` | 207 | 14,133 | less than 1 ms | 96 ms | 2.2 s, `sub_E600` | 0 |
| `sort` | 384 | 26,833 | less than 1 ms | 24 ms | 5.9 s, `sub_C840` | 1 |
| `obfuscated.c`, all functions | 1,116 | 203,268 | 3 ms | 576 ms | 3.8 s, `_dl_relocate_object_no_relro` | 0 |
| The corpus, which is a part of it | 127 | 18,252 | 4 ms | 296 ms | 1.6 s, `__libc_setup_tls` | 0 |

The limit was the usual one of 20 seconds. Each of the 2,018 texts is complete. The programs ran
at the same time.

The steps of the functions are the same as in [TEXTS](TEXTS.md), byte for byte. The models were
compared with the recordings again:

| Program | Functions that ran | Calls followed | Values compared | Different |
|---|---|---|---|---|
| `samples.c`, `-O0` | 23 | 85 | 31,544 | 0 |
| `samples.c`, `-O2` | 21 | 64 | 15,333 | 0 |
| `pair.c` | 8 | 51 | 7,700 | 0 |
| `bzip2` | 37 | 110 | 16,854 | 0 |
| `gzip` | 51 | 149 | 264,870 | 0 |
| `sort` | 74 | 307 | 78,569 | 0 |
| `obfuscated.c`, all functions | 153 | 339 | 109,305 | 0 |
| The corpus | 127 | 1,053 | 298,776 | 0 |

`update_active` has three values less in each recording than in TEXTS. They depend on a result
of `cpuid` that the recordings do not have.

## What IDA waits for

Reading the function needs the database, and so do the names. Everything else happens beside
IDA. "Hex-Rays" is the time for its microcode, and "chernobog" the rest of
`chernobog_symbolic_open`. The last column is the longest call of any other function of a view.

| Program | Views | Hex-Rays, longest | chernobog, longest | Later calls, longest |
|---|---|---|---|---|
| `samples.c`, `-O0` | 25 | 3 ms | 1 ms | less than 1 ms |
| `samples.c`, `-O2` | 24 | 3 ms | 1 ms | less than 1 ms |
| `pair.c` | 8 | 1 ms | less than 1 ms | less than 1 ms |
| `bzip2` | 130 | 8 ms | 2 ms | 3 ms |
| `gzip` | 211 | 23 ms | 5 ms | 8 ms |
| `sort` | 388 | 40 ms | 8 ms | 9 ms |
| `python3.14`, large functions | 8 | 324 ms | 87 ms | 24 ms |

In a second run with three of the large functions, the longest later call took 33 ms.

| Function of `python3.14` | Lines | Hex-Rays | chernobog | Quick view after | Last view after |
|---|---|---|---|---|---|
| `_PyEval_EvalFrameDefault` | 444,949 | 283 ms | 87 ms | none | 26.2 s, partial |
| `sub_67A750` | 88,426 | 60 ms | 11 ms | none | 17.4 s, complete |
| `sub_6713D0` | 61,283 | 41 ms | 7 ms | none | 7.6 s, complete |
| `sub_6B7000` | 11,780 | 324 ms | 30 ms | 4.9 s | 5.9 s, complete |
| `sub_747DC0` | 9,471 | 106 ms | 15 ms | none | 1.9 s, complete |
| `sub_53DD60` | 5,669 | 27 ms | 5 ms | none | 1.8 s, complete |
| `sub_6DED10` | 5,023 | 52 ms | 8 ms | 2.4 s | 17.0 s, partial |
| `sub_5409B0` | 576 | 4 ms | 1 ms | none | 0.1 s, complete |

A quick view begins after two seconds. Three of these functions take much longer, and have none
before the last one, because the quick one is not ready sooner.

The text of each view is the same as the one that `chernobog_symbolic` returns. Somebody cancelled
the largest function of each program after 0, 20, 100 and 300 milliseconds. Its work always
ended within five seconds.

## Work that is stopped

The random functions of `chernobog_symbolic_explore_tests --long` are also described with a
deadline at a random place. Each result is executed next to the function:

| | |
|---|---|
| Views with a deadline | 123,747: 40,555 complete, 4,115 partial and 79,077 quick |
| Their executions | 1,347,792, without a difference |
| Executions of all texts | 6,056,678 of 618,735 texts with 12,354,813 lines, without a difference |
| Searches for inputs with a deadline | 5,000. 2,216 of them found less than without one |
| Views that another thread cancelled | 20,000. 8,200 were ready before that |

## What the tests found

All three are corrected.

| Mistake | Found by |
|---|---|
| The order of some searches followed the addresses of terms in memory, so that a text could have another line in the next run | Two results of the same function |
| Z3 forgets an interrupt that comes just before it begins. A cancelled question went on for two minutes, until its own limit | A question that was cancelled at once, on a busy computer |
| Work that was cancelled while it made the text shorter could look like work whose time was over | One of 1,000 cancelled views |

## Mistakes on purpose

[`tests/symbolic_mistakes.py`](../../development/testing.md#mistakes-on-purpose) planted 330
mistakes, one at a time. A test noticed each of them. That took 21 minutes with eleven at a
time. In a run before that, six of 329 were not noticed:

| Mistakes | What was missing |
|---|---|
| A way without an answer is impossible. A stopped description calls itself complete | The comparison of two views did not have the answers about ways, and nobody proved them again |
| Limits are joined in the order of addresses | No test had conditions for which the order matters |
| A quick model finds two kinds of changes one pass later | The result is the same, and nobody counted the passes |
| An inverted choice changes only one side | A test for it was there, but the list named another one |

## Not shown

- Nobody measured how much memory the views need. They keep nothing but their text when they are
  ready.
- Two of the eight large functions have no complete text after 20 seconds. More time was not
  tried.
- Other systems and other processors were not measured.
