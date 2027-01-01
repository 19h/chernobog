[← Formulas of functions](README.md) · [Models of functions](../../specifications/symbolic/models.md)

# Models of whole functions, compared with recordings

Does a model of a whole function do what the program did? And how much of a function stays
unknown? This record compares the [models](../../specifications/symbolic/models.md) of six
programs for x86-64 with recordings of them.

No model contradicts a recorded call: 14,345 calls of 2,329 functions were followed, and
12,638,000 values compared. In the corpus, 114 of 127 functions have nothing unknown. That is
89.8 %, and the limit is 90 %.

| | |
|---|---|
| Date | 2027-01-01 |
| Computer | Intel Core i9-13900KF, Linux 7.3. Everything ran on the efficiency cores, which are slower than the others |
| Programs and recordings | Those of [TRANSLATION](TRANSLATION.md#programs), without `gawk` |
| Check | `chernobog_symbolic_check --models`, with up to 64 calls of each function in each recording, and 8 for `python3.14` |

## Calls

A call is followed from its first instruction to its last one. Each register and each byte of
memory that the recording has is compared with the model before every other call, at the end of
every block, and when the function returns.

| Program | Functions that ran | Calls in the recordings | Followed | To the end | Values compared | Different |
|---|---|---|---|---|---|---|
| `obfuscated.c`, the corpus, four recordings | 127 | 9,777 | 1,305 | 1,285 | 341,292 | 0 |
| `obfuscated.c`, with vectors | 155 | 2,542 | 424 | 417 | 203,439 | 0 |
| `bzip2` | 37 | 134 | 134 | 133 | 17,722 | 0 |
| `sort` | 74 | 7,755 | 724 | 714 | 145,295 | 0 |
| `gzip` | 51 | 13,997 | 374 | 364 | 473,802 | 0 |
| `python3.14` | 1,885 | 713,695 | 11,384 | 11,192 | 11,456,432 | 0 |

240 calls were not followed to the end:

| Calls | Reason |
|---|---|
| 122 | They are longer than the limit of the check |
| 92 | A function that they called did not come back |
| 21 | An [assumption](../../specifications/symbolic/models.md#assumptions) of the model does not hold in them |
| 5 | The recording does not tell what the function did next |

`python3.14` was compared in 32 parts. One of them reached its time limit of 30 minutes, and
the table does not have it. In eight smaller parts, seven of them had no difference. The eighth
has `sub_51AD60` with 900 blocks, where each call takes about two seconds.

### Assumptions that do not hold

The model names each of its assumptions. These are the 21 calls that refute one:

- Five calls of `__libc_start_main_impl` in `obfuscated.c`. A model assumes that a called
  function keeps the start of FS, and this function calls the one that sets it.
- One call each of `sub_69A4A0` and `sub_6794E0` in `python3.14`. A model assumes that an index
  without a known limit stays in the frame.
- 14 calls of `PyLong_FromUnicodeObject` and `sub_642B00` in `python3.14`. Both call
  `PyLong_FromString`, which changed a variable of the frame. Its prototype in the database has
  fewer arguments than the function, and the address of the variable was in a register that the
  prototype does not name. This one was a mistake of the model. Since then, a call finds
  addresses of the frame in all registers that the architecture has for arguments. The two
  parts with these functions were repeated, and no call refutes the assumption anymore.

## Ways

Each way from one block to another is recorded, proved, impossible or unknown. This is the
number of functions without an unknown way, for two limits of the search for one function.

| Program | Functions | 1 second | 30 seconds |
|---|---|---|---|
| `obfuscated.c`, the corpus | 127 | 109 | 114 |
| `obfuscated.c`, with vectors | 155 | 133 | 139 |
| `bzip2` | 37 | 35 | 35 |
| `sort` | 74 | 71 | 71 |
| `gzip` | 51 | 41 | 42 |
| `python3.14`, without one part | 1,885 | 1,553 | not measured |

In the corpus, 1,415 ways were recorded. 4,219 others are proved in 30 seconds, 775 of them
without an assumption about what other functions return, and 105 stay unknown:

| Function | Unknown ways |
|---|---|
| `__printf_buffer` | 40 |
| `_int_malloc` | 23 |
| `get_common_cache_info` | 10 |
| `intel_check_word` | 8 |
| `btree_insert`, `_dl_determine_tlsoffset` | 6 each |
| `btree_remove` | 3 |
| `version_lock_lock_exclusive`, `__tunables_init`, `__libc_setup_tls` | 2 each |
| `__pthread_mutex_lock`, `__pthread_mutex_unlock`, `__libc_start_main_impl` | 1 each |

All but one of them are there because the time was over. They are marked, and nothing says that
they are impossible. Half of the functions need no search at all.

`_PyEval_EvalFrameDefault` has 72,406 of the 114,136 unknown ways of `python3.14`, and `main` of
`sort` has 934 of its 947.

## Time

| | 1 second | 30 seconds |
|---|---|---|
| All models and calls of the corpus | 7 s | 45 s |
| The same for `obfuscated.c` with vectors, `bzip2`, `sort`, `gzip` | 8, 2, 6, 19 s | 56, 30, 35, 46 s |
| `python3.14`, 26 of the 32 parts | less than 110 s each | |
| The slowest parts that ended | 820, 351, 292, 285, 246, 177 s | |

| For one function | In the middle | 95 % within | Longest |
|---|---|---|---|
| Model, `python3.14` | 2 ms | 529 ms | 68 s, `sub_6DED10` |
| Model, the other programs | less than 1 ms | 151 ms | 3.6 s, `sub_E600` of `gzip` |
| Calls, `python3.14` | 258 ms | 4.6 s | 738 s, `sub_6DED10` |
| Labels with a limit of 1 second, `python3.14` | 1 ms | 1.1 s | 305 s, `sub_53DD60` |

The labels of `sub_53DD60` and those of `sub_5409B0` with 242 s do not keep the limit of the
search. Neither models nor the comparison with calls have a limit.

## What the comparison found

| Mistake | Found by |
|---|---|
| A static program and the loader write into memory that is read-only later. Its bytes were taken as constants | `__libc_start_main` of `obfuscated.c` |
| `syscall` with a number that is not known changed nothing, and `arch_prctl` did not set FS | The start of `obfuscated.c` |
| A fact about a loop held only in its first round | `PyUnicode_Format` |
| A called function found addresses only in the registers of its prototype | `PyLong_FromUnicodeObject` |
| The jumps between functions were missing in the first calls of a recording | `obfuscated.c` |

All of them are corrected. The numbers above are from after that, except for the one with the
prototype, as written there.

## Not shown

- Calls are compared for the inputs that the recordings have. That a model is right for every
  input is proved for the [samples](../../../tests/fixtures/symbolic/README.md) only, whose
  meaning is known.
- The recordings do not have vectors, except for one of `obfuscated.c`. A value that a
  recording lacks is counted as unknown and not as equal.
- Other processors were not compared.
