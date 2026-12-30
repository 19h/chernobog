[← Emulation](README.md) · [Evidence](evidence.md) · [Strings](strings.md)

# Execution model

How chernobog runs one function: what it copies, which arguments the runs get, which
calls are modeled, and what stops a run. The model is not a process. There is no
operating system, loader, thread, signal or device behind it.

## Program image

The runs use a copy that is taken on the main thread: the bytes of every segment, which
of them are loaded, and the segment permissions. The database is not read again while
the function runs. Bytes that are not loaded read as zero.

Nothing runs when one of these holds:

| Condition | Diagnostic or effect |
|---|---|
| The segments are larger than `CHERNOBOG_RAX_MAX_IMAGE_BYTES` | `mapped image exceeds configured byte cap` |
| A segment cannot be read | `one or more mapped segments could not be read` |
| The address is in no function | `selected address is not in a function` |
| The processor is not in the table below | `unsupported processor architecture` |
| None of the three places for the scratch stack is free | No execution |
| The copy of registers and memory that every run starts from exceeds 512 MiB | No execution |

| Architecture | Arguments of a run | Notes |
|---|---|---|
| x86-64 | `RDI RSI RDX RCX R8 R9`, for PE files `RCX RDX R8 R9` | |
| x86-32 | Stack | |
| ARM64 | `X0`-`X7` | |
| ARM32 | `R0`-`R3` | Runs only when IDA knows the segment register `T` at the entry |
| Cortex-M | `R0`-`R3` | Only when the processor module identifies it as such |
| RISC-V 64 | `a0`-`a7` | Only in builds whose SDK has the processor. RV32 is not supported |
| Hexagon | `R0`-`R5` | |
| x86-16 | none | Decoded, not executed |

Only integer arguments are set. Floating-point and vector argument registers are not.

## Entry state

Every run starts from the same registers and memory. A run cannot see what an earlier
run wrote.

- **Stack.** 1 MiB outside the image. `SP` is near its top and has the alignment that
  the ABI has at an entry. The frame pointer equals `SP`.
- **Return address.** An address inside the scratch stack. Reaching it ends the run as
  `returned`.
- **Heap.** The lower half of the scratch stack, for the allocation models only.
- **`FS` and `GS` on x86-64.** They point to unmapped addresses. A function with a
  stack protector or other thread-local access stops there as
  `environment-model-failure`. It does not read a made-up value.

### Generated arguments

`CHERNOBOG_RAX_EXPLORE_RUNS` runs (default 4) get generated arguments. In the first,
every argument register is zero. In the others, each register gets a value from a
fixed list: zero, one, `0xFFFF`, `0x7FFF`, a sign-extended `0x8000`, the lowest image
address, an address in the upper half of the scratch stack, and a mixed scalar.

When the prototype of the function is known, only that many registers get a value.
On x86-32 there are no argument registers, so all of these runs read zero from the
stack. Only modeled random numbers can make them differ.

The seeds depend only on the number of the run. The same bytes give the same runs,
with one exception: a run that ends by its time limit can end elsewhere next time.

### Arguments from call sites

chernobog also looks at calls to the function in the database, at most 256 of them,
and uses what IDA's register tracker knows about the arguments there. On x86-32 it
reads the values pushed before the call, at most 48 instructions back in the same
straight run of code. Each distinct set of values adds one run, up to
`CHERNOBOG_RAX_MAX_CALLSITE_INPUTS`. Arguments that are not known are generated. A call
site where nothing is known adds no run.

### Objective-C methods

A function named `-[Class selector:]` or `+[Class selector:]` gets two hidden
arguments: a zeroed object of 256 bytes for `self` or the class, and the text of the
selector for `_cmd`. Generated arguments start after them.

Such a run is marked as synthetic, unless a call site supplies both values. A synthetic
run cannot stop a rewrite, and it blocks strings at their use. `objc_msgSend` is not
modeled.

## Calls

Only the function itself is executed. A call leaves it, so one of three things happens:

| Target | Result |
|---|---|
| Name of a modeled function | The model runs, and the run goes on after the call |
| Function or address inside the image | The run stops as `function-boundary` |
| External symbol without a model | The run stops as `unmodeled-external` |

The target is recorded before the run stops. No instruction of the target is executed.
A jump out of the function stops the run in the same way. A tail jump to a modeled
function is not modeled.

The boundary is the function in IDA, with all of its chunks. A function that IDA cut
short stops early too.

### Modeled functions

| Group | Functions | Model |
|---|---|---|
| Memory and strings | `memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strlen`, `strnlen`, `strcmp`, `memchr` | At most 1 MiB, or 65536 bytes up to the terminator of a string |
| Allocation | `malloc`, `calloc`, `operator new`, `free`, `operator delete` | At most 1 MiB; a larger or empty request returns zero. `malloc` does not clear the memory |
| End of the process | `exit`, `quick_exit`, `abort`, `terminate`, `fatal`, `panic`, `__stack_chk_fail` | Ends the run |
| Objective-C, returns its argument | `objc_retain`, `objc_autorelease` and their variants | |
| Objective-C, other | `objc_release`, `objc_destroyWeak`, `objc_autoreleasePoolPush`, `objc_autoreleasePoolPop`, `objc_alloc`, `objc_alloc_init` | Objects are 256 zeroed bytes. Nothing is ever deallocated by a release |
| | `objc_storeStrong` | Stores the second argument; no retain or release |
| Random numbers | `arc4random`, `arc4random_uniform` | Fixed values that depend on the run |

A model fails, and the run stops as `environment-model-failure`, when a limit is
exceeded, when a byte is not accessible, or when a heap block is freed twice, freed at
an inner address, or used outside its bounds by another model. Accesses by the
function's own instructions are not checked against the bounds of a heap block.

`CHERNOBOG_RAX_IMPORT_SUMMARIES=0` turns the models off.

### How a model is chosen

By name, and only by name. The name of the target is converted to lower case, leading
`__imp_`, `imp_`, `j_` and underscores are removed, and everything from `@` on is cut.
It must be the target of a code reference of a call in the function. Two consequences:

- A function in the program that happens to be called `panic` or `free` is modeled, not
  executed. Its body is not compared with the model.
- In ELF files that call through `.plt`, IDA names the stub `.strlen`. The dot is not
  removed, so the stub has no model and the run stops there as `function-boundary`.
  Calls through the GOT (`-fno-plt`) and calls in object files are modeled.

## What stops a run

| Outcome | Meaning |
|---|---|
| `returned` | The function returned |
| `modeled-process-termination` | A modeled function ended the process |
| `halt`, `shutdown` | An instruction stopped the processor |
| `function-boundary` | Control left the function. Source and target are in the evidence |
| `unmodeled-external` | An external symbol without a model was reached |
| `environment-model-failure` | A model failed, or the code touched memory that is not mapped |
| `permission-violation` | An access that the segment permissions forbid. The write is undone |
| `escaped-image-or-exception` | The next instruction is outside the image, or an exception occurred |
| `instruction-budget` | `CHERNOBOG_RAX_MAX_INSNS` instructions were executed |
| `timeout` | `CHERNOBOG_RAX_TIMEOUT_MS` has passed |
| `cancelled` | You cancelled, or the wait ended |
| `host-stop` | The limit of 256 modeled calls in one run was reached |
| Others, such as `exception` or `engine-error` | Reported by rax |

A segment without any permission in the database is treated as fully accessible.
`CHERNOBOG_RAX_STRICT_PERMS=0` turns off the permission check.

Only the first three rows say something about the end of the function. The others say
where the model ends.

## Order and cancellation

All runs of a function belong to one job. The job runs on a worker thread, which never
uses IDA. A database has one session with one worker, and it keeps the evidence of one
function. Exploring another function replaces it.

A cancelled run stops before its next instruction. What it recorded until then is kept,
but the function does not count as explored.

## Example

`dispatch` calls through a table of addresses that are stored with an offset:

```asm
401240  50                         push    rax
401241  83 e7 01                   and     edi, 1
401244  48 8b 04 fd 20 40 40 00    mov     rax, handlers[rdi*8]
40124c  48 2b 05 dd 2d 00 00       sub     rax, cs:handler_bias
401253  89 f7                      mov     edi, esi
401255  ff d0                      call    rax
401257  ff c0                      inc     eax
401259  59                         pop     rcx
40125a  c3                         retn
```

The report of `chernobog_rax_show()`, shortened:

```text
[chernobog][rax] Exploring only 401240 (focus=401240, chunks=1, …, deterministic=4, callsite=1, …)
[chernobog][rax] function=401240 focus=401240 generation=1 job=completed runs_ran=5/5 inputs=5
[chernobog][rax] outcomes: returned=0 … function_boundary=5 unmodeled_external=0 …
[chernobog][rax] coverage: physical=6/9 (66.66%) …; indirect=1 sites/2 unique targets/5 observations
[chernobog][rax] run=0 seed=0x0 ran=yes outcome=function-boundary … retired=6 …
[chernobog][rax] run=0 function-boundary kind=call source=401255 target=401220 (target instruction not executed)
[chernobog][rax] run=0 input=deterministic ABI seed …
…
[chernobog][rax] run=4 function-boundary kind=call source=401255 target=401230 (target instruction not executed)
[chernobog][rax] run=4 input=IDA register-tracker call-site context … abi_overrides=1 …
[chernobog][rax] run=4 physical-abi-overrides [1]=0x7
[chernobog][rax] indirect 401255 -> 401220 (3 observations)
[chernobog][rax] indirect 401255 -> 401230 (2 observations)
```

Every run stops at the call, so the three instructions after it were never executed:
the coverage is 6 of 9. The fifth run comes from a call in `main`, where the second
argument is 7. `job=completed` says that all runs are finished. It does not say that
the function returned.

[Evidence](evidence.md#example) shows what these runs add to the database.

## Limits

| Limit | Value |
|---|---|
| Instructions of one run | 200000, at most 100000000 |
| Time of one run | 1000 ms, at most 60000 ms |
| Modeled calls of one run | 256 |
| Allocations of one run | 4096 |
| Bytes of one modeled operation | 1 MiB |

Time spent in one run is not returned to the others. Recorded events have limits too;
[Evidence](evidence.md#limits) lists them.

## Source and tests

| Part | Place |
|---|---|
| Copy of the program | `src/hybrid/program_model.cpp`, `program_model_core.cpp` |
| Arguments | `src/hybrid/entry_state.cpp`, `src/hybrid/abi_policy.cpp`: `hybrid_seed_argument_corpus` |
| Names of models | `src/hybrid/call_summary_policy.cpp`: `hybrid_canonical_call_name`, `hybrid_classify_call_summary_name` |
| Call targets | `src/hybrid/call_summary.cpp`: `hybrid_collect_call_summaries` |
| Runs, models and outcomes | `src/hybrid/emu_driver.cpp`: `emulate_scope`, `apply_summary` |
| Worker | `src/hybrid/emulation_workers.cpp`, `emulation_rax_executor.cpp` |

Tests: `chernobog.program_model` for the copy, `chernobog.rax_hybrid` for everything
that executes. The latter runs real guest code for the models with the argument layouts
of AAPCS64, System V and Windows x86-64, and checks boundaries, thread-local accesses,
Objective-C entries and cancellation. No test executes ARM32, RISC-V, Cortex-M or
Hexagon code; that is unverified. Probes for IDA: `tests/ida_rax_smoke.py`,
`tests/ida_bounded_search_smoke.py`, `tests/ida_rax_gui_lifecycle_smoke.py`.

Records: [strings](../../records/strings/README.md).
