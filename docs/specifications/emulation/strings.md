[← Emulation](README.md) · [Execution model](execution-model.md) · [Evidence](evidence.md)

# Strings from emulation

Strings that are not in the database, but existed in memory while the function ran.
Strings that chernobog decodes from the bytes in the database, without a run, are in
[Strings, constants and globals](../hikari/data.md).

| Form | Where the string was | Shown as |
|---|---|---|
| [String in global memory](#strings-in-global-memory) | In the image, when the run ended | Literal in the call |
| [String at its use](#strings-at-their-use) | Anywhere, when a modeled function read it | Note behind the line |
| [Read stream](#read-streams) | Anywhere, read piece by piece by the function itself | Note behind the line |
| [String at the last call](#strings-at-the-last-call) | Behind an argument of the call that ended the runs | IDC and workspace only |
| [Numeric `CFString` address](#numeric-cfstring-addresses) | In the image, when the run ended | Address and note |

All of them are observed, not proved: the text existed in the runs that chernobog made.
Another input can produce another text. The pseudocode shows them only while the
[evidence is valid](evidence.md#validity), and never with `CHERNOBOG_DISABLE=1`.
Nothing here is saved in the database, with one exception that is named
[below](#strings-in-global-memory).

Text means UTF-8 with a final zero, at least 4 characters and at most 4096 bytes,
without control characters. A tab or a line break is a control character: a string that
contains one is not reported. UTF-16 is not recognized.

## Strings in global memory

### Admission

- The function wrote the string into a segment of the program.
- The written bytes are contiguous and start with the string. Text in the middle of a
  larger written range is not found.
- The same text was at the same address at the end of **every** run. A run that stopped
  early counts too, and prevents the result if the string was not complete by then.

### Effect

A call argument that is this address becomes a string literal in the pseudocode, if the
argument is known to be a string:

- the parameter is declared `const char *`;
- or it is the string argument of a common function: `puts`, `printf`, `fprintf`,
  `snprintf`, `sscanf`, `strlen`, `strcmp`, `strstr`, `strchr`, `strdup`, `atoi`,
  `strtol`, `system`, `popen`, `fopen` and their relatives;
- or it is an argument of an Objective-C message after the selector.

A pointer into the middle of the string, or an address that the code computes, stays as
it is. The example is in [Emulation](README.md#example).

If the bytes in the database already are the string, and are undefined, they become a
string item. That is the exception that is saved.

`CHERNOBOG_RAX_RUNTIME_STRINGS=0` does not turn off these literals. They come from the
final memory, which is also recorded for other uses. See
[what the switches turn off](evidence.md#what-the-switches-turn-off).

## Strings at their use

A string on the heap or the stack often exists only for a moment: it is decoded, used,
erased, and its memory is used again. chernobog keeps the bytes at the moment of the
use, so what happens later does not matter.

### Admission

- A [modeled function](execution-model.md#modeled-functions) read the text: `strlen`,
  `strnlen`, `memchr`, `strcmp`, or the source of `memcpy`, `memmove`, `strcpy` or
  `strncpy`.
- **Every** run was complete. It returned, ended the process in a modeled function, or
  halted. One run that stopped at a call without a model, at a call of another function
  in the program, or at its budget is enough, and the pseudocode shows none of these
  strings.
- Every run saw the same text at the same use. "The same use" means the same call, the
  same argument, the same repetition of the call, and the same object.
- The entry was not a synthetic Objective-C entry.

The object is identified by where it comes from, not by its address. For the heap that
is the call that allocated it, the number of the allocation at that call, and the offset
inside the block. For the stack it is the distance from the stack pointer at the entry.
Two strings that use the same address one after the other stay apart.

### Effect

```text
// rax-use(modeled strlen,arg=0,use=1,runs=4): "text" [alloc 0x401187#1, offset 0]
```

| Part | Meaning |
|---|---|
| `modeled strlen` | The function whose model read the text |
| `arg=0` | Which argument, counted from 0 |
| `use=1` | Which execution of this call, counted from 1 |
| `runs=4` | Number of runs, all of which agree |
| `observed-target=0x…` | Only for a call through a pointer or an import slot: where it went |
| `alloc 0x401187#1` | Heap only: address of the allocating call, and which of its allocations, from 1 |
| `offset 0` | Distance from the start of the block |

The note is added when the pseudocode is printed. It is not a comment. The line must
contain the call at its original address, and a direct call must still name the function
that was called. A line gets at most 2 notes, a function at most 64 lines with notes,
and a note at most 128 bytes of text.

### Example

`token_lengths` decodes two strings. Between them it erases and frees the block, and
the next allocation gets the same memory. With emulation:

```c
  v0 = (char *)malloc(size: 0x10u);
  *(_QWORD *)v0 = block_key ^ 0x5A7B2E3F28393F29LL;
  v1 = strlen(s: v0); // rax-use(modeled strlen,arg=0,use=1,runs=4,observed-target=0x404098): "secret!" [alloc 0x401187#1, offset 0]
  memset(s: v0, c: 0, n: 0x10u);
  free(ptr: v0);
  v2 = (char *)malloc(size: 0x10u);
  *(_QWORD *)v2 = block_key ^ 0x5A7B3E3435393F29LL;
  v3 = v1 + strlen(s: v2); // rax-use(modeled strlen,arg=0,use=1,runs=4,observed-target=0x404098): "second!" [alloc 0x4011D6#1, offset 0]
```

Without emulation, or with `CHERNOBOG_DISABLE=1`, the lines are the same without the
notes. The function has no arguments, so the four runs do the same thing. They are not
four independent confirmations.

The same source, linked so that calls go through `.plt`, gets no note: the stubs
[have no model](execution-model.md#how-a-model-is-chosen).

## Read streams

A function can read a decoded string itself, for example byte by byte in a loop. No
call sees the text then. chernobog joins the reads.

### Admission

- Each read has at most 8 bytes, on a little-endian processor. One read that contains
  the whole string is enough.
- The reads continue each other at ascending addresses. Several such streams can be
  interleaved. On the heap, the reads of one block can also come in another order and
  from several instructions.
- The string is read up to its zero.
- Between the reads there is no call, no allocation, no release, and no write. A string
  on the heap is less strict: up to 256 writes of at most 8 bytes to the heap or the
  stack are allowed, when they do not touch the bytes of the string.
- Every run was complete, as above, and has the same reads and the same text.

### Effect

```text
// rax-use(executed-read-stream,reads=N,use=1,runs=N): "text"
```

`executed-read` is the form for a single read. The note is at an expression `*p` or
`p[i]` whose address is the address of the read. When Hex-Rays has combined or removed
the read, there is no such expression and no note. The string is then still in the
workspace.

`tests/ida_native_read_strings_probe.py` checks this form in IDA, with a function that
decodes, reads, erases and frees two blocks.

## Strings at the last call

Most functions call something that has no model. Their runs end there, and are not
complete. When all runs that are not complete end exactly at a call, chernobog keeps
what they saw up to that point, and also looks at the arguments of this last call. That
is up to 8 argument registers, or 4 stack slots where the convention has no argument
registers. A pointer to a text of at most 1024 bytes, with its zero, is recorded.

These strings are **not in the pseudocode**. They are in the tab *Observed strings* of
the [evidence workspace](../../guides/evidence-workspace.md) and in
`chernobog_rax_use_string`, where `prefix_runs` is greater than 0. The call itself was
not executed. That the argument is a string is an interpretation of the bytes: a
register can hold such a pointer without being an argument of this call.

## Numeric CFString addresses

On ARM64, Hex-Rays can show the address of a `CFString` object that the code stores as a
plain number. When the bytes of this object were recovered by the runs, the number
becomes an address expression, with a note:

```text
IDB CFString 0x… -> bytes 0x…; rax-final: "…"
```

The store must be the sequence `ADRP`, `ADD`, `STR` in little-endian code. The object
must be loaded and have the class reference and flags of a constant string, its length
must be that of the recovered text, and the text must be printable ASCII. A `CFString`
that the pseudocode already shows as an object becomes a literal instead.
[Numeric CFString display](../../../tests/NUMERIC_CFSTRING_DISPLAY.md) has the checks.

## Static transforms

One string transform is proved without a run: a loop that XORs each unit with a rotated
key plus its index. It needs no rax. Its note begins with `rot32-xor` instead of
`rax-use`. [Strings, constants and globals](../hikari/data.md) describes it.

The difference matters. The bytes behind `rot32-xor` hold for every execution of the
loop, because the expression is proved for every index and the source is read-only. That
they are text is still a guess, so the note says *candidate*. `rax-use` holds for the
runs that were made.

## When a string is missing

`chernobog_rax_show()` prints the outcomes of the runs. Compare them with this list:

| Finding | Reason |
|---|---|
| `function_boundary` or `unmodeled_external` is not 0 | A run ended at a call. Strings at their use need complete runs; look in the workspace |
| `environment_model_failure` is not 0 | Often a stack protector, or a pointer argument that was made up |
| `instruction_budget` or `timeout` is not 0 | Raise `CHERNOBOG_RAX_MAX_INSNS` or `CHERNOBOG_RAX_TIMEOUT_MS` |
| All runs returned | The text differs between the runs, is shorter than 4 characters, has a control character, or is UTF-16 |
| `Last evidence is stale` | [Explore again](evidence.md#validity) |
| The string is in the workspace, but not in the pseudocode | No expression has the address of the use, or the runs ended at a call |

A string that another function decodes is not found here. A run does not enter other
functions, and it starts from the bytes in the database, not from those that an earlier
initializer has written.

## Limits

| Limit | Value |
|---|---|
| Allocations, and uses, per run | 4096 each |
| Bytes kept for one use | 4096 |
| Bytes kept for all uses of a run | `CHERNOBOG_RAX_MAX_RUNTIME_BYTES`, at most 1 MiB |

A run that exceeds one of them is not complete.

## Source and tests

| Part | Place |
|---|---|
| Final strings and uses | `src/hybrid/evidence.cpp`: `hybrid_consensus_runtime_strings`, `hybrid_consensus_use_strings` |
| Objects and snapshots | `src/hybrid/temporal_memory.hpp`: `TemporalMemory` |
| Read streams | `src/hybrid/native_read_strings.cpp`: `hybrid_consensus_native_read_strings` |
| Text | `src/common/string_recovery.h`: `recover_runtime_utf8_prefix` |
| Display | `src/deobf/handlers/ctree_string_decrypt.cpp`: `annotate_runtime_use_strings`, `apply_runtime_string_arguments` |

Tests: `chernobog.rax_hybrid`, `chernobog.evidence`, `chernobog.rotating_strings`.
Probes for IDA: `tests/ida_runtime_utf8_smoke.py`, `tests/ida_temporal_string_smoke.py`,
`tests/ida_indirect_temporal_string_probe.py`, `tests/ida_native_read_strings_probe.py`,
`tests/ida_heap_write_strings_probe.py`, `tests/ida_numeric_cfstring_smoke.py`.

Records: [strings](../../records/strings/README.md).
