[← Documentation home](../../README.md) · [Recordings guide](../guides/recordings/README.md)

# chernobog-trace

A command-line program that reads what rax recorded while it ran a program or a machine.
It needs neither IDA nor rax. The [IDC functions](idc/recordings.md) answer the same
questions with the addresses of a database.

```text
chernobog-trace COMMAND FILE [OPTIONS]
chernobog-trace compare FILE_A FILE_B [OPTIONS]
chernobog-trace cache [OPTIONS]
```

`FILE` is a recording (`.rxt`) or one of the [older traces](#older-traces) of rax. The
plugin build also makes this program. To build it alone, see
[building](../getting-started/building.md#chernobog-trace-alone).

`chernobog-trace --help` describes every option. This page is the overview.

## Commands

| Command | Prints |
|---|---|
| `inspect` | What the recording has, what it lacks, and how it ended |
| `stats` | Amount of code and memory that ran, and size of the file |
| `verify` | Checks every digest and restores every instruction |
| `events` | Instructions in their order |
| `registers` | Registers before and after an event |
| `memory` | Memory at an event, or with `--uses` what used it |
| `values` | Values of a register, an access or a target at an instruction |
| `calls` | Callers, called functions, or with `--count` how often each call was made |
| `strings` | Texts in memory that instructions read or wrote |
| `allocations` | Memory from `malloc` and similar functions, which `--allocator` names |
| `code` | Code that the program made or changed, and what wrote it |
| `coverage` | Addresses that ran, with counts |
| `compare` | What differs between two recordings, groups of them, or parts of one |
| `consistency` | Whether the recording agrees with the claims in the file that `--claims` names |
| `regression` | Whether the program still runs the code and makes the calls that the file after `--baseline` expects. Without that option, writes such a file |
| `contexts` | Threads or CPUs of the guest |
| `spaces` | Address spaces |
| `modules` | Loaded images |
| `windows` | Recording windows |
| `export` | All events as `jsonl` or `csv`, also into a file with `-o` |
| `import` | Converts an older trace into a recording: `-o OUT.rxt` |
| `index` | Puts what other commands calculate from the file into the cache |
| `cache` | Lists the cache. `--remove KEY`, `--remove-stale` and `--remove-all` delete entries |

The rows of `events` and the counts of `coverage` are explained in
[timeline](../guides/recordings/timeline.md) and
[coverage](../guides/recordings/coverage.md), those of `registers`, `memory`, `values` and
`allocations` in [state](../guides/recordings/state.md), those of `calls` in
[calls](../guides/recordings/calls.md), those of `strings` in
[strings](../guides/recordings/strings.md), those of `code` in
[code that changes](../guides/recordings/code.md), those of `compare` in
[comparing](../guides/recordings/compare.md), those of `consistency` in
[checking conclusions](../guides/recordings/consistency.md), and those of `regression` in
[regression tests](../guides/recordings/regression.md).

## Filters

For `events`, `export`, `coverage`, `code`, `values` and `strings`:

| Option | Instructions |
|---|---|
| `--address A[:B]` | At `A`, or from `A` up to `B` without `B` |
| `--changes REGISTER` | That change this register. `eax` stands for all of `rax` |
| `--reads A[:B]`, `--writes A[:B]`, `--accesses A[:B]` | That use this memory |
| `--module N` | In this image. Addresses are then offsets from its first byte |
| `--space N`, `--process N` | In this address space, or this process of an emulated operating system |
| `--type TYPE` | Of this [type](#types) |
| `--lane N`, `--context N`, `--window N` | In this lane, thread or CPU, or recording window |
| `--events A:B` | In this range of events |

The first nine can be repeated, and one of the values must then apply. Different options
must all apply. `--from`, `--before` and `--limit` choose a part of the result. The limit
is 100 rows if it is missing; `coverage` and `export` have none.

A filter that the recording cannot answer is an error with the exit status 4. The result
is never empty for this reason.

## Types

| Group | Types |
|---|---|
| The instruction | `call`, `jump`, `return`, `conditional-jump`, `system`, `indirect-call`, `indirect-jump` |
| Its execution | `faulted`, `partial`, `emulated`, `rewound` |
| What happened next to it | `gap`, `window`, `switch`, `process`, `translation`, `privilege`, `exception`, `resumed`, `system-call`, `system-return`, `loaded`, `unloaded`, `mapped`, `unmapped`, `protected`, `thread-started`, `thread-ended`, `process-ended`, `cpu-started`, `cpu-stopped`, `cpu-reset`, `cpu-saved`, `page`, `stored`, `memory`, `registers`, `contents`, `system-registers` |

`call` and `jump` include the indirect ones.

## Output

| `--format` | For |
|---|---|
| `text` | Reading. Not for scripts: recorded texts end after 100 characters, and control characters are shown as `\x1b` |
| `json` | Every command except `export`. Has `schema`, `next` when the limit cut the result, and for some commands facts about all rows, such as their `count` |
| `jsonl`, `csv` | Commands that print rows |

- Numbers are decimal, or hexadecimal after `0x`.
- A value that the recording does not have is `null` in JSON, empty in CSV and `-` in
  text. It is never zero.
- The same input gives the same output.
- An output file gets its name when it is complete.

| Exit status | Meaning |
|---|---|
| 0 | Success. The recording can still be incomplete; `inspect` tells |
| 1 | The file is damaged, or not a recording |
| 2 | Wrong command line |
| 3 | A file or the cache cannot be read or written |
| 4 | The recording does not have what the command or a filter needs |
| 5 | The recording refutes a claim (`consistency`) or differs from the baseline (`regression`). The rows are printed before |
| 130 | Interrupted |

## Cache

The cache has only data that can be made again: converted traces and summaries. It is in
the user's cache directory, in the one that `CHERNOBOG_TRACE_CACHE` names, or in that of
`--cache DIR`. `--no-cache` ignores it.

An entry belongs to the contents of a file. It is found again after the file was moved,
and not used after the file was changed. No command changes or deletes a recording.

## Older traces

Every command converts them in memory, unless `index` has put the result into the cache.

| Source | Has | Does not have |
|---|---|---|
| `rax-user --trace` | Addresses and bytes of instructions; threads only when they ran in parallel | Registers, memory; whether an instruction completed; the mode of 32-bit Arm code, except where only Thumb is possible |
| `rax --trace` (x86) | Instructions; changes of eight general registers, the flags and XMM0–XMM15 | R8–R15, memory; instructions that the emulator did not log |
| `rax-user --mem-trace` (x86) | Addresses of instructions; memory accesses with up to eight bytes; mappings when a thread started | Bytes of instructions, registers; when mappings changed |

These traces do not tell whether one line directly follows the one before it, or whether
their end is the end of the program. A converted recording claims neither. The flags in
`rax --trace` can be older than their instruction. Lines that are not understood are
counted and marked as gaps.

## Format

[rax](https://github.com/HexRaysSA/rax) defines the format, which is still a draft.
`chernobog-trace --version` prints the version that it reads. Files of other versions are
refused.
