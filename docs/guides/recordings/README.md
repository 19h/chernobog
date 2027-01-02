[← Documentation home](../../../README.md) · [chernobog-trace](../../reference/chernobog-trace.md) · [Recording functions](../../reference/idc/recordings.md)

# Execution recordings

rax can record what a program or a whole machine executed: every instruction, with
registers, memory and system calls. chernobog reads such a recording (`.rxt`), finds the
program of the database in it, and answers questions with the addresses of the database.

A recording tells what happened in one execution. Unlike the
[emulation](../../specifications/emulation/README.md) of one function, it has the real
arguments and the real order of events. Code that is not in it is not dead code.

## Record

Install [rax](https://github.com/HexRaysSA/rax), then:

```sh
rax-user --record run.rxt program arguments              # a program
rax --record boot.rxt --backend emulator --arch x86-64 --kernel bzImage   # a machine
```

Limit the recording to the part that matters. The rest of the execution then stays fast.
Offsets count from the first byte of an image, wherever it is loaded:

```sh
rax-user --record run.rxt --record-module libexample.so \
    --record-start-offset 0x1200 --record-end-offset 0x1290 \
    --record-repeat --record-max-windows 100 program
```

This records from offset `0x1200` until execution reaches `0x1290`, up to 100 times. Each
such part is a *window*.

| Option | Effect |
|---|---|
| `--record-profile standard` | Registers and memory accesses. The default |
| `--record-profile full` | Also all memory at the start of each window |
| `--record-checkpoint N` | Also all memory after every `N` instructions. Makes long recordings faster to search |
| `--record-limit N` | Ends after `N` instructions |
| `--record-module M` | Use it for a machine, too: chernobog then knows where the image is |

| What rax runs | Order and coverage | Registers and memory |
|---|---|---|
| x86-64, i386, AArch64, RV64, ARM and Thumb programs; machines with these CPUs | yes | yes |
| Machines with a GSC board | yes | registers |
| Machines with a Cortex-M or Hexagon CPU | yes | no |
| A machine with `--backend kvm` or `hvf` | no | no |

Without `full` or `--record-with vectors`, a recording has no vector registers. The
[guide of rax](https://github.com/HexRaysSA/rax/blob/master/docs/operations/observability.md#registers-and-memory-in-recordings)
lists the registers of each architecture. Notes in the pseudocode also need the decompiler
for it.

## Read

| In | Use |
|---|---|
| IDA | *Chernobog > Execution Traces* to [attach](attaching.md) the recording, then the windows below. They [follow the cursor](timeline.md#follow-the-cursor) |
| A Python script in IDA | The [Python interface](../../reference/python.md) |
| Any other script in IDA | The [IDC functions](../../reference/idc/recordings.md) |
| A shell, without IDA | [`chernobog-trace`](../../reference/chernobog-trace.md) |

## By question

| Question | Page |
|---|---|
| Is this recording from my program? | [Attaching](attaching.md) |
| What ran, and in which order? | [Timeline](timeline.md) |
| Which code ran at all, how often, and what is new in the second run? | [Coverage](coverage.md) |
| What was in this register, buffer or variable? Who wrote or allocated it? | [State](state.md) |
| Who called this function, and with which arguments? | [Calls](calls.md) |
| Which strings did it decrypt, read or build? | [Strings](strings.md) |
| Which code did it unpack, generate or patch? | [Code that changes](code.md) |
| What was different in the other run, and where first? | [Comparing](compare.md) |
| What does this function do for other inputs, and which parts of it has nobody seen? | [Z3 pseudocode](../z3-pseudocode.md) |
| Does the program still do what it did last week? | [Regression tests](regression.md) |
| What happened in these lines of pseudocode? | [Notes in the pseudocode](pseudocode-notes.md) |
| Is what chernobog and IDA conclude about this code true for the run? | [Checking conclusions](consistency.md) |
| Can the solver begin with the code that has run? | [What is examined first](order.md) |

## Two rules

**Missing is not zero.** A recording says which kinds of data it has. Everything else is
`?` in windows, `null` in JSON and `-` in text. A question that the recording cannot answer
is refused with the reason, and never answered with an empty list.

**The database is not changed.** Colors, notes and bookmarks are kept outside of it, for the
recording. Observed calls do not become references.

## Long recordings

A recording of hundreds of millions of instructions opens and moves like a short one. Some
questions need all of it and take seconds the first time: those about calls, strings and
allocations, and the notes for code that runs all the time. They run in the background, and
their answers are kept until the recording is closed.
[Measurements](../../records/recordings/LARGE_RECORDINGS.md).

## Examples

The examples on these pages use a file in this repository, so that you can repeat them:

```sh
chernobog-trace events tests/fixtures/trace/calls.rxt --limit 5
```

```text
event  address         module  offset  bytes       flow              target          taken  registers
0      0x558123401000  0       0x1000  90          sequential        -               -      rdi=0x2 rsi=0x3 rsp=0x7ffe1000
1      0x558123401001  0       0x1001  e8fa000000  call              0x558123401100  -      rsp=0x7ffe0ff8
2      0x558123401100  0       0x1100  8d0437      sequential        -               -      rax=0x5
3      0x558123401103  0       0x1103  c3          return            0x558123401006  -      rsp=0x7ffe1000
4      0x558123401006  0       0x1006  75f9        conditional-jump  0x558123401001  yes    rdi=0xa rsi=0xfffffffc
```

Some columns are left out here. An *event* is one execution of one instruction. Its number
is the same for every question about this file.
