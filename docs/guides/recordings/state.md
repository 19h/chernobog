[← Recordings](README.md) · [Timeline](timeline.md) · [Notes in the pseudocode](pseudocode-notes.md)

# Registers, memory and values

What the program had at one event, who wrote it, and which values an instruction ever had.
The recording needs registers and memory, which is the default of rax.

## The windows

All of them share the current event with the [timeline](timeline.md). When one goes to
another event, the others follow. They also
[follow the cursor](timeline.md#follow-the-cursor) in the disassembly and the pseudocode.
`?` is unknown, and **bold** is what the instruction itself changed or used.

| Window | Shows |
|---|---|
| Execution Registers | All registers before and after the instruction, their parts, single flags, and where they point to in the database. *Only set here* hides the rest. *Change* goes to the previous or next change of the selected register |
| Execution Memory | Memory at an address, a name, or a register such as `rsp+0x10`, which then follows the event. Without an entry: what the instruction uses. *Uses* lists all reads and writes of the selected bytes. *Compare with this event* marks what differs at other events |
| Observed Values | The different values of a register, of memory, of a destination or of a variable of the decompiler, with their share. *History* lists them event by event, and *By call of the function* puts those of each [invocation](calls.md#invocations) together |

The *Chernobog* menu of the disassembly and the pseudocode opens them for the code under the
cursor: *Show observed values*, *Show recorded destinations*, *Show recorded registers* and
*Show recorded memory*.

## Registers

```sh
chernobog-trace registers tests/fixtures/trace/calls.rxt --event 2
```

```text
register  class   before      after       set
rax       scalar  -           0x5         yes
rdi       scalar  0x2         0x2         no
rsi       scalar  0x3         0x3         no
rsp       scalar  0x7ffe0ff8  0x7ffe0ff8  no
```

`RAX` has no value before the event: the recording never says what it was. With `--parts`,
each row also has the parts, such as `eax` and `ah`, and the fields of the flags.

```python
trace("registers", 0, event=1200)["rows"]
```

## Memory

```sh
chernobog-trace memory tests/fixtures/trace/calls.rxt --event 2 --address 0x7ffe0ff0:0x7ffe1010
```

```text
address     size  bytes             source  missing  from  certain
0x7ffe0ff0  8     -                 -       unseen   -     -
0x7ffe0ff8  8     0610402381550000  write   -        1     yes
0x7ffe1000  16    -                 -       unseen   -     -
```

The return address at `0x7ffe0ff8` was written by event 1. Nothing is known about its
neighbors.

| `source` | Where the bytes come from |
|---|---|
| `write`, `read` | The instruction at the event `from` |
| `change` | Something else before that event, such as a system call or a loader |
| `contents` | The recorder, at a checkpoint or because the memory was new |
| `later-read`, `later-contents` | They were seen later, and nothing has changed them in between |

| `missing` | Why there are none |
|---|---|
| `unseen` | The recording has nothing about this memory |
| `left-out` | Execution was left out, and nobody has used the memory since |
| `changed` | Something changed it, but the new contents were not recorded |
| `no-page` | A machine: the place in physical memory is not known |
| `device` | A machine: a device answers at this address |

`certain` is `no` when something could have changed the memory without a trace, for example
another process that shares it.

A recording with little `contents` shows only memory that was used. Record with
`--record-profile full` or `--record-checkpoint` to have everything.

### Who wrote it

```sh
chernobog-trace memory tests/fixtures/trace/calls.rxt --event 2 \
    --address 0x7ffe0ff8:0x7ffe1000 --uses all
```

```text
event  kind   context  instruction     address     size  bytes
1      write  7        0x558123401001  0x7ffe0ff8  8     0610402381550000
3      read   7        0x558123401103  0x7ffe0ff8  8     0610402381550000
5      write  7        0x558123401001  0x7ffe0ff8  8     0610402381550000
...
```

For the last write before an event, add `--uses write --before 1200 --limit 1`. In IDA:

```python
trace("memory", 0, event=1200, address=here(), size=64)              # as the program had it
trace("memory", 0, event=1200, recorded_address="0x7ffe0ff8", moment="after")
trace("memory", 0, event=1200, address=here(), uses="write", before=1200, limit=1)
trace("memory", 0, event=1200, address=here(), size=64, pointers=8)  # pointers to the database
```

`gap` in the list means that instructions were left out, and more uses are possible.

### Which allocation it belongs to

`malloc` or a similar function gave out the memory, and this shows when, to whom and until
when. The recording also needs calls, as rax records them.

The Execution Memory window says it for the first selected byte: *Block of 24 bytes at
offset 0x5 · malloc in run+0xd at event 8 · released by free in drop+0x3 at event 52*. The
context menu goes to both calls, and *Allocation* hides the line. The first time, this reads
all calls of the recording.

In scripts, for one address or as a list:

```python
trace("allocations", 0, event=1200, owner_of=here())["rows"]
trace("allocations", 0, event=1200, recorded_owner_of="0x202615")["rows"]
trace("allocations", 0, event=1200)["rows"]              # everything that is there
trace("allocations", 0, state="allocated", least=4096)   # large blocks that stay
trace("allocations", 0, address=here())["count"]         # what this call allocated
```

chernobog finds the functions by their names in the database: `malloc`, `calloc`, `realloc`,
`free` and their variants, `new` and `delete`, the heap functions of Windows, `malloc_zone_*`,
and `kmalloc` with its relatives. Name such a function and it takes part. The command line
has no names, so say where they are:

```sh
chernobog-trace allocations tests/fixtures/trace/heap.rxt --at 60 --owner-of 0x202615 \
    --allocator malloc=0+0x1160 --allocator free=0+0x11c0 --format csv
```

`0+0x1160` is an offset in image 0 of `chernobog-trace modules`.

| `state` | The program |
|---|---|
| `allocated` | Still had it when the recording ended |
| `released` | Gave it back |
| `resized` | Gave it to `realloc`, which may have returned the same address |
| `replaced` | Got something else at the same place. The recording does not show the release |
| `released-again` | Gave back an address that it no longer had |

- `from` and `until` are the first and the last event with this memory. A row without `from`
  has only a release: it was allocated before the recording, or in instructions that were
  left out.
- When `realloc` calls `malloc`, only the call of `realloc` counts.
- A process that was forked keeps the memory of its origin. These rows are `inherited`.
- `unplaced` counts calls whose address is not known, for example because they did not
  return. They have no row.

Everything follows from arguments and results of these calls. A program that manages memory
in another way has no rows, and a block that a custom allocator divides is one block.
`released-again` is a hint and no proof of a mistake: look at the calls.

## Values

How often did an instruction have which value?

```sh
chernobog-trace values tests/fixtures/trace/calls.rxt --address 0x558123401103 --of eax
```

```text
known: 3
unknown: 0
absent: 0
different: 0
distinct: 3
...
```

| `of` | Value |
|---|---|
| `eax` | A register or a part of one, when the instruction starts |
| `eax:after` | The same after it |
| `eax:returned` | The same when a call has just returned to this instruction: the result of the call before it |
| `xmm0[8,4]` | 4 bytes, after the first 8 |
| `read`, `write` | The memory that it reads or writes. `read:1` is the second read |
| `read-address`, `write-address` | The address of this memory |
| `read[rbp-8,4]` | 4 bytes at this address, if the instruction reads them |
| `next` | The next instruction: the target of a jump or call |

```python
trace("values", 0, address=here(), of="next")["rows"]      # targets of an indirect call
trace("values", 0, address=here(), of="eax", history=True)["rows"]       # event by event
trace("values", 0, address=here(), of="eax", history=True,
      invocations=True)["rows"]                            # with the call that each belongs to
trace("values", 0, places=[{"address": 0x401200, "of": "rdi"},
                           {"address": 0x401380, "of": "rdi"}])["rows"]  # together
```

| Count | Executions |
|---|---|
| `known` | With a value. The percentages are shares of these |
| `unknown` | With a value that the recording does not have |
| `absent` | Without a value, for example because the instruction faulted |
| `different` | Of other code than the database has. Their values are not used |

More than 65536 different values are not listed. The smallest and largest value are still
right.

A list of observed targets is not a list of all targets. To resolve an indirect branch in
the pseudocode, chernobog needs a [proof](../../specifications/hikari/indirect-control.md),
and a recording is none.
