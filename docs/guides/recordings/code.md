[← Recordings](README.md) · [Coverage](coverage.md) · [State](state.md)

# Code that changes

Code that the program unpacked, generated, loaded by itself or patched while it was
recorded: where it ran, what wrote it, and which versions it had. The database has none of
this code, or an older version.

Every version that ran is found in any recording with instruction bytes. To know what wrote
the code, the recording needs memory accesses, as the [profiles](README.md#record)
`standard` and `full` have them.

## The window

*Chernobog > Changed Code* lists regions of new code first. Code is new when something in
the recording wrote it before it ran, or when its memory had several versions.

| Part | Does |
|---|---|
| Show | Regions, single instructions, or only instructions with several versions |
| Double click | Goes to the first execution |
| Context menu | Goes to the last execution or to what wrote the code, to the memory, or to the disassembly. *All versions of this code* lists every instruction that ran there |

*Show recorded code versions* in the *Chernobog* menu of the disassembly and the pseudocode
does the same for the instruction at the cursor. The list then
[follows the cursor](timeline.md#follow-the-cursor) to other instructions. When the database
has other bytes, the text below the list shows them.

## Questions

```sh
U=tests/fixtures/trace/unpack.rxt
chernobog-trace code $U --regions           # where new code is
chernobog-trace code $U                     # its instructions
chernobog-trace code $U --changed           # only those with several versions
chernobog-trace code $U --unchanged --module 0 --address 0x1320:0x1326
```

The first one prints, without some columns:

```text
address         size  instructions  entry           versions  executions  first  last  written_by   written  site
0x201320        5     1             0x201320        2         1           169    169   -            -        -
0x201320        5     1             0x201320        2         1           189    189   instruction  185      0x201314
0x7ffff7ffb000  4     2             0x7ffff7ffb000  1         2           164    165   unknown      -        -
0x7ffff7ffd000  4     2             0x7ffff7ffd000  2         6           49     66    instruction  36       0x201306
0x7ffff7ffd100  4     2             0x7ffff7ffd100  1         2           96     97    system       94       -
```

This program patches an instruction of its own, writes code into new memory and patches it
there, reads code from a pipe, and runs code that it wrote through another address.

In IDA, `address` is one of the database, and each row also has `database_address`,
`database_site`, `code` and `database_bytes`:

```python
trace("code", 0, regions=True)["rows"]
trace("code", 0, changed=True, program=True)["rows"]    # patches of this program
trace("code", 0, unchanged=True, address=here())["rows"]
```

To find the start of an unpacked program, take the region with the largest `size` and look
at its `entry` and `first`. To have its bytes, ask for the
[memory](state.md#memory) at the event `first`.

## Reading a row

| Field | Meaning |
|---|---|
| `first`, `last`, `executions` | When and how often this version ran |
| `versions` | Number of different instructions that this memory had at this address |
| `written_by` | What wrote the code before it ran for the first time, below |
| `written`, `site` | The event that wrote some of it last, and the instruction of that event. For `system`, the event is the next one after the change |
| `size`, `instructions`, `entry` | Only regions: length, addresses with instructions, and what ran first. `written` and `site` are those of `entry` |

| `written_by` | The code was written by |
|---|---|
| `instruction` | An instruction of the recording |
| `system` | Something else, such as a system call or a device |
| `unknown` | Something that the recording does not have. The code differs from what was written last, the memory was new or shared, or another thread wrote there at the same time |
| `no-page` | A machine ran it, and the recording does not tell where it was in memory. These rows are only listed with `--unchanged`, or when they have several versions. `unplaced` counts them |
| nothing | Nothing in the recording: the code came from a file, or was there before |

- A region joins code of the same kind that is at most 4096 bytes apart. It has only what
  ran, so its real size can be larger.
- Code that is written again with the same bytes stays one version.
- Memory that another process or another address shares can change without a trace. That is
  `unknown` and not `instruction`.
- A recording made with `--threading-mode parallel` has no order between its threads. Code
  that one of them wrote and another one ran is `unknown`. It also lacks what the system
  wrote, so code from there can be missing. Record without this option to have both.
- After instructions were left out, earlier writes no longer count.

Recorded bytes and those of the database stay apart. chernobog does not patch the database
with them, and it shows no observed values for code that is `different` there.
