[← Recordings](README.md) · [State](state.md) · [Calls](calls.md)

# Timeline

Every executed instruction in its order, and how to move between events.

## The window

*Chernobog > Execution Timeline*, or *Show recorded executions* in the *Chernobog* menu of
the disassembly and the pseudocode for the instruction at the cursor.

A row has the number of the event, the thread or CPU, the address, the instruction, and an
observation: whether a branch was taken, where an indirect one went, which registers and
memory changed, or that the instruction faulted. Rows between the instructions show what
else happened: gaps, new windows, switches of threads, exceptions, system calls, loaded
modules. If other bytes ran than the database has, the row shows those bytes.

| Key | Goes to |
|---|---|
| Up, Down, Page Up, Page Down, Home, End | Rows, pages, the first and last event |
| `O`, `Shift+O` | Next and previous execution of the same instruction |
| `C`, `Shift+C` | Next and previous call |
| `R` | From a call to its return, and back |
| `V`, `Shift+V` | Next and previous change of a register or of memory |
| `G` | The event with a number |
| `Enter`, `F5` | The disassembly or the pseudocode |
| `Esc`, `Ctrl+Enter` | Back to the event before a jump, and forward again |
| `B`, `Ctrl+C` | Set or change a bookmark, copy the row |

*Show in* keeps the disassembly, the pseudocode or both at the current event. The
[windows with registers, memory and values](state.md) share this event with the timeline.

The lists above the rows limit them to a type of event, a thread or process, a module, a
window or a place in the code. *More* adds changes of a register, uses of memory and ranges
of events. Navigation stays inside these conditions.

*Bookmarks* opens the marked events beside the rows. They can be exported, and imported for
the same recording on another computer.

## Follow the cursor

All windows about recordings follow the cursor in the disassembly, the graph and the
pseudocode. Click on another instruction, or move there with the keys, and they show it.
*Follow the cursor* in each window, in the *Chernobog* menu and in the context menu of the
code switches this off and on for all of them. IDA remembers the choice.

An instruction can have run many times. The windows then go to

1. its execution in the same call of the function as the current event: usually the last
   one before the event for code above it, and the next one for code below;
2. in another function the nearest execution. After a look into a called function, a click
   in the caller leads back to the event from which you came.

When the instruction never ran, the windows say so and stay at their event.

Each window keeps the kind of thing it shows:

| Window | When it shows | It goes on with |
|---|---|---|
| Timeline | one instruction, one function | the instruction or function under the cursor |
| | everything, or a range of addresses | the same rows, at the new event |
| Memory | what the instruction uses, or data of the database | the same for the instruction or data under the cursor |
| | an address or register that you typed | the same, at the new event |
| Values | a register or variable | the register or variable under the cursor, else the same register at the new instruction |
| | destinations, or memory that is read or written | the same at the new instruction |
| Calls, strings, changed code, comparison | one function or address | the one under the cursor |

The coverage window selects the function under the cursor. The window
[Z3 Pseudocode](../z3-pseudocode.md) shows it, at the line for the instruction.

Only what you do in the code counts. When a window shows code there, the others stay as they
are until you click in it. In very long recordings, *Observed Values* can need a second or two
for an instruction that ran millions of times, because it reads all of its values. Close it
when you do not need it.

## From a shell or a script

```sh
T=tests/fixtures/trace/calls.rxt
chernobog-trace events $T --address 0x558123401100 --count     # 3
chernobog-trace events $T --type indirect-call
chernobog-trace events $T --before 5 --changes rax --limit 1   # what set RAX before event 5
chernobog-trace events $T --return-of 1                        # where the call at event 1 returned
```

The second command prints, without some columns:

```text
event  address         offset  bytes         flow           target
9      0x558123401008  0x1008  ffd0          indirect-call  0x558123401200
14     0x558123401205  0x1205  ff1500000000  indirect-call  0x55812340120b
```

In IDA, with addresses of the database:

```python
trace("events", 0, address=here(), limit=10)["rows"]
trace("events", 0, address=here(), count=True)["count"]
trace("events", 0, writes="0x7ffe0ff8:0x7ffe1000", before=5000, limit=1)["rows"]
```

`0` is the active recording. Addresses of code are those of the database, addresses of
memory in `reads`, `writes` and `accesses` those of the recording. The
[reference](../../reference/chernobog-trace.md#filters) has all filters.

## Reading a row

| Field | Meaning |
|---|---|
| `flow` | The type of the instruction |
| `target`, `taken` | Where a branch really went, and whether a conditional one jumped |
| `outcome` | `retired`: completed. Others faulted, or were undone and ran again |
| `registers`, `accesses` | What changed, and which memory was used. `null` when it was not recorded |
| `before`, `after` | What else happened next to the instruction |
| `after_gap` | Instructions were left out directly before this one |

Between two windows anything can have run.

## Calls and returns

The end of a call is found by the address behind it and by the calls in between. When a
recursive function is left in another way, as with `longjmp`, the result can be the return
of an outer call. When a gap makes the result uncertain, there is none, and the answer says
why. For the kernel of a machine the result is always marked as uncertain, because a CPU can
go on with another thread without a trace in the recording. [Calls](calls.md) has a better
model for such questions.
