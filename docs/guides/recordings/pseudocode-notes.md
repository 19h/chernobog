[← Recordings](README.md) · [State](state.md)

# Notes in the pseudocode

What a recording tells about the lines of a decompiled function, as comments behind them:

```c
__int16 __fastcall sub_6C90(__int64 a1, int a2)  // entered 2 times · a1 unk_2BA60 × 1 · unk_2BB60 × 1 · a2 29 × 1 · 285 × 1
  if ( *(_WORD *)(a1 + 2) != 0 )  // True 1 · False 1
      v2 = *(unsigned __int16 *)(a1 + 4 * v6 + 6);  // 0–65535
      if ( v2 == v10 && v9 < v4 )  // True 203 · False 113
          --v9;  // 0 × 101 · 1 × 25 · 2 × 6
```

## Turn them on

*Notes in the pseudocode* in the *Chernobog* menu, also in the context menu of the
pseudocode:

| Entry | Mode | Notes |
|---|---|---|
| None | `off` | |
| How often lines ran | `minimal` | Number of executions of each line |
| Results and values | `standard` | Results of conditions and calls, and the values that variables, arguments and memory got |
| Everything, with places and events | `detailed` | Also what is read from memory, where each value was in the machine, and the first and last event |
| The past of the current event | `historical` | For each line the last time that it ran before the current event, and its values then |
| Differences between recordings | `differential` | [What differs](#what-differs-between-recordings) between two recordings, or two groups of them |

Point at a line for a hint with more: the most frequent values and their events.

In the mode `historical` the notes follow the current event of the
[timeline](timeline.md). This shows a loop or a decoder step by step.

While a window about recordings is open, a click on a line changes this event, because the
windows [follow the cursor](timeline.md#follow-the-cursor). After a click further up, lines
that only ran later have no note. To read the notes without that, switch *Follow the cursor*
off.

```python
trace("annotations", 0, mode="standard")
trace("annotations", 0, mode="standard", filter={"context": 3})   # only one thread
trace("annotations", 0, mode="historical", event=1200)
trace("annotations", 1, mode="differential", against=2)
trace("annotations", 0, mode="off")
trace("notes", 0, function=here())["lines"]                       # as text
```

## What differs between recordings

The two recordings of the [comparison guide](compare.md#questions) show this in the
function `inspect`:

```c
__int64 __fastcall inspect(_BYTE *a1)  // A entered 3 times · B 4 times
  v1 = measure(a1);  // A 3 calls · B 4 calls; v1 A {0, 3, 10} · B {2, 3, 12}
  if ( v1 <= 10 )  // A 100% true · B 75.0% true
      result = 0;  // only in A: 1 execution
```

The notes compare what the window [Compare Recordings](compare.md#the-window) compares, and
follow it when you choose something else there. While it is closed, they compare the active
recording with the next one.

A line shows only what differs. The hint has both sides with all counts, their number per
million instructions, their shares, and the first event of each value.

| Text | Meaning |
|---|---|
| `{0, 3, 10}`, `1–10` | The different values, or from the lowest to the highest one when there are more than four. Not how often each occurred |
| `memory` | An address of the stack, the heap or other memory. Nothing tells which of them correspond |
| `?` | A value that the recording does not tell |
| `only in A: …` | The function, the line or the value was not observed on side B |
| `no difference` | Behind the name of the function: all observations are the same |
| `only frequencies differ` | The same lines ran with the same values, but not equally often. See the hints |
| `no difference between the groups` | The recordings of a [group](compare.md#groups) differ among themselves, but not more than the groups do |

What is missing on one side can still have happened there when its recording is not
complete. The hint of the function tells it. Values with more than 65,536 different numbers
are not compared; then a line has only their ranges.

## A line without a note

A note is shown only when it is certain what it is about. The decompiler does not say where
each of its values is in the machine, and compilers move, share and remove code. So there
is no note when

- it is unclear which side of a condition a jump stands for,
- several instructions could have made the value,
- the variable is only a part of a register.

`trace("variables", 0, function=here())` lists each variable with the instructions that
define it, and with a `problem` where the value cannot be observed.

| Text | Meaning |
|---|---|
| No note | Nothing certain can be said |
| `not observed` | The line did not run in this recording |

Neither means that something cannot happen. Executions of other code than the database has
are not counted.

The notes are only in the displayed text. They are not in the database, and they disappear
with the recording.
