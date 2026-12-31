[← Recordings](README.md) · [Timeline](timeline.md)

# Coverage

Which code ran, how often, and how recordings differ.

## The window

*Chernobog > Execution Coverage* lists the functions of the database with the part of them
that ran, and chooses the colors in the windows of IDA. Enter goes to the disassembly, `F5`
to the pseudocode. The context menu opens the [timeline](timeline.md) for a function. The
selected row [follows the cursor](timeline.md#follow-the-cursor) in the code.

*What ran in* chooses the executions:

| Choice | Observed in |
|---|---|
| The active recording | All of it, or the part that was selected for it |
| A part of the active recording | One window, or a range of events |
| One process, thread or CPU of it | The one that you choose |
| Any of the checked recordings | At least one of them |
| Each of the checked recordings | All of them |
| Only the checked recordings | At least one of them, and none of the others |

The last one answers "what does this input trigger that the others do not". Record a run
without the feature and one with it, and check only the second.

*Other code* counts the addresses at which something else ran than the database shows. They
are in no other number.

## Colors in the windows of IDA

*Show colors* colors the disassembly, the graph, the pseudocode and the list of functions.
*Show or hide coverage colors* in the menus does the same without the window.

| *Colors show* | Meaning |
|---|---|
| Whether it ran | One color for code that ran, and one for code that was not observed |
| How often it ran | A scale from the least to the most executions, logarithmic |
| When it ran first | A scale by the first event. Needs a single recording |

- The colors are only drawn. The database has none of them, and a color of your own stays
  visible, with a small mark beside it.
- A line of pseudocode has the color of the instructions that it was made from. If two
  statements come from the same instructions, both only have the mark.
- Code that is not observed did not run *in these recordings*.

## From a shell or a script

```sh
chernobog-trace coverage tests/fixtures/trace/calls.rxt --ranges
chernobog-trace coverage tests/fixtures/trace/calls.rxt --first --module 0 --limit 3
```

```text
begin           end             instructions  executions  retired
0x558123401000  0x558123401015  7             9           9
0x558123401100  0x558123401104  2             6           6
0x558123401200  0x558123401210  3             3           3
...

offset  size  executions  retired  first  versions
0x1000  1     1           1        0      1
0x1001  5     2           2        1      1
0x1006  2     2           2        4      1
```

`executions` counts how often an instruction was started, `retired` how often it completed,
and `first` is the first event. `versions` is more than 1 where different code or modes ran
at one address: see [code that changes](code.md).

In IDA:

```python
trace("coverage", 0)["rows"]                                    # addresses that ran
trace("coverage", 0, functions=True, unobserved=True)["rows"]   # all functions
trace("coverage", 0, recordings=[1, 2, 3])["rows"]              # what any of them ran
trace("coverage", 0, all_recordings=True, shared=True)["rows"]  # what all of them ran
trace("coverage", 0, recordings=[1, 2], without=[3])["rows"]    # what 3 did not run
```

Executions of several recordings are added up by the address in the database. Limits by
event, window, thread or process mean something else in each recording, so they are refused
here.

| Field of a function | Meaning |
|---|---|
| `covered`, `size` | Bytes of instructions that ran, and of the function with all its parts |
| `addresses` | Number of instructions that ran |
| `entries` | How often the first instruction ran |
| `different` | Addresses where other code ran |

The colors from a script:

```python
trace("overlay", 0, coverage={}, colors="frequency")
trace("overlay", 0, coverage={"events": "5000:9000"})       # a part of the recording
trace("overlay", 1, coverage={"without": [2, 3]})           # only in the first one
trace("overlay", 0, palette="cividis", opacity=30)
trace("overlay", 0, off=True)
```

`coverage` has the options of `trace("coverage", ...)`. The palettes are `viridis`,
`cividis`, `plasma` and `grays`, or a list of 2 to 16 colors such as
`["#202060", "#ffe060"]`.
