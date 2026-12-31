[← Recordings](README.md) · [Coverage](coverage.md) · [Calls](calls.md)

# Comparing recordings

What was different in the second run: which code only one of them ran, which branches went
another way, which functions were called more often or with other values, and where both
parted for the first time.

Side A is the first recording and side B the second one. Each side can also be a group of
recordings, or only a part of a recording: a window, a thread, some events or one call.

To check every later run automatically, use a [regression test](regression.md).

## The window

Attach both recordings, then open *Chernobog > Compare Recordings*, or press *Compare* in
the list of recordings to compare the selected one with the active one.

| Part | Does |
|---|---|
| A, B | A recording, or all recordings with the same tag, and which part of it. ⇄ exchanges both |
| Overview | How much differs, and where both part for the first time. A double click on a row opens its table |
| The other tabs | The [tables](#questions) below. *Values* and *Memory* have each value with its counts below a row |
| Only this function | Limits a table to a function, an address or a range |
| Double click | Goes to the code |
| Context menu | Goes to the first event in A or in B, in all windows. For a place of the path, compares only the two invocations around it |

Tags are changed in the tab *Properties* of the list of recordings. They are how you make a
[group](#groups): give the same tag to all good runs, for example.

*Show in the pseudocode* writes the differences
[behind the lines of functions](pseudocode-notes.md#what-differs-between-recordings).
*Compare recordings* in the *Chernobog* menu of the disassembly and the pseudocode shows
what differs in the function at the cursor. While *Only this function* has a function, it
[follows the cursor](timeline.md#follow-the-cursor) to others. In the window with the
[calls](calls.md), *Compare it as A* and *B* choose two invocations.

With a type, a function has its real arguments and their names in *Values*. A question mark
behind a change says that the recordings do not prove it.

## Questions

```sh
A=tests/fixtures/trace/pair-a.rxt
B=tests/fixtures/trace/pair-b.rxt
chernobog-trace compare $A $B                       # how much differs, and where first
chernobog-trace compare $A $B --show code --ranges  # which code ran more, less, or on one side
chernobog-trace compare $A $B --show branches --ranked
chernobog-trace compare $A $B --show path           # every place where the runs part
chernobog-trace compare $A $B --a-call 17 --b-call 6
```

The third one prints, without some columns:

```text
name  offset  change  a_taken  a_passed  a_share  b_taken  b_passed  b_share
pair  0x1287  less    1        2         0.333    0        3         0.000
pair  0x12e9  less    1        2         0.333    0        4         0.000
pair  0x1283  more    0        3         0.000    1        3         0.250
```

This program has the condition `count > 10` at `0x1283`. It was never true on side A, and
once on side B.

In IDA, `trace("compare", 1, against=2, show="branches")` answers the same for the
recordings 1 and 2, with the addresses of the database. All options are in the
[reference](../../reference/idc/recordings.md#compare-recordings).

| `--show` | Rows |
|---|---|
| `images` | Images of both sides, and why copies are taken for the same file |
| `code` | Instructions with the number of executions. `--ranges` joins neighbours that differ in the same way |
| `branches` | Conditional jumps that both sides ran, with how often each was taken |
| `calls` | Which places each instruction called |
| `functions` | Calls of each function, and the instructions that it ran without those of others |
| `values` | [Arguments and results](#values) of the functions that both sides called |
| `memory` | Global variables and other memory of images, with what instructions found or left there |
| `strings` | [Texts](strings.md) that instructions read or wrote |
| `consensus` | [Whether all recordings tell the same](#consensus) about a place |
| `path` | Places where the sequences of instructions differ |

Without `--show`, a summary counts the rows of each table and names the first divergence.
The tables only have what differs; `--all` adds the rest. `--ranked` puts the greatest
differences first.

## Reading a row

| Field | Meaning |
|---|---|
| `change` | What B has against A: `more`, `less`, `only-a`, `only-b`, `same`; `other` when a function was called as often and ran another number of instructions; `varies`, see [groups](#groups) |
| `certain` | Whether the recordings prove it. `no` when a side has left out instructions, was stopped before the end, or does not tell |
| `a_rate`, `b_rate` | Per million instructions of the side, for runs of different length |
| `a_share`, `b_share` | Part of the jumps that were taken, or of the calls of this instruction |
| `a_event`, `b_event` | The first event of each side, for the other commands |
| `image`, `offset` | Where the code is in its image, wherever that was loaded |

## Values

```sh
chernobog-trace compare $A $B --show values --address 0x1270 --ranked
```

Here `inspect` returned 0 and 1 on side A, and also 2 on side B, so that its result has the
change `more`:

| `change` | Values |
|---|---|
| `more`, `less` | B has some that A lacks, or the other way round |
| `other` | Both have some that the other side lacks |
| `shares` | Both have the same ones, but not equally often |
| `varies` | The recordings of one side differ among themselves as much |

`values` lists each value with the number of times and the first event on both sides, those
with the greatest difference first. In text there are only four of them; the other formats
have all.

- An address in an image is shown as `libc.so.6+0x1234` and equal wherever the image was
  loaded. Addresses of the stack, the heap and other memory are `memory`: nothing tells
  which of them correspond.
- With more than 64 different values, `values` is empty and `different` is missing. The
  range from `lowest` to `highest` is known, and whether both sides have the same ones
  equally often.
- `unknown` counts the times when the recording does not tell the value. Then a difference
  is not `certain`.

A recording does not tell how many arguments a function has. The table has the first four
places of the calling convention, and a function with fewer arguments leaves whatever was in
the others before. Results are those of the usual register, also for functions without one.
Programs for 32-bit x86 have their arguments on the stack.

IDA knows more: for a function with a type, the table has just the arguments and the result
of this type, apart from those with more than eight bytes.

`memory` has one row for each address and size that instructions used, in parts of up to
eight bytes. What the system or a device stored is there when an instruction reads it.

## Consensus

`--show consensus` asks whether all recordings tell the same, whichever side they are on:
which way a conditional jump went, what an instruction called, and which arguments and
results a function had.

| `standing` | Meaning |
|---|---|
| `consensus` | All that tell it agree |
| `variable` | They do not. The table has only these, unless `--all` is given |
| `observed` | Only one recording tells it, so that nothing can agree |

`applicable` counts the recordings that tell something, `missing` those that do not, and
`agreeing` the most that have the same values, which are those in `values`.

However many recordings agree, that is no proof. It only tells what these executions did.

## The same code

Images are the same file when their digests are equal, or else their build IDs, UUIDs or
debug identities. Their addresses can differ: an instruction counts as the same when only
the addresses in it moved with the image. An instruction with other bytes at the same
offset is another one, and has a row of its own.

`--by-name` also accepts equal file names. Use it for two versions of a library only when
their code is at the same offsets.

Code outside of images is compared by its address, which can differ between two runs for no
reason.

## The path

Event numbers of two recordings never correspond. What corresponds is found from the
calls and the sequence of instructions: both runs are followed together, and where they
part, the next place that both have is looked for within the same function.

| `kind` | Meaning |
|---|---|
| `added` | Only one side ran something, then both go on in the same way. `a_count` and `b_count` tell which one |
| `changed` | Both ran something else |
| `unmatched` | Nothing tells what corresponds here |
| `interrupted` | A signal or a device interrupted one side. Only with `--all` |
| `unpaired` | A thread without a counterpart |

`offset`, `a_last` and `b_last` are the last instruction that both ran before, which is
often the conditional jump that made the difference.

Threads correspond when they begin at the same place, in the order in which they began, and
CPUs by their number. To choose another pair, name both: `--a-context` and `--b-context`,
or two calls with `--a-call` and `--b-call`. [`calls`](calls.md) lists their numbers.

## Groups

`--a FILE` and `--b FILE` add recordings to a side:

```sh
chernobog-trace compare good-1.rxt bad.rxt --a good-2.rxt --a good-3.rxt --show code --ranges
```

A difference counts when the numbers of all recordings of one side are above those of the
other side. Everything else is `varies`: B is within what the recordings of A have among
themselves. `parts` tells how many recordings of a side have the row, and `least` and
`most` their numbers. Groups have no path.

## Limits

- `calls`, `functions` and `branches` need recordings that tell which instructions follow
  each other. [Older traces](../../reference/chernobog-trace.md#older-traces) do not.
- `values` needs recordings with registers, and `memory` and `strings` those with memory. The
  profiles `standard` and `full` have both.
- Repetitions are not told apart. When a loop ran three times on one side and four times on
  the other, any of the four can be the one that was added.
- The search for the next common place has a limit. `limited` in the summary tells that it
  was reached.
