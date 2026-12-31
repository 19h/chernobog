[← Recordings](README.md) · [Coverage](coverage.md) · [Calls](calls.md)

# Comparing recordings

What was different in the second run: which code only one of them ran, which branches went
another way, which functions were called more often, and where both parted for the first
time.

Side A is the first recording and side B the second one. Each side can also be a group of
recordings, or only a part of a recording: a window, a thread, some events or one call.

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

| `--show` | Rows |
|---|---|
| `images` | Images of both sides, and why copies are taken for the same file |
| `code` | Instructions with the number of executions. `--ranges` joins neighbours that differ in the same way |
| `branches` | Conditional jumps that both sides ran, with how often each was taken |
| `calls` | Which places each instruction called |
| `functions` | Calls of each function, and the instructions that it ran without those of others |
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
- Repetitions are not told apart. When a loop ran three times on one side and four times on
  the other, any of the four can be the one that was added.
- The search for the next common place has a limit. `limited` in the summary tells that it
  was reached.
