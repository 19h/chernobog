[← Recordings](README.md) · [Recording functions](../../reference/idc/recordings.md#manage-recordings)

# Attaching a recording

How chernobog connects a recording with the database, and what to do when it does not
find the program.

## In IDA

*Chernobog > Execution Traces* lists the recordings of the database.

1. *Import* opens recordings and older traces of rax. They load in the background, and
   loading can be cancelled. *Attach* offers recordings that other databases use.
2. Look at the state of the mapping, below.
3. *Activate*, or a double click, chooses the recording for all other windows, notes and
   colors.

| Tab of the selected recording | Shows and changes |
|---|---|
| Properties | Name, tags and notes; what was recorded, and whether it is complete |
| Mapping | Where the program of the database is in the recording |
| Scope | The part that is used: window, process, thread or CPU, events |
| Modules | The images that were loaded |

*Timeline* opens its instructions. *Cache* shows what was derived from recordings, and
removes it.

From a script:

```python
from chernobog_trace import TraceSession

recording = TraceSession.current().attach("/path/to/run.rxt")
recording.mapping                              # 'verified'
recording.select(events=range(5000, 9000))     # use only this part
```

The [Python interface](../../reference/python.md) has all functions of a recording.

## The place of the program

chernobog compares the input file of the database with the modules of the recording. The
program may have been loaded anywhere, and you may have moved the database.

| Mapping | Meaning | What to do |
|---|---|---|
| `verified` | A module has the digest of the input file, or its build ID, UUID or PDB ID | |
| `ambiguous` | Several processes or address spaces ran the program | Choose one, or all, in *Mapping* |
| `unmapped` | No module is this file. A module that only has its name is suggested | Choose the module in *Mapping*, or the address where the program was loaded |
| `manual` | You have chosen | |
| `stale` | The file has changed since it was attached | Import it again |

Until the place is known, questions about the database are refused. Questions about the
recording itself still work.

With a wrong choice, nearly all bytes that ran differ from the database. The *code* of each
address says whether they are the `same`, `relocated` because only fixups differ, or
`different`. Different code is never counted for the code in the database: a packed program
or one that changes itself shows up like this. [Code that changes](code.md) lists what ran
instead.

**A machine.** The recording of a kernel does not know its images, unless it was made with
`--record-module`. Choose the base address by hand. The address spaces are those of the
page tables. Which process of the guest used them is not known, so none is shown.

## Where it is kept

The list of recordings of a database, with names, tags, notes and bookmarks, is in a
workspace file of the user, not in the database. If a recording was moved, chernobog looks
for another file with the same contents that it has seen before. The
[reference](../../reference/idc/recordings.md#where-choices-are-stored) has the places.

## Older traces

`rax-user --trace`, `rax-user --mem-trace` and `rax --trace` write text formats with less
data. *Import* and all commands also accept them. Conversion takes a while for a long
trace, so convert it once:

```sh
chernobog-trace import trace.txt -o trace.rxt
```

What each format lacks is in the
[reference](../../reference/chernobog-trace.md#older-traces).
