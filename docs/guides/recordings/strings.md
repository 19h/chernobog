[← Recordings](README.md) · [State](state.md) · [Calls](calls.md)

# Strings

The texts that a program had in memory while it was recorded: decrypted strings, paths,
messages. A text can be on the stack, on the heap or in the image, and it can be gone long
before the end.

Only memory that instructions used is searched. The recording needs memory accesses, as the
[profiles](README.md#record) `standard` and `full` have them.

## The window

*Chernobog > Runtime Strings* lists the texts of the active recording. A text in italics
with `…` at its end is incomplete, and its tip says why.

| Part | Does |
|---|---|
| The lists above the texts | Only texts with a word, in one encoding, or of one thread, function or call. The last two are those of the current event |
| Compare | Adds what the other attached recordings have at the same places |
| The table below | All texts that began at the address of the selected one, and what became of each |
| Context menu | Goes to the first event or the last use, to the memory, to the callers, or to the disassembly |

*Show runtime strings* in the *Chernobog* menu of the disassembly and the pseudocode lists
the texts of the function at the cursor. On data, it lists the texts that were there. The
list then [follows the cursor](timeline.md#follow-the-cursor) to other functions or data. The
tab *Observed strings* of the [evidence workspace](../evidence-workspace.md) has the
recorded texts of its function, too.

## Questions

```sh
T=tests/fixtures/trace/strings.rxt
chernobog-trace strings $T                                  # all of them
chernobog-trace strings $T --text key                       # that contain "key" or "KEY"
chernobog-trace strings $T --within 2                       # that invocation 2 used
chernobog-trace strings $T --memory 0x558123402000          # that were here
chernobog-trace strings $T --complete --least 8 --lifetime  # what became of them
```

The first one prints, without some columns:

```text
event  first  last  text         encoding  address         size  complete  read  written  outside  versions  site            invocation
3      3      7     secret key   utf-8     0x558123402000  10    yes       yes   yes      no       2         0x558123401100  2
9      9      11    Grüne Tinte  utf-16le  0x7f0000100010  22    yes       yes   yes      yes      1         0x55812340100b  1
14     14     14    other words  utf-8     0x558123402000  11    yes       no    yes      no       2         0x558123401100  4
17     17     17    HOME=/root   utf-8     0x7ffe1100      10    no        yes   no       no       1         0x55812340101a  1
```

The first and the third text were at the same address, one after the other.

In IDA, `function` and `memory` take addresses of the database, and each row also has
`database_address` and `database_site`:

```python
trace("strings", 0, function=here())["rows"]        # texts that this function used
trace("strings", 0, text="http", lifetime=True)["rows"]
trace("strings", 0, compare=True)["rows"]           # also in the other open recordings
```

`function` means all invocations of the function, with everything that they called. This is
the quickest way to see what a decryption function returns: ask for the texts of that
function, or of its caller.

## Reading a row

| Field | Meaning |
|---|---|
| `first`, `last` | The first event at which the text was there with its end, and the last one that used a part of it |
| `event`, `site`, `invocation` | The instruction that the row is about: the first one, or the first of those that you [selected](../../reference/chernobog-trace.md#filters) |
| `complete` | It ends with a zero, and the recording shows it |
| `cut` | Only the first 4096 bytes are shown |
| `begin`, `end` | What is next to it: `zero`; `other`, which cannot belong to a text; or `unknown`, when no instruction used that place |
| `read`, `written` | Instructions read or wrote it |
| `outside` | Something else than an instruction wrote it, such as a system call |
| `versions` | Number of different texts that began at this address |
| `changed`, `changed_by`, `mapped` | With `lifetime`: when the memory changed after the last use, what did it, and what was mapped there |
| `call`, `database_call` | With `function`: the instruction of this function that was running. That is often a call |
| `others` | With `compare`: the `state` in each other recording, below |

| `state` | In the other recording |
|---|---|
| `same` | The same text is at the same place of the program. For memory outside of the program, it is anywhere |
| `different` | Another text is there |
| `elsewhere` | The same text is at another place |
| `missing` | It is not there |
| `unknown` | That recording has no memory |

## What counts as a text

- At least 4 characters, or 8 when no zero follows. UTF-8, UTF-16LE and UTF-16BE.
- It must look like something that people write. Numbers, addresses and tables that only
  look like characters are left out. This is a guess, so a random password can be missing,
  and a few numbers can remain.
- `begin` is often `unknown`: a function that reads a string from its start tells nothing
  about the byte before it.
- A text that is built in several steps counts from the event that completed it.

A text in this list was in memory, at this time, in this execution. That a function used it
as a string is not claimed. The list changes neither the database nor the pseudocode.

For a function that you cannot record, [emulation](../../specifications/emulation/strings.md)
can find strings with made-up arguments.
