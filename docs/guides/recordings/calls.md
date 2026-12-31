[← Recordings](README.md) · [Timeline](timeline.md) · [State](state.md)

# Calls

Who called whom, how each call ended, and with which arguments.

## The window

*Chernobog > Execution Calls* shows the calls around the event that it shares with the
[timeline](timeline.md).

| Tab | Shows |
|---|---|
| Callers | The invocations that were running at this event, the innermost one first, with arguments and results |
| Tree | What each invocation called, in the order of execution. The invocations that were running at the event are bold. *Show the current event* opens the tree down to it |
| Function | Which code called a function and what the function called, with the number of calls. Opened, a row lists the single places. *Graph* draws the calls around it, up to 150 functions |

*Show recorded callers* in the *Chernobog* menu of the disassembly and the pseudocode opens
the last tab for the function at the cursor. The tab then
[follows the cursor](timeline.md#follow-the-cursor) to other functions, also to those that
never ran. With *The function of the current event* checked, as it is at first, it shows the
function of that event instead.

The column *End* is in italics for everything that is not a call with a certain return. The
line below the tables says [why](#how-far-to-trust-it).

*Use only this* limits all windows, and all questions about this recording, to the events of
the selected invocation. The colors of the coverage, the notes in the pseudocode and the
lists of values then belong to this one call. *Use everything* removes the limit. *Compare
it as A* and *B* [compare](compare.md) two invocations, also of different recordings.

## Questions

```sh
T=tests/fixtures/trace/calls.rxt
chernobog-trace calls $T                             # where threads began
chernobog-trace calls $T --at 10                     # the callers of event 10
chernobog-trace calls $T --by 1                      # what invocation 1 called
chernobog-trace calls $T --address 0x558123401100    # how execution came to a function
chernobog-trace calls $T --count                     # how often each call was made
```

The second one prints a call stack, without some columns:

```text
invocation  caller  depth  kind   end         certain  call  site            first  address         last
4           1       1      call   left        yes      9     0x558123401008  10     0x558123401200  16
1           -       0      start  unfinished  yes      -     -               0      0x558123401000  23
```

In IDA, functions are those of the database, and arguments follow their types:

```python
trace("calls", 0, address=here())["rows"]                       # callers of this code
trace("calls", 0, at=1200, values=True)["rows"]                 # call stack with arguments
trace("calls", 0, count=True, functions=True)["rows"]           # call graph with counts
```

Counts join the calls of a kernel, or of another module of a machine, from all address spaces.
Code outside of modules is counted for each address space, and `space` tells which one it is.

`values` adds `arguments` and `result`, as far as the function has a type, a value is in one
register or on the stack, and the recording has it.

## Invocations

An *invocation* is one run of a function, from its call until execution comes back behind
the call. Its number is always the same for the same recording.

| Field | Meaning |
|---|---|
| `call`, `site` | Event and address of the call |
| `first`, `last`, `next` | First and last event of the invocation, and the next one of its caller |
| `instructions`, `own` | Number of instructions, with and without those of called functions |
| `calls` | Number of calls that it made |
| `kind` | `call`; `start`: the call is not in the recording; `system`: a system call of a machine; `handler`: a signal, exception or interrupt |
| `entered` | Other functions that it went on in by a `jump`, as with a tail call |
| `reached` | Where a call really arrived after an import stub |
| `emulated` | The name of a function that the emulator carried out itself |

| `end` | How it was over |
|---|---|
| `returned` | Execution came back behind the call |
| `left` | It went on elsewhere and never came back, as after `longjmp` |
| `left-out` | Instructions are missing before it could come back |
| `ended` | The thread or the process ended |
| `unfinished` | The recording ended |

## How far to trust it

The calls are found from the addresses that execution came to, and from the stack pointer.

- `certain` is `no` when more than one explanation fits, and `reason` tells why.
- `mixed` occurs in recordings without registers. Something in the invocation returned to a
  place from which nothing was called, so a part of what it seems to have done can belong
  to others.
- The recording must tell which instructions followed each other. The older traces of rax do
  not, so they have no calls.

Observed calls are not added to the references of the database.
