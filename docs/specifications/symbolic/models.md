[← Specifications](../README.md) · [Steps of a function](steps.md) · [Terms](terms.md) · [Text of functions](text.md) · [Records](../../records/symbolic/README.md)

# Models of functions

What a whole function does, for every input: which way it takes under which conditions, what
it calls and stores, and what registers and memory have in the end. A model is made from the
[steps](steps.md) of the function, and everything in it is a [term](terms.md). This part uses
neither IDA nor recordings.

## Form

This is the loop of `digest` in `tests/fixtures/symbolic/obfuscated.c`, compiled without
optimization. It has the same model for every `size`:

```text
node 1
  store (add rsp 0xfffffffffffffff4) 0x811c9dc5
  to 3 if 0x1
    slot1@3 = 0x811c9dc5
    rounds@3 = 0x0
node 2
  fact (below (extract 0:32 rounds@3) (extract 0:32 rsi))
    #338 = (zero-extend:32 (load:8 memory (add rdi (zero-extend:64 (extract 0:32 rounds@3)))))
    #355 = (xor slot1@3 #338)
    #389 = (multiply #355 0x1000193)
  store (add rsp 0xfffffffffffffff4) #389
  back to 3 if 0x1
    slot1@3 = #389
    rounds@3 = (add rounds@3 0x1)
node 3
  variable slot1@3 at (add rsp 0xfffffffffffffff4)
  variable rounds@3
  to 2 if (below (extract 0:32 rounds@3) (extract 0:32 rsi))
  to 4 if (not (below (extract 0:32 rounds@3) (extract 0:32 rsi)))
```

The source has `(h | b) - (h & b)` where the model has `xor`. The other stores and variables
of the function are left out here.

| Part | Meaning |
|---|---|
| Node | A block of the function. Some can turn out not to be reached |
| Fact | A condition that holds whenever the node is executed |
| Effect | A store, or a call with its target, arguments and results, in their order |
| Edge | A way to another node, with its condition. Exactly one way out of a node has a condition that holds |
| Leave | A return, or a jump to an address outside the function |
| Variable | A value that begins anew at the start of a loop. Every edge to the node gives it its next value |

## Loops

The function is executed once, each block after those that lead to it. Where ways meet, a
value is a choice between them. A loop is never repeated:

1. At first, nothing counts as changed by the loop.
2. At the end of a round, every register and every place that the loop writes to is compared
   with its value at the start of the round. What differs gets a variable.
3. The function is executed again, until nothing differs that has no variable.

What is left without a variable is then the same in every round. This is a proof by
induction: it holds before the first round, and if it holds at the start of a round, it holds
at the end.

| Variable | For |
|---|---|
| Rounds | A value to which each round adds the same number. The number of rounds before this one describes it |
| Distance | An address in the same object in every round |
| Value | Everything else. The bits that are zero in all rounds are known, and for small numbers the first and the last one that is possible |

The first and the last possible number are compared after every pass, like everything else.
They are given up when they change a third time, or when there are more than 4,096 numbers
between them.

A loop that execution can enter in several places has no first round. There, every edge counts
as one that ends a round.

A place without a variable, such as an array that the loop fills, belongs to the memory of the
loop: nothing is known about what it has.

After 40 passes, everything that changes is a value without a limit, so that less can differ.
A function that is not finished after 80 passes has no model.

## Memory and calls

| Memory | After a call or a loop that writes through an unknown address |
|---|---|
| The frame of the function | Is the same, except for what somebody else can have the address of |
| Registers that the function has saved for its caller | Are the same, when the called function keeps them |
| Everything else | Can be different |

An address of the frame is given away as an argument, or when it is stored where others can
read it. All bytes of the frame from there on count as given away. The frame begins at the
lowest address that the function uses for it, and has at least 4,096 bytes. When a variable is
given away, so are the addresses that it gets on each way to its node, and those of other
variables that it gets its value from.

The database can know fewer arguments than the function has. An address of the frame is also
given away when a call finds it in another register that the architecture uses for arguments:

| Architecture | Registers |
|---|---|
| x86-64 | RDI, RSI, RDX, RCX, R8 and R9 |
| i386 | EAX, EDX and ECX |
| AArch64 | X0 to X8 |
| AArch32 | R0 to R3 |
| RISC-V 64 | A0 to A7 |

A register that the call preserves does not count, such as RDI and RSI on Windows.

A call changes only what its result, the registers that it does not keep, and memory have.
These are new values. Whether the function goes on after it is told by the steps.

A load from [memory that never changes](steps.md#memory-that-never-changes) is a number when
its address is one. No store and no call matters for it.

### A function in the place of its calls

`insert_function` copies the blocks of a called function to each of its calls. The processor
puts the address behind the call on the stack, and the copy does the same. It returns to the
address that it finds there, as the function does. So when a function changes where it
returns to, the model shows that.

Calls inside the copy stay calls. So does every call when the function is not known, when it
ends with a jump to another function, or when the instruction of the call does something else
afterwards.

## Jumps through tables

The target of such a jump is a load whose address has an index. When the range of the index is
known, each of its values is tried. What the load gives then is an address, so the condition of
a way is a condition for the index:

```text
  to 2 if (or (equal register16@1 0x0) (equal register16@1 0x2) (equal register16@1 0x4))
  to 3 if (or (equal register16@1 0x1) (equal register16@1 0x5))
  to 4 if (equal register16@1 0x3)
```

The same works for a target that is a choice between addresses. When the values cannot be
listed, or one of them is no target that IDA knows, the jump can also leave the function. The
model says so, with the condition.

## Ways that are impossible

The rules for terms decide many conditions. For the others, there is a question with all facts
about the same inputs: can this condition hold? A [search](terms.md#questions) looks for a
solution first, and Z3 answers what is left. This is a function of the test, where the second
bit of a square decides whether block 2 is executed:

```text
node 1
  variable rounds@1
  to 3 if 0x1
  never to 2, when (extract 1:1 (multiply r1 r1))
```

Without block 2, the model is made again. Here that turned a value without a limit into a
number of rounds. This goes on until nothing more is impossible.

When only one way is left, its condition always holds, and that is a fact for what follows. The
rules did not know it before the proof, so the model keeps it. In this function, the limit for
the index of a table follows from its square:

```text
node 1
  fact (below (multiply (zero-extend:64 (extract 0:8 r0)) (zero-extend:64 (extract 0:8 r0))) 0x10)
  to 2 if 0x1, so (below (extract 0:8 r0) 0x4)
  never to 7, when (not (below (extract 0:8 r0) 0x4))
```

Only the answer "impossible" removes a way. In the end, all of these proofs are made again in
the last model. That is enough, because the first impossible way that an execution took would
contradict its proof. Z3 has 2 seconds for all questions about a function. What is not
answered by then stays, and counts as unknown. So do conditions that have more than 20,000
terms together with their facts.

A program that always runs at the same addresses can compare them with numbers, or with each
other. For such a program, the questions say so. The steps of a function tell which kind it
is.

## Inputs that take a way

Z3 could not exclude the ways that are left. That does not say that execution ever takes them.
An input shows that it can:

1. Paths from the start to the way are followed in the order of their length. Each condition
   on a path is written with what the function had at its start, and with what calls and the
   processor gave it on the way.
2. A search, and then Z3, looks for numbers for which all of these conditions hold.
3. The model is executed with them. The input counts only when it takes the way, when no
   assumption is refuted before it, and when nothing is written to memory that never changes.
   Otherwise, what was missing becomes a condition, and the search goes on.

An input that was found for one way often takes others, and it is where the paths to the next
ones begin. All ways have their turn with a small part of the limits first.

Registers and memory of an input can be unusual ones, such as a pointer to the address 0. What
a call returns is chosen, too. Whether the called function can return it is not known, so the
input tells for which calls it was chosen.

Some ways have no input:

| Reason | Meaning |
|---|---|
| `undecided` | On every path, something decides that nobody can choose: a flag that the processor leaves undefined, or an operation that has only a name |
| `no path` | Every path was excluded, for the stack pointer and the place of the program that the search uses |
| `limit` | The time was over, a question was too hard, or there were too many paths |

None of them removes a way.

## Loops that choose what comes next

Some protectors put all blocks of a function into one loop, where a number chooses the next
one. The order of the blocks comes back when the loop has a copy for each of these numbers:

1. The registers and places in the frame that decide about the next block are found, with
   those that they are calculated from. They have to get their values from a finite list: a
   constant, a choice, an entry of a table, or a calculation with others of them.
2. Every value is followed through one round. That gives the values for the next one.
3. Each way to the start of the loop compares the values, and goes to the copy for them. When
   no copy fits, it goes to the loop as it was.

The third step makes the new function equal to the old one whatever the first two have found.
Then the ways that are impossible disappear. When the old loop can still be reached, the list
was not complete, and the loop stays as it was.

An ordinary loop is not split. Its blocks would get more copies than there are blocks: at most
half as many more are allowed, without the blocks that only choose. Inner loops have their
turn after the outer ones.

## When the time is over

All of this can have a deadline. What is there by then is right for every input, and only
tells less:

| Missing | Result |
|---|---|
| Answers about ways | The ways stay, and count as unknown |
| A model without the ways that were proved to be impossible | The last model in which every way that is left out has its proof. It can still have ways that are [called impossible](#labels) |
| Loops that are split | The loops stay as they are |
| The first model | A quick one takes its place |

A quick model has a value without a limit wherever ways meet, for each register that one of
them can change there. These places follow from the graph alone: they are the dominance
frontiers of the blocks that write the register. So few passes are needed, no choice gets
long, and there are no questions. The rules of the terms still leave out ways.

Somebody can also cancel the work at any time, from another thread. Then there is no result.
A question that Z3 works on ends, too. Z3 forgets an interrupt that comes while it is about to
begin, so the interrupt is repeated every 10 milliseconds until the question has ended.

## Assumptions

Two kinds are those of the [terms](terms.md#places-that-are-apart). There are two more:

| Assumption | Meaning |
|---|---|
| **outside** | A pointer from elsewhere does not point into the frame |
| **inside** | An index without a known limit stays in the frame |
| **kept** | A call, or a store through an unknown address, leaves this place in the frame alone |
| **registers** | A called function leaves registers alone that are neither results nor registers that it can change |

The last kind follows from the calling convention, and every model with a call has it. Only
registers on which something depends are listed: a later store, a call, a way, or a result.
Nothing is said about the others. So the value of a register that the function never uses can
change in a call, although the function hands it on to its caller.

Each of the other kinds has the exact conditions for which it was used. A condition that was used in one node
has to hold only when this node is executed. All statements of the model hold as long as no
condition is refuted.

## Comparison with recorded calls

A model says what the function does for every input. A
[recording](../../guides/recordings/README.md) has what it did for some of them. Each recorded
call is followed through the model, from its first instruction to its return:

| Compared | With |
|---|---|
| After every block, all registers that the code still needs | The recorded ones |
| Every byte that the function stores, and that it stores nothing else | The recorded writes |
| The target of a call, and its arguments in registers | Those with which the call was executed |
| The way to the next block, or out of the function | The next recorded instruction |
| Facts and assumptions | They have to hold |

The values of the recording are used for what the model cannot know: results of calls, and
what memory has afterwards. Memory that the function reads first has the value that somebody
wrote or read there before, as far as the recording tells.

A value can also stay unknown, and then the comparison says where, and why:

| Reason | Meaning |
|---|---|
| `cpuid.rax`, `fadd.64` and others | The result of an operation that has only a name |
| `undefined` | A flag that the processor leaves undefined |
| `x87_status`, `fnstcw`, `ymm0` and others | Something that the steps do not have, or a register that the recording lacks |
| `memory that nobody has read or written` | The recording does not have it. The model can also be wrong, and read at another address |
| `changed by a called function` | A called function has changed a register that it should have kept, and nothing depends on it. From there on, registers on which nothing depends are not compared when they are different |

When the way out of a block depends on such a value, the next recorded instruction tells which
way it was. The values of registers and memory that were unknown are then taken from the
recording, too, so that the rest of the call can be compared. A call is not followed any
longer when a called function never comes back, when the function was interrupted, or when an
assumption does not hold.

Without registers or memory accesses, calls cannot be followed, and the comparison says so.
The executed instructions are still counted, so that the lines have
[labels](#labels). The model itself uses nothing from a recording.

A recording can leave out functions. A call of one of them is over when execution is at the
address behind it with the same stack pointer, and did not call from the same place before.
A return into code that is left out ends the call.

No part of a model depends on a recording. The comparison can only show that a model is
wrong. It cannot remove a way that no recorded call took.

A model for [some values of inputs](text.md#values-of-inputs) is only compared with calls
that had them:

| Input | What the call had |
|---|---|
| A register, or the stack | The recorded registers at the start, and memory below |
| Data at the start | What the call read there before anybody could change it. Otherwise what was there before the call, when the [state of memory](../../guides/recordings/state.md) in the recording is certain |
| Data for all the time | The same, and every later access of the call itself has the value, too |

A call where the recording does not tell is counted, and not used. Of more than 2,000 calls,
as many are asked, with the same distance between them. Labels then say that there can be
more.

### Recorded ways

Not every call can be followed when there are millions. The addresses of all executed
instructions are compared instead, for the whole recording: the last instruction of a block,
and the one that the same thread executed after it. After a call, the first instruction of the
next block counts.

This counts every way exactly that is the only one between two addresses. Copies of a block
have the same addresses, and so have the parts of an instruction that repeats itself. There,
the calls that were followed tell the way. When a recording has a step that none of them
shows, another call is followed that has it.

A step between two addresses for which the model has no way refutes the model. So does a block
that was executed although nothing leads to it. Every proof that a way is impossible is
compared with every recorded execution in this way.

### Labels

Each way has one of four labels:

| Label | Meaning |
|---|---|
| `recorded` | At least one recording shows it, with how often, and the event of the first time |
| `proved` | No recording shows it, but there is [an input](#inputs-that-take-a-way) that takes it |
| `unknown` | Neither of them, with the reason |
| `impossible` | Z3 has proved it. Only a model that is [not complete](#when-the-time-is-over) still has such a way. A recorded call that takes it refutes the model |

A block has the best label of the ways that lead to it, and it was recorded as often as all of
them together. The start of the function is recorded when one of its calls is. Without a
recorded call it is `proved`, because anybody can call the function.

A label is uncertain when a recording can have the way but does not tell, because its addresses
are those of another way. [Lines of the text](text.md#labels-of-lines) have labels, too.

## Proof and assumptions

**Proved:** what a loop does not change, by induction over all of its edges, with the rules of
the [terms](terms.md#proof-and-assumptions). An edge is left out only when its condition is
false under the facts of its node, by these rules or by Z3.

**Tested:** a function and its model are executed with the same inputs, and after every block
all registers that are still needed, all written bytes, all arguments and the way out are
compared. All facts have to hold. Random functions have nested loops, loops with several
entries, a frame, pointers that meet, calls and tables of jumps. In half of the runs, nothing
from outside points into the frame. There, only an index without a limit may refute an
assumption. It can lead out of the frame, or to a saved register whose address is given away
that way.

The same functions are tested again without what is impossible. Random functions whose blocks
were put into one loop get their order back. In all of them where a register has the number,
no block has to go through the loop anymore. The split function and the one in a loop execute
the same blocks, with the same registers after each one.

A random function with calls of another one, which can also call itself, is executed with and
without copies. Registers, memory, calls and the way out are the same.

The functions of `samples.c` are compared with their source, without optimization and with it.
For those without loops, Z3 proves that the result is the same for every input, and that
nothing else can happen. It also proves one round of a loop over a buffer. Loops in loops are
executed next to the source, with random sizes and with buffers that share bytes.

Models of whole programs are [compared with recordings](../../records/symbolic/MODELS.md).

The models of eight functions were compared with three recordings of their program. Then one
step of the code was changed at a time, and a model made from it. 430 of 585 such models
contradict a recorded call. The others have the same result for the recorded inputs, such as
an overflow that never happens.

Every input that was found for a way of a random function is also given to the function itself,
which takes the same ways. Random inputs take a way for which none was found in about 1 of 100
cases. In the functions with recordings, every recorded way also has an input, which was found
without the recordings. Each recorded way was then called impossible, one at a time, and a
recording refuted that whenever no other way leads to the same block.

The work on every random function is also stopped at a random place, and the result is executed
like all others. For half of them, this is done twice. Both results have the same text, the same
assumptions and the same answers about ways, and one that says that it is complete is the same as
without a deadline. Every way that a stopped description calls impossible is proved again. The
search for inputs is stopped the same way, and other threads cancel the work at random times.

**Assumed:** what the list of assumptions says. An input with results of calls is a proof only
when the called functions can return them.

## Limits

- One thread executes the function. When another one changes memory meanwhile, a way can be
  taken that the model calls impossible, or for which no input is found. An example is the
  second round of a loop that repeats an exchange until nobody disturbs it.
- When several functions share code, each of them counts all executions of it.

- A loop has no closed form. Its variables tell what one round does.
- A choice between many ways makes long terms.
- The index of a table needs a limit that follows from the code. Compilers leave the check out
  when the source excludes other values, and then the jump can go elsewhere.
- A loop whose number is in the frame stays when the function stores with an index or gives
  away an address, and the number could be changed that way.

## Source and tests

| | |
|---|---|
| Order, dominators and loops | `src/symbolic/explore/graph.cpp` |
| The execution, and what loops change | `src/symbolic/explore/explorer.cpp` |
| The values of an index | `src/symbolic/explore/cases.cpp` |
| Questions about ways | `src/symbolic/explore/ways.cpp` |
| Copies of loops | `src/symbolic/explore/split.cpp` |
| A function in the place of its calls | `src/symbolic/explore/insert.cpp` |
| All of it, until nothing changes | `src/symbolic/explore/describe.cpp` |
| Execution of a model with numbers | `src/symbolic/explore/model_machine.cpp` |
| Inputs that take a way | `src/symbolic/explore/witness.cpp` |
| Memory after calls and loops | `src/symbolic/memory/changes.cpp` |
| Recorded calls | `src/symbolic/recordings/recorded_calls.cpp` |
| Their comparison with a model | `src/symbolic/recordings/function_check.cpp` |
| Recorded ways | `src/symbolic/recordings/recorded_ways.cpp` |
| Labels | `src/symbolic/recordings/labels.cpp`, and `src/symbolic/recordings/view_labels.cpp` for a view |
| Test with recordings | `chernobog.symbolic_functions`. The option `--missed` lists changed steps whose model does not contradict a recording. `chernobog_symbolic_check --models` compares [other programs](../../development/testing.md#models-of-functions-against-recordings) |
| Test | `chernobog.symbolic_explore`. The option `--long` tries 100,000 random functions, and files or directories with [stored functions](steps.md) are compared the same way. `--show FILE` writes a model. `--time` only makes them and tells how long it took, with `--describe` also without what is impossible. `--questions` after that tells how long each question took, and how it was answered. `--witnesses COUNT` searches inputs for the ways of so many random functions, and `--show-witnesses SEED` tells for one of them which way has none |
| Test with sources | `chernobog.symbolic_samples`, for [`samples.c`](../../../tests/fixtures/symbolic/README.md) |
| Mistakes | [`tests/symbolic_mistakes.py`](../../development/testing.md#mistakes-on-purpose) |
