[← Specifications](../README.md) · [Steps of a function](steps.md) · [Terms](terms.md) · [Records](../../records/symbolic/README.md)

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
| Value | Everything else. The bits that are zero in all rounds are known |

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
lowest address that the function uses for it, and has at least 4,096 bytes.

A call changes only what its result, the registers that it does not keep, and memory have.
These are new values. Whether the function goes on after it is told by the steps.

## Assumptions

Two kinds are those of the [terms](terms.md#places-that-are-apart). There is a third one:

| Assumption | Meaning |
|---|---|
| **outside** | A pointer from elsewhere does not point into the frame |
| **inside** | An index without a known limit stays in the frame |
| **kept** | A call, or a store through an unknown address, leaves this place in the frame alone |

Each one has the exact conditions for which it was used. A condition that was used in one node
has to hold only when this node is executed. All statements of the model hold as long as no
condition is refuted.

## Proof and assumptions

**Proved:** what a loop does not change, by induction over all of its edges, with the rules of
the [terms](terms.md#proof-and-assumptions). An edge is left out only when its condition is
false under the facts of its node.

**Tested:** a function and its model are executed with the same inputs, and after every block
all registers that are still needed, all written bytes, all arguments and the way out are
compared. Random functions have nested loops, loops with several entries, a frame, pointers
that meet, calls and tables of jumps. In half of the runs, nothing from outside points into
the frame. There, only an index that leaves the frame may refute an assumption.

**Assumed:** what the list of assumptions says.

## Limits

- A loop has no closed form. Its variables tell what one round does.
- A choice between many ways makes long terms.
- Memory that never changes, such as a table of constants, counts as unknown unless the user
  of the model supplies it.

## Source and tests

| | |
|---|---|
| Order, dominators and loops | `src/symbolic/explore/graph.cpp` |
| The execution, and what loops change | `src/symbolic/explore/explorer.cpp` |
| Execution of a model with numbers | `src/symbolic/explore/model_machine.cpp` |
| Memory after calls and loops | `src/symbolic/memory/changes.cpp` |
| Test | `chernobog.symbolic_explore`. The option `--long` tries 100,000 random functions, and files or directories with [stored functions](steps.md) are compared the same way. `--show FILE` writes a model |
| Mistakes | [`tests/symbolic_mistakes.py`](../../development/testing.md#mistakes-on-purpose) |
