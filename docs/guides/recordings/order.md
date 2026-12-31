[← Recordings](README.md) · [Checking conclusions](consistency.md) · [MBA synthesis](../../specifications/mba/synthesis.md)

# What is examined first

The solver simplifies expressions one after the other, usually the most complicated one first,
and has a [limit of time](../../specifications/mba/README.md#time) for each function. What it does not
reach stays complicated. An attached recording can tell it where to begin: with the code that
has run, or where a conclusion is already known to be wrong.

This only changes the order. Every result still needs its own proof, with the same solver,
the same limits and the same conditions, and no value of a recording is part of one.

## Choose the order

*Runtime settings… (Chernobog)* in the pseudocode menu has *Prioritize from execution
traces*. In a script:

```python
trace("priority", mode="disagreements")
```

| Mode | Comes first |
|---|---|
| `off` | Nothing. This is the default, and the order is the same as without recordings |
| `observed` | Expressions of instructions that a recording has executed |
| `disagreements` | Expressions of instructions about which a recording [refutes a conclusion](consistency.md), then the rest of their block |

All attached recordings count whose program is [known](attaching.md). The mode applies to the
next decompilation of a function. Expressions with the same reason keep their usual order.

## See what happened

```python
answer = trace("priority", function="0x1026")
print(answer["prioritized"], "of", answer["checks"], "first,", answer["unresolved"], "not finished")
for row in answer["rows"]:
    print(row["order"], row["database_address"], row["reason"], row["event"], row["result"])
```

```text
7 of 13 first, 0 not finished
0 0x1043 disputed 16 unchanged
1 0x1041 near-dispute 16 unchanged
2 0x103e near-dispute 16 unchanged
3 0x102a near-dispute 16 unchanged
4 0x102d near-dispute 16 unchanged
5 0x10a1 usual None proved
6 0x1075 usual None proved
```

The other rows are left out. In this example, the instruction at `0x1043` reads a variable
that chernobog has taken for a constant. `says` has this conclusion, and `event` is where the
recording refutes it: give it to the [other questions](state.md).

| `reason` | Meaning |
|---|---|
| `disputed` | A recording refutes a conclusion about this instruction, or about memory that it reads |
| `near-dispute` | The same for another instruction of the block. `cause_address` tells which |
| `observed` | A recording has executed it. `event` is the first time |
| `usual` | No recording has a say |

| `result` | Meaning |
|---|---|
| `proved` | A simpler form was proved |
| `unchanged` | It was examined to the end, and stays as it is |
| `unresolved` | The time was over first, or the solver did not know. [More time](../../specifications/mba/README.md#time) can help |

The decompiler works in several stages. A row is about all of them: `times` counts how often
the solver has looked at the expression, and `result` is the best of these results.

`omitted` tells why recordings had no say: none is attached, one is not loaded yet, its place
in the program is not known, or asking it took too long.

The tab *Solver order* of the [evidence workspace](../evidence-workspace.md) shows the same for
one function.

## The same order each time

By default, asking the recordings may take 250 milliseconds before each decompilation.
Afterwards, the usual order is used. And the conclusions of the decompiler, which can be
refuted, are those of its last look at the function.

For tests, `trace("priority", deterministic=True)` waits for the recordings, and only uses
conclusions that do not depend on what was decompiled before. The order then depends on the
program, its recordings and the mode only.

## Limits

- Only the [synthesis with the solver](../../specifications/mba/synthesis.md) has such an
  order, and only in microcode. Unflattening, the native analysis, the rule catalog and the
  pseudocode passes examine everything they can in an order of their own.
- When the time is not enough for all expressions, another order simplifies others. When it is
  enough, the results are equivalent, but one can be written as `x + y` and the other as
  `y + x`.
- `disagreements` needs conclusions. Before the first decompilation of a function, only those
  of IDA and of the [native analysis](../../specifications/x86/README.md) are there.
- Claims about texts and about calls that do not return are not used, because the whole
  recording must be read for them.
