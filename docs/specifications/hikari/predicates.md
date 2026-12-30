[← Hikari](README.md) · [Flattening](flattening.md) · [Data](data.md) · [MBA rules](../mba/rules.md)

# Opaque predicates

Conditions that always have the same result, and the blocks that are never reached
because of them. This page covers how such a condition is recognized in microcode and in
AArch64 instructions, what is removed, and when a condition stays. The last part covers
blocks that were split without any condition.

| Pass | Works on | Before it changes anything | Default |
|---|---|---|---|
| [Conditional jumps](#conditional-jumps) | The jump at the end of a block, at `MMAT_LOCOPT` | Evaluation or solver proof. One form is matched by shape | On |
| [Conditions as values](#conditions-as-values) | Comparisons and `!` in any expression, at every maturity | Solver proof of each result | On |
| [Constants in one block](#constants-in-one-block) | The jump at the end of a block, in global optimization | Evaluation | On |
| [Constant switch](#constant-switch) | `switch` in the pseudocode | The selector is a number | On |
| [AArch64 branches](#aarch64-branches) | `B.cond`, `CBZ` and `CBNZ` in the database | Evaluation | Off, `CHERNOBOG_NATIVE_OPAQUE` |

The passes that are on run whenever chernobog processes a function. No option turns off
a single one. Conditions on x86 flags have native passes of their own, which run before
these: [flags](../x86/flags.md).

## Conditional jumps

### Form

```c
if ( ((x * (x + 1)) & 1) != 0 )        // always false
if ( y < 10 || x * (x + 1) % 2 == 0 )  // always true
if ( 3 > 5 )                           // after constants are known
```

### Admission

The jump compares integers and goes to a block. These methods are tried in this order,
and the first one that answers counts:

| Method | Admits | Evidence |
|---|---|---|
| Constants | Both sides contain only numbers | Evaluated |
| Even product | `x * (x + 1) % 2` as a remainder, compared with a number | **Matched by shape.** The identity holds for every integer width |
| Global variables | Everything is a number or a global variable in memory without write permission | Evaluated with the bytes in the database |
| Solver | Everything else that the solver models | Proved: the opposite result is impossible for every input. 1 second for a question |

The solver treats loads, calls, floating point and instructions that it does not know as
values that can be anything. A condition is removed only if it is constant for all of
them. So a predicate on writable globals is removed when it does not depend on their
values, and stays when it does.

If [emulation](../emulation/README.md) saw the condition with the opposite result, the
answer of the solver is dropped. The log then has `Concrete counterexample vetoed
universal predicate claim`. The first three methods are not compared with emulation.

### Effect

The conditional jump becomes a `goto` to the block that is always reached. The other
block stays in the graph. Hex-Rays removes it when nothing else jumps there.

### Example

The function compares `x * (x + 1) & 1` with zero and calls `bogus` when it is not zero.
With `CHERNOBOG_DISABLE=1`:

```c
__int64 __fastcall parity(unsigned int a1)
{
  if ( ((((_BYTE)a1 + 1) * (_BYTE)a1) & 1) != 0 )
    bogus(a1);
  return a1 + 1;
}
```

With chernobog:

```c
__int64 __fastcall parity(int a1)
{
  return (unsigned int)(a1 + 1);
}
```

The form of Hikari with two writable globals, without and with chernobog:

```c
__int64 __fastcall global_rw(unsigned int a1)
{
  if ( (unsigned int)y_rw >= 0xA && ((((_BYTE)x_rw + 1) * (_BYTE)x_rw) & 1) != 0 )
    bogus(a1);
  return a1 + 5;
}
```

```c
__int64 __fastcall global_rw(int a1)
{
  return (unsigned int)(a1 + 5);
}
```

Two functions of the same test stay as they are:

```c
__int64 __fastcall square(unsigned int a1, int a2)
{
  if ( a2 * 7 * a2 - 1 == a1 * a1 )
    bogus(a1);
  return a2 ^ a1;
}

__int64 __fastcall global_rw_value(unsigned int a1)
{
  if ( x_rw > (unsigned int)y_rw )
    bogus(a1);
  return a1 + 9;
}
```

The first condition is never true for 32-bit numbers, but the solver did not prove it.
The second one depends on the values in writable memory.

## Conditions as values

### Admission

A comparison that produces 0 or 1, a logical *not*, or the carry or overflow of an
addition. It can be a part of a larger expression. The operands have 1, 2, 4 or 8 bytes.
Floating point is excluded.

23 rules propose a result. The first one that fits decides:

| Group | Conditions | Rules |
|---|---|---:|
| A value and itself | `x == x`, `x != x`, and the signed and unsigned `<`, `<=`, `>`, `>=` | 10 |
| Identities | `(x & ~x) == 0`, `(x \| ~x) != 0`, `(x ^ x) == 0`, `(x ^ x) != 0` | 4 |
| Always true or false | `(x \| 1) != 0`, `(x & 0) == 0`, `(x \| -1) != 0`, unsigned `x < 0`, unsigned `x >= 0` | 5 |
| Constants | Two numbers, `!0`, `!1` | 3 |
| Solver | Any other comparison | 1 |

### Effect and proof

The comparison becomes 0 or 1. **Every result is proved** by the solver for the actual
expression, also when a rule with a fixed pattern proposed it. The proof is the same as
for [MBA rules](../mba/rules.md). If it does not succeed, the expression stays.

In the verbose log:

```text
[Predicate] Simplified set* at … to 1
```

## Constants in one block

After global optimization, a conditional jump can depend on a register or a stack slot
that was set to a constant earlier in the same block. The pass computes these values in
the order of the instructions and evaluates the jump. It does not look at the blocks
before. The jump becomes a `goto`, or is removed.

A call makes all registers unknown. A stack slot is used only if its address is not
taken anywhere in the function. The verbose log has
`Simplified … same-block constant branches`.

## Constant switch

A `switch` in the final pseudocode is replaced by the body of its case, or of its
`default`, when the selector is a number, or the address of a global object that is
converted to a number.

It stays when there is no matching case and no `default`, or when the case can continue
into the next one: a case that is not the last one has to end in `break`. A second
`break` inside the body, for example in an `if`, is **not checked**. After the
replacement, it leaves the loop around the `switch`, if there is one.

The Output window has one line for each function with a `switch`:

```text
[ctree_switch_fold] summary function=… inspected=… proved=… rewritten=… rejected={…}
```

## AArch64 branches

### Admission

`CHERNOBOG_NATIVE_OPAQUE=1`. The pass runs over all functions of the database, once,
after auto-analysis or before the first decompilation. `chernobog_native_opaque()` runs
it again. `CHERNOBOG_DISABLE=1` turns it off.

| Part | Condition |
|---|---|
| Branch | `B.cond`, `CBZ` or `CBNZ` at the end of a basic block, to a target in the same function. Not `TBZ` and `TBNZ` |
| Values | Every value that the condition needs is computed **in the same basic block** from constants |
| Operations | Moves, address computation, `ADD`, `SUB`, `MUL`, `UDIV`, `AND`, `ORR`, `EOR`, `BIC`, `ORN`, `EON`, `MVN`, `NEG`, `CMP` and `CMN`, and loads and stores |
| Memory | Constant scalars as [data](data.md) defines them. That includes writable memory when `CHERNOBOG_WRITABLE_CONST` admits it |

There is no solver here. A condition such as `x * (x + 1) & 1` stays when `x` is an
argument.

### Effect

A branch that is always taken becomes `B`. One that is never taken becomes `NOP`. The
references that are no longer true are removed. The bytes are written with the patch
mechanism of IDA, which keeps the original bytes, and the comment has the original
instruction:

```text
NOP; DEOBF: reversible native constant predicate; original=0x35000068; result=fallthrough; scalar_proofs=0
```

This was a `CBNZ W8` after `W8 = 3 * (3 + 1) & 1`. `scalar_proofs` counts the values
that were read from memory. The result is proved for the bytes in the database. With
`CHERNOBOG_WRITABLE_CONST`, it also depends on the assumption of that option.

## Split blocks

Some obfuscators cut a block into many small ones that are connected by `goto`. The pass
runs when more than 30% of the blocks have at most two instructions, the last one a
`goto`, and four of them form a chain without another way in. It does nothing in
functions with a damaged stack pointer. The merge itself is a function of Hex-Rays. It
runs here so that the later passes at `MMAT_LOCOPT` see the merged blocks.

## Limits

- One condition is looked at without the conditions before it. These passes do not find
  that `x > 3` is true after `x > 5`. On x86-64, a native pass finds some
  [correlated branches](../x86/early-hexrays.md).
- Memory without write permission counts as constant. So does a segment for which IDA
  knows no permissions. A program that changes the permissions and writes there is not
  recognized.
- A value from a loop or from another function is unknown.
- When the solver has no answer in time, nothing is changed and nothing is logged.
- `src/deobf/rules/jump_rules.h` defines ten rules for jumps. No pass uses them.

## Source and tests

| Part | Source |
|---|---|
| Conditional jumps | `src/deobf/handlers/bogus_cf.cpp` |
| Evaluation, comparison with emulation | `src/deobf/analysis/opaque_eval.cpp` |
| Solver | `opaque_predicate_solver_t` and `predicate_simplifier_t` in `src/deobf/analysis/z3_solver.cpp` |
| Rules for conditions | `src/deobf/rules/rules_predicate.cpp`, `verify_constant` in `src/deobf/rules/rule_verifier.cpp` |
| Constants in one block | `run_local_constant_branches` in `src/deobf/handlers/jump_optimizer.cpp` |
| Constant switch | `src/deobf/handlers/ctree_switch_fold.cpp` |
| AArch64 branches | `src/deobf/handlers/native_opaque.cpp` |
| Split blocks | `src/deobf/handlers/block_merge.cpp` |

- CTest: `chernobog.symbolic_executor` tests the translation of microcode into formulas,
  and `chernobog.z3` that only a unique answer of the solver counts.
  `chernobog.block_merge` compares the detection of split blocks with a reference. See
  the [benchmark](../../../tests/BLOCK_MERGE_BENCHMARK.md).
- IDA: `tests/ida_predicate_shapes_probe.py` and `tests/verify_predicate_shapes.py`
  compare the rewritten conditions with an interpreter.
- Unverified: no test covers a rewrite of AArch64 branches or of a constant switch.
- Record: [Typed predicates](../../records/mba/VMP_TYPED_PREDICATES.md)
