[← Hikari](README.md) · [Select chains and dispatcher paths](select-chains.md) · [Dispatch between functions](cross-function-dispatch.md) · [Options](../../reference/options/deobfuscation.md)

# Control-flow flattening

In a flattened function, each block writes a number, the state, and jumps to a
dispatcher that selects the next block. This page covers how chernobog recognizes a
dispatcher, how it finds the state that a block writes, and how it replaces the jump. It
also covers states that are written through a pointer.

Flattening is handled by three passes. They run whenever chernobog processes a function,
and no option turns off a single one:

| Pass | Dispatcher | Proof of an edge | Page |
|---|---|---|---|
| Dispatcher paths | Any comparisons. The state can be any constant | Evaluation of every skipped branch | [Select chains and dispatcher paths](select-chains.md) |
| Recurrent switch | A `switch` on a decoded state | Solver, for the whole function or not at all | [Dispatch between functions](cross-function-dispatch.md) |
| State constants | Comparisons with known constants, or a jump table of 10 entries or more | Solver for the state. The dispatcher itself is **matched by shape** | This page |

The first pass needs no detection and no known constants. It restores the example on its
page, which has random states, while the pass of this page finds no dispatcher there.

## Detection

### Form

```c
state = 0xDEAD1001;
while ( 1 )
{
  if ( state == 0xDEAD1001 )      { …; state = 0xBEEF2002; }
  else if ( state == 0xBEEF2002 ) { …; state = 0xCAFE3003; }
  …
}
```

### Admission

`chernobog_detect_flatten(ea)` shows the result. The flag `flattened` is set when the
function has at least four blocks and one of these shapes:

| `kind` | Shape | Conditions |
|---|---|---|
| 1 | Constant state | At least 3 comparisons of one variable with state constants, at least 3 different values, and at least 2 different state constants that are assigned to the same variable |
| 2 | Indexed jump table | The graph of the switch is not complete. At least 20 cases, 3 ways into the dispatcher, and 5 writes of small numbers to an index |
| 3 | Recurrent switch | At least 8 cases, 6 different targets, most targets return to the dispatcher, and a score of at least 65. See [dispatch between functions](cross-function-dispatch.md) |

A state constant is a number from `0x10000000` to `0xFFFFFFFF`. It also has one of these
properties:

- Its upper half is one of `1111`, `2222`, … `9999`, `AAAA`, `ABCD`, `BABE`, `BBBB`,
  `BEEF`, `C0DE`, `CAFE`, `CCCC`, `DDDD`, `DEAD`, `F00D`, `FACE`, `FEED`.
- Its lower half is not zero, and 6 to 26 of its bits are set. Almost every number in
  the range has this property.

This is a heuristic. A large `switch` in a parser or an interpreter can be reported as
flattened. A flattened function with small states can be missed. The flag decides only
whether the pass of this page and the recurrent switch pass run.

## State constants

### Admission

| Part | Condition |
|---|---|
| Constants | Only the upper halves in the list above. Other constants are detected but not solved here |
| Dispatcher | At least 2 comparisons with such constants, in any blocks of the function |
| Alternative | A `switch` with at least 10 cases that IDA decoded, whose index is read by the indirect jump itself |
| Source of an edge | A block that ends in `goto`, and whose only successor is a block of the dispatcher |
| State | The block has one final value for the state variable, the same for every input |
| Target | The value belongs to a case, and the case is a different block |
| Number of edges | At least 3, and at least one third of the case blocks |

The value is computed by symbolic execution of the one block. When the solver cannot
decide, the last write to the state counts, if it writes a constant and no call or
indirect store follows it.

A block that selects between two states has no single value. It keeps its jump to the
dispatcher here. The pass for [dispatcher paths](select-chains.md) can split it.

### Effect

The `goto` at the end of the block jumps to the case. Nothing else changes: no
instruction is copied, and the dispatcher stays for the edges that were not solved.
Hex-Rays removes the dispatcher when no edge enters it any more. Only the microcode of
this decompilation changes, not the database.

### Example

Four calls in a chain of `cmp` and `je` with the states `0xDEAD1001`, `0xBEEF2002`,
`0xCAFE3003`, `0xFACE4004` and `0xF00D5005`. With `CHERNOBOG_DISABLE=1`:

```c
__int64 __fastcall flat_eq(unsigned int a1)
{
  int i; // [rsp+Ch] [rbp-4h]

  for ( i = -559083519; ; i = -267563003 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( i == -559083519 )
        {
          a1 = helper(a1);
          i = -1091624958;
        }
        if ( i != -1091624958 )
          break;
        a1 = helper(a1: a1 + 7);
        i = -889311229;
      }
      if ( i != -889311229 )
        break;
      a1 = helper(a1: 3 * a1);
      i = -87146492;
    }
    if ( i != -87146492 )
      break;
    a1 = helper(a1: a1 ^ 0x33);
  }
  return a1;
}
```

With chernobog:

```c
__int64 __fastcall flat_eq(unsigned int a1)
{
  int v2; // [rsp+8h] [rbp-8h]
  int v3; // [rsp+8h] [rbp-8h]
  int v4; // [rsp+8h] [rbp-8h]

  v2 = helper(a1);
  v3 = helper(a1: (unsigned int)(v2 + 7));
  v4 = helper(a1: (unsigned int)(3 * v3));
  return (unsigned int)helper(a1: v4 ^ 0x33u);
}
```

### Proof and assumptions

**Proved:** the state that the block writes. The solver must show that no other value is
possible. An answer of *unknown* is not a proof.

**Assumed, and not checked:**

- *A comparison jumps to its case when the values are equal.* The pass reads the target
  of the conditional jump as the case, also for `jnz`. In a dispatcher of the form
  `cmp state, K` / `jne next`, the target is the next comparison and not the case. Then
  the edges go to the wrong blocks, and **the pseudocode is wrong**. The function above,
  written with `jne`, becomes:

  ```c
  __int64 __fastcall flat_ne(unsigned int a1)
  {
    return (unsigned int)helper(a1);
  }
  ```

- *The dispatcher does nothing but select.* Its other instructions are skipped together
  with it. With a counter `++visits` in the dispatcher of `flat_eq`, the native code
  counts to 5 and the pseudocode counts to 2.
- *All comparisons with state constants use one variable.* The first one that is found
  is the state variable. Two machines in one function are not kept apart.

When the log has `[deflatten] Redirected … branches`, this pass was at work. Look at the
dispatcher in the listing before you rely on the result.

## States behind a pointer

A state can be written through a pointer: `p = &state; … *p = next;`. The write is then
an indirect store, and no pass sees the state. The stack alias pass runs first. It turns
such stores and loads into direct accesses to the stack variable.

### Admission

| Part | Condition |
|---|---|
| Processor | x86, 32-bit or 64-bit |
| Address | `&variable`, or copies of it. No arithmetic on the address |
| Join | Every way into the block has the same address in the pointer |
| Access | Through `ds`, at most 16 bytes, completely inside the local frame |
| Function | At most 100000 blocks and 1000000 instructions. No indirect jump that is still unresolved |
| Calls | A pointer in a register or in memory survives a call only as far as the calling convention of Hex-Rays says. See below |

From `MMAT_CALLS` on, a pointer in a stack slot also survives calls and indirect stores,
if no address in the frame can reach a call or be stored to memory. The verbose log
names the instruction that prevents this:

```text
[stack_alias] Frame may escape through call at …
```

`CHERNOBOG_STACK_ALIAS_OBJECTS=1` relaxes the condition: a function that gets the
address of one local object does not touch the others. This is an **assumption**. Leave
the option off when the code reads or writes past its buffers, or inspects the frame of
its caller. A slot whose own address was taken is never protected. After the address of
the frame itself was used, no slot is.

### Effect and proof

`*p = next` becomes `state = next`. The address is proved for the graph that Hex-Rays
has at this moment. A pointer that has two possible targets stays a pointer, and one
that changes in a loop does too. The example `flattened` in
[select chains and dispatcher paths](select-chains.md) needs this pass first.

## When it runs

The passes of this page run at `MMAT_LOCOPT`. Stack aliases run again at `MMAT_CALLS`
and before the allocation of variables, and state constants at `MMAT_GLBOPT1`, because
the state is sometimes visible only after another pass decoded a constant or resolved a
call. The [pipeline](../../architecture/pipeline.md) has the order.

## Limits

- **Partial results.** Dispatcher paths and state constants replace each edge on its
  own. The rest of the loop stays. A smaller loop around restored code is normal.
- **Too few edges.** With fewer than the required number, nothing changes. The log has
  `SAFEGUARD: Only … edges traced but … required`.
- **`No dispatchers found`** in the log means that the constants are not in the list.
  This is normal for random states, and says nothing about the other passes.
- A block that returns to the dispatcher through another `goto` block has no edge here.
  The pass for dispatcher paths follows such blocks.
- A state from writable memory, from a call or from an input keeps the dispatcher. See
  [data](data.md) for constants in writable memory.
- The [rewrite of whole pseudocode functions](../mba/synthesis.md) is a second chance.
  It can follow a loop with a constant course that no microcode pass restored.

## Source and tests

| Part | Source |
|---|---|
| Detection | `detect_flatten_pattern` in `src/deobf/analysis/pattern_match.cpp`, `src/deobf/analysis/switch_dispatch_classifier.hpp` |
| Dispatcher, edges, rewrite | `trace_transitions_z3`, `verify_cfg_safety`, `reconstruct_cfg_z3` in `src/deobf/handlers/deflatten.cpp` |
| State constants and comparisons | `state_machine_solver_t` in `src/deobf/analysis/z3_solver.cpp` |
| Stack aliases | `src/deobf/handlers/stack_alias.cpp` |

- CTest: `chernobog.core` tests the score of the switch detection, and
  `chernobog.symbolic_executor` the execution of a block. See
  [the symbolic executor](../../../tests/SYMBOLIC_EXECUTOR.md).
- IDA: `tests/test_hikari_dispatch.py` with `tests/hikari_dispatch_fixture.c` decompiles
  the fixture, compiles the pseudocode again and compares both programs. It covers stack
  aliases, conflicting pointers, escaped objects and dispatcher paths.
  `tests/ida_cff_detector_smoke.py` tests detection.
- Unverified: the rewrite with state constants has no test of its own. No test covers a
  jump table of kind 2.
