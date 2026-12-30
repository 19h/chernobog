[← Hikari](README.md) · [Flattening](flattening.md) · [Indirect branches and calls](indirect-control.md) · [Options](../../reference/options/deobfuscation.md)

# Recurrent switch and dispatch between functions

Two forms of dispatch that comparisons with constants do not cover. In the first, a
`switch` decodes the state before it selects a case. In the second, each block is a
function of its own, and the next function is computed at its end.

| Form | Processor | Default | Changes |
|---|---|---|---|
| [Recurrent switch](#recurrent-switch) | Any | On | The microcode of the decompilation |
| [Dispatch between functions](#dispatch-between-functions) | AArch64 | Off, `CHERNOBOG_HIKARI_CFG` | References and comments, or instructions in the database |

## Recurrent switch

### Form

A loop around `switch ( decode(state) )`, in which each case ends with
`state = encode(next)`. The state itself need not be equal to a case number. Decoding
can use a register that the cases save and restore.

### Admission

The pass runs at `MMAT_LOCOPT`, when [detection](flattening.md) reports `kind` 3. It
restores **all edges of the switch or none**.

| Part | Condition |
|---|---|
| Switch | At least 8 cases and 6 different targets. The selector is a register |
| Returns | At least 60% of the targets lead back to the dispatcher, through at least 3 different blocks |
| Signs of a state | At least 3 operations that transform the selector, or at least 5 writes of small numbers to an index |
| Range check | None as a separate block, or one block that compares a register with a constant (`ja`) and jumps **to itself** when the value is out of range |
| Entry | One edge enters the dispatcher from outside, at its first block |
| State | No address of its stack slot is taken |
| Path of a case | At most 32 blocks. At most 256 paths for each case, and 4096 together |
| Copied blocks | No call. Modelled rotate helpers are allowed |
| Time | 1 second for a question to the solver, 30 seconds together |

Look at the range check first. The compiler must put decoding and check in one block,
and a value out of range must return to the decoding. A `default` that goes elsewhere,
for example to a `return` or to a trap, is refused, and so is a second check in another
block.

### Effect

Each block that wrote a state jumps to the next case. On the way it runs a copy of the
instructions of the dispatcher, so that a counter or a store there is kept. When two
cases share the block that writes the state, or a case selects one of two states, the
shared block is copied for each way.

Dispatcher blocks that nothing reaches any more become a jump to the end of the
function. The graph is verified twice. If that fails, all changes are taken back.

### Example

An eight-case machine with `decode(s) = ((s ^ 0x9E3779B9) + 0x13579BDF) ^ 0x2468ACE0`.
Each case multiplies and adds. With `CHERNOBOG_DISABLE=1`:

```c
__int64 __fastcall encoded(int a1)
{
  int v1; // esi
  int v3; // [rsp+Ch] [rbp-4h]

  v1 = 0;
  v3 = -1893308232;
  while ( 1 )
  {
    switch ( ((v3 ^ 0x9E3779B9) + 324508639) ^ 0x2468ACE0 )
    {
      case 0u:
        a1 *= 3;
        v1 += a1;
        v3 = -1893308229;
        break;
      …
      case 7u:
        return (unsigned int)(v1 + 2 * a1);
      default:
        continue;
    }
  }
}
```

With chernobog, the eight cases are one straight line, and Hex-Rays computes the sum:

```c
__int64 __fastcall encoded(int a1)
{
  return (unsigned int)(6227673 * a1);
}
```

The same function was built a second time, with a case 3 that writes the encoding of 9.
The range check then never ends. Its output is the same with and without chernobog.

### Proof

For each path through a case, the solver has to show that the path can be taken, that
the range check cannot fail after it, and that the selector can have only one value. A
path that is proved impossible is left out. A register that the machine needs in every
case is proved to have the same value after one round, for each path. *Unknown* or no
time left refuses the whole function.

**Assumed, and not proved:** the graph, the operand sizes and the call information of
Hex-Rays are right, registers survive a call as its calling convention says, and a call
does not write to a state slot whose address was never taken.

### Nothing happened

`[deflatten][cff-switch] rejected: …` names the reason in the Output window:

| Reason | Meaning |
|---|---|
| `unsupported dispatcher route` | The range check has another form, or another branch is between decoding and `switch` |
| `selector state storage is not private` | The address of the state is taken |
| `expected one entry edge, found …`, `entry bypasses dispatcher prefix`, `entry provenance is ambiguous` | Another block jumps into the dispatcher, or the way in contains a loop |
| `path enumeration exceeded proof bounds`, `state … has no complete exit` | A case contains a loop or too many paths |
| `unsupported proof semantics` | An instruction that the solver does not model |
| `initial selector is not unique` | The first state is not a constant |
| `proved … feasible transition paths` | Fewer than all paths have one next state, for example because one state comes from an argument |
| `dispatcher contains a non-duplicable call`, `split suffix …`, `frontier …` | A call is in a block that has to be copied |
| `total solver deadline …`, `solver budget exhausted …` | No time left |

No line at all means that detection found another kind, or none. Then
`chernobog_detect_flatten(ea)` tells what is missing. Look at `return_frontier_count`
first: a compiler often merges the ends of all cases into one block, and fewer than 3
returning blocks are not accepted.

## Dispatch between functions

### Form

The blocks of one function are separate AArch64 functions. Each ends with the same
sequence:

```text
CSET  Wi, <condition>
LDR   Xt, [X19,#slot]          ; table of this block, stored by the first function
LDR   We, [Xt,#0x10]           ; encoded offset
LDR   Xn, [Xt,Wi,UXTW#3]       ; one of two entries
EOR   We, We, Wkey
NEG   We, We
ADD   Xn, Xn, We,SXTW
BR    Xn
```

### Admission

`CHERNOBOG_HIKARI_CFG=1` or `2`. The pass runs over the whole database, once, after
auto-analysis or before the first decompilation. `chernobog_hikari_cfg()` runs it again.

| Part | Condition |
|---|---|
| First function | Stores addresses to at least 4 slots relative to `X19` or `X29`, more than any other function. When two have the same number, none is used |
| Sequence | As above, within the last 256 instructions. Registers and the order of independent instructions are free |
| Table | Not in an executable segment. Relocations at entry 0 and 1 |
| Targets | Both are starts of functions |
| Key | The constant that is moved to the key register in this function. Otherwise, any constant that any function moves to a register with this number |
| Uniqueness | Exactly one pair of targets fits both the table and a key |

Where the sequence does not fit, up to 64 functions with a `CSET` and a `BR` at the end,
and at most 4096 bytes, are decompiled instead. The methods of
[indirect branches](indirect-control.md) then look for two targets, and record them as
that page describes. This also happens in mode 1.

### Effect

| Mode | Changes |
|---|---|
| `1` | Two code references from the `BR`, and a comment. The pseudocode of the block stays |
| `2` | A conditional branch and two direct branches replace the computation of the target, with references and a comment |

Mode 2 patches only a plain `BR`, not an authenticated one. Between `CSET` and `BR` only
stores and register operations are allowed, and nothing may jump there from outside.
Stores and other values are kept and move up. A `CMP` has to be before the `CSET`,
without another instruction that sets flags between them, and both targets have to be in
reach. Otherwise the block is treated as in mode 1. The bytes are written with the patch
mechanism of IDA, which keeps the original bytes.

### Example

Mode 1 adds this comment to the `BR` of a block:

```text
DEOBF: Hikari two-way LT: false=46C, true=45C; table=1FE80, bias=4656
```

Without the option, and also in mode 1, the pseudocode is:

```c
__int64 block_first()
{
  __int64 v0; // x19
  _DWORD *v1; // x20

  return ((__int64 (*)(void))(*(_QWORD *)(*(_QWORD *)(v0 + 16) + 8LL * (*v1 < 10))
                            + -(*(_DWORD *)(*(_QWORD *)(v0 + 16) + 16LL) ^ 0x5A17C3E9)))();
}
```

With mode 2:

```c
__int64 block_first()
{
  int *v0; // x20

  if ( *v0 < 10 )
    return block_small();
  else
    return block_large();
}
```

### Proof and assumptions

The sequence is **matched by shape**, not proved. The targets follow from the table and
the key, and exactly one solution has to exist. These points are **assumed, and not
checked**:

- The table that the first function stored is still in the slot when the block runs. The
  pass does not look for other writes to the slot or for changes of `X19`.
- The word that is decoded comes from offset `0x10` of the same table. The pass reads
  it there without looking at the load.
- No later block reads the registers that held the entry, the offset and the key. Mode 2
  removes their computation.

Read the comments of mode 1 before you use mode 2, and use a copy of the database.

### Limits

- Only AArch64, and only two targets per block.
- `reachable_functions` in the result follows recovered dispatchers only. It is 1 when
  the first function calls its first block directly.
- If IDA cannot create the new instructions, the patched bytes stay without a comment.
  The debug log then has `cannot recreate the rewritten instructions`.
- **`CHERNOBOG_DISABLE=1` does not stop this pass.** With `CHERNOBOG_HIKARI_CFG=2`, the
  database is still patched. Unset the option for a comparison without chernobog.

## Source and tests

| Part | Source |
|---|---|
| Detection of the switch | `src/deobf/analysis/switch_dispatch_classifier.hpp`, `detect_flatten_pattern` in `src/deobf/analysis/pattern_match.cpp` |
| Proof and rewrite of the switch | `src/deobf/handlers/recurrent_switch.cpp`, `symbolic_executor_t` in `src/deobf/analysis/z3_solver.cpp` |
| Dispatch between functions | `analyze_dispatcher`, `infer_targets`, `patch_compact_dispatcher`, `recover_table_dispatcher` in `src/deobf/handlers/hikari_cfg.cpp` |

- CTest: `chernobog.core` tests the score of the detection and the encoding of AArch64
  branches. `chernobog.symbolic_executor` tests the execution of paths, and
  `chernobog.z3` repeats the calculation of one recorded state.
- IDA: `tests/ida_recurrent_guard_smoke.py` with the fixture in `tests/recurrent_guard`.
  It covers a late failure of the range check, a state from an argument, effects in the
  dispatcher, a state whose address escapes, and a second entry. See
  [recurrent guards](../../../tests/RECURRENT_GUARDS.md), and for the proof in detail
  [recurrent switch](../../../tests/RECURRENT_SWITCH.md).
- Unverified: no test covers `CHERNOBOG_HIKARI_CFG`. `tests/ida_idc_smoke.py` only calls
  the function with the option off. The example comes from a small program of the form
  above, not from an obfuscated sample.
