[← Hikari](README.md) · [Flattening](flattening.md) · [Predicates](predicates.md) · [Dispatch between functions](cross-function-dispatch.md)

# Select chains and dispatcher paths

Two passes that remove branches with a known meaning. The first follows a constant state
through a dispatcher and connects the blocks directly. It accepts any constants, also
random ones. The second replaces very long sequences of conditional moves, which can
make Hex-Rays refuse a function.

Both run whenever chernobog processes a function. No option turns off a single one.

| Pass | Runs at | Proof |
|---|---|---|
| [Dispatcher paths](#dispatcher-paths) | `MMAT_LOCOPT` (twice), `MMAT_CALLS`, and before the allocation of variables | Every skipped branch is evaluated |
| [Select chains](#select-chains) | `MMAT_LOCOPT` | An identity for all values |

## Dispatcher paths

### Form

A block sets variables to constants and jumps to code that only compares them:

```c
state = 0xA3456789;
goto dispatcher;
…
dispatcher:
if ( state == 0x81234567 ) …
if ( state == 0xA3456789 ) goto work;
```

The constants can have any value, and the comparisons can be signed, unsigned, or a
search tree. The pass does not ask whether the function is flattened, so ordinary code
of this form is changed too.

### Admission

| Part | Condition |
|---|---|
| First block | Sets at least one register or stack variable to a constant, and does not change it again. It has one successor, or a condition that the constants decide |
| Values | At most 8 bytes. A smaller read of a known value is known too |
| Skipped blocks | Contain only assignments that can be computed from the known values. A call, a load or store through a pointer, a division, floating point or a value from outside ends the path there |
| Result | At least one conditional jump on the path was decided |
| Length | 64 blocks and 32 assignments for a path, 4096 assignments for a round, and 8 rounds |
| Function | At most 10000 blocks |

### Effect

The first block jumps to the last block that the path reaches. The assignments on the
way are repeated in the first block, as constants. The dispatcher stays for the paths
that are not decided.

**A state that depends on a condition** is handled in the same way. `state = c ? A : B`
can be followed by one shared jump to the dispatcher, and several blocks can share one
selection of this kind. The original condition stays and is computed once. Each of its
two ways gets a block with its own constants, and both are followed through the
dispatcher. There is one such change for a round, so a function with many of them needs
several maturities, or is restored in part.

### Example

`flattened` from `tests/hikari_dispatch_fixture.c` has random states and writes them
through a pointer. With `CHERNOBOG_DISABLE=1`:

```c
__int64 __fastcall flattened(unsigned int a1)
{
  int v1; // ecx
  unsigned int i; // [rsp+4h] [rbp-1Ch]
  int v4; // [rsp+14h] [rbp-Ch]
  char v5; // [rsp+18h] [rbp-8h]

  v5 = a1;
  v4 = -2128394905;
  for ( i = a1; ; i += 7 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( v4 == -2128394905 )
        {
          v1 = -1842063752;
          if ( (v5 & 1) != 0 )
            v1 = 591751049;
          v4 = v1;
        }
        if ( v4 != -1842063752 )
          break;
        i += 19;
        v4 = -1555732599;
      }
      if ( v4 != -1555732599 )
        break;
      i = helper(a1: i);
      v4 = 1164413355;
    }
    if ( v4 != 591751049 )
      break;
    v4 = -1555732599;
  }
  return i;
}
```

With chernobog:

```c
__int64 __fastcall flattened(int a1)
{
  unsigned int v2; // [rsp+4h] [rbp-1Ch]

  if ( (a1 & 1) != 0 )
    v2 = a1 + 7;
  else
    v2 = a1 + 19;
  return (unsigned int)helper(a1: v2);
}
```

The Output window shows which passes did it. The first one is described in
[flattening](flattening.md#states-behind-a-pointer):

```text
[stack_alias] Resolved 4 exact stack accesses
[dispatcher_thread] Resolved 4 exact dispatcher paths
```

### Proof

Every branch on the path is computed from constants that the first block sets, in the
order of the instructions. A value that another instruction *may* change is forgotten.
An instruction with an effect is never skipped, so a counter in the dispatcher ends the
path. No solver and no detection is involved.

The proof assumes that Hex-Rays reports what each instruction changes, including calls.

### Nothing happened

- The state comes from memory, a call or an argument. [Data](data.md) covers constants
  in memory.
- The state is written through a pointer that the stack alias pass refuses. See
  [flattening](flattening.md#states-behind-a-pointer).
- The dispatcher has an effect, for example a counter. The pass for
  [state constants](flattening.md#state-constants) can still act on it, and does not
  preserve the effect.
- The dispatcher computes on the state with a value that is not constant.
- The state is decoded for a `switch`. That is the
  [recurrent switch](cross-function-dispatch.md#recurrent-switch).

## Select chains

### Form

`cmp` and `cmovcc`, more than a thousand times in one function. Code that reads a table
in constant time, and some obfuscators, produce it. In microcode each one is a small
branch:

```text
        condition
        /       \
    d = x        |
        \       /
         join
```

### Admission

| Part | Condition |
|---|---|
| Number | At least 1024 of these branches in the function. With fewer, nothing happens |
| Assignment | One copy of a register to a register of the same size, or with zero extension. 1, 2, 4 or 8 bytes. In a block that Hex-Rays made for the instruction, not in an `if` of the code |
| Condition | Integers. Registers and constants, or a flag. No nested expression |
| Function | Hex-Rays found no damaged stack pointer |

### Effect

Each branch becomes one expression, where `c` is the condition as 0 or 1:

```text
d = d ^ ((d ^ x) & -c)
```

The branches need not follow each other, and those that do not match stay. The graph is
verified after the change.

### Example

1024 times `mov eax, ecx` / `cmp edi, i` / `cmove eax, edx` / `mov [rsi+4*i], eax`, with
`ecx = 0x1111` and `edx = 0x2222`. With `CHERNOBOG_DISABLE=1` there is no pseudocode.
Hex-Rays reports `too complex function`. With chernobog:

```c
__int64 __fastcall stores_1024(int a1, int *a2)
{
  __int64 result; // rax

  *a2 = (a1 == 0 ? 0x3333 : 0) ^ 0x1111;
  a2[1] = (a1 == 1 ? 0x3333 : 0) ^ 0x1111;
  a2[2] = (a1 == 2 ? 0x3333 : 0) ^ 0x1111;
  …
  result = -(__int64)(a1 == 1023) & 0x3333 ^ 0x1111;
  a2[1023] = result;
  return result;
}
```

`0x3333 ^ 0x1111` is `0x2222`. The Output window has:

```text
[select_chain] Collapsed 1024 select diamonds in 1 chains; removed 1024 blocks
```

### Proof

For `c = 0` the mask `-c` is zero and the result is `d`. For `c = 1` all its bits are
set and the result is `x`. This holds for every value and width. A branch with any other
instruction in it does not match, so no effect is lost.

### Limits

- The expressions are harder to read than the original selection. That is why the limit
  is so high.
- When each selection uses the result of the one before, the expressions nest into each
  other. A function that reads a table with 1024 entries in this way is refused by
  Hex-Rays without the pass. With it, the decompilation did not finish in our test, and
  had to be stopped.
- `chernobog_detect(ea)` shows the flag `select_chain` without a decompilation.

## Source and tests

| Part | Source |
|---|---|
| Dispatcher paths | `trace`, `find_conditional`, `thread_conditional` in `src/deobf/handlers/dispatcher_thread.cpp` |
| Evaluation | `src/deobf/analysis/opaque_eval.cpp` |
| Select chains | `match_diamond`, `collapse_diamond` in `src/deobf/handlers/select_chain.cpp` |

- CTest: `chernobog.core` tests the identity of the select chains for several widths.
- IDA: `tests/test_hikari_dispatch.py` with `tests/hikari_dispatch_fixture.c` and
  `tests/ida_hikari_dispatch_probe.py`. It compiles the pseudocode again and compares
  results and calls of both programs. It covers signed states, shared conditional states
  and paths that must not be followed.
- Unverified: no test covers the rewrite of select chains in IDA. The example is a
  program that was written for this page. Only x86-64 was tried.
