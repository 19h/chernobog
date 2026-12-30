[← Hikari](README.md) · [Dispatch between functions](cross-function-dispatch.md) · [Calls](calls.md) · [Finite dispatch on x86](../x86/finite-dispatch.md)

# Indirect branches and calls

Jumps and calls whose target is computed from a table: `BR X9`, `jmp rax`,
`call [table+rcx*8]`. chernobog lists every value that the target can have, and then
writes the branch or the direct call. When it cannot list them, the transfer stays
indirect.

This runs for functions that chernobog deobfuscates (`CHERNOBOG_AUTO=1`, or an action or
IDC function that asks for it). No separate option controls it.

| Transfer | Targets found | Result |
|---|---|---|
| Branch, AArch64 or x86-64 | One | `goto` |
| Branch, AArch64 or x86-64 | Two, selected by one condition | Conditional branch |
| Branch, plain `BR` on AArch64, table in writable memory | One or two | `switch` that keeps the original jump as its default |
| Branch | Three or more from one expression, for example `table[x & 3]` | Nothing |
| Branch, 32-bit code | Any | Nothing |
| Call | One | Direct call |
| Call | Two or more | A comment |

## Target values

### Form

```text
target = decode(table[index])
```

`index` and `decode` are any expression of the operations below. Tables can be nested,
and the entries can be encoded with a constant, for example `table[i] - 0x1C4E5`.

### Admission

The evaluator builds one expression from the operand of the transfer and the definitions
that reach it. It then computes the expression for every value of its inputs.

| Part | Condition |
|---|---|
| Operations | Moves, extensions, truncation, `+ - *`, `& \| ^ ~`, negation, logical not, shifts, and loads |
| Input | At most 8 bits: a masked value, a zero-extended byte, or a comparison, which has the values 0 and 1 |
| Same input twice | Counts as one input only when both uses have the same definition |
| Table | The segment is readable, not writable and not external. Every byte that is read is loaded |
| Register | Defined in the same block, or in a chain of blocks with one predecessor each. The search stops at a join, a loop, a partial definition and a call that can change the register |
| Stack slot | One store that covers the complete slot. On AArch64 it is in the same block, without an indirect store or a real call after it. On x86-64 the search can continue into the only predecessor, and passes instructions that cannot write the slot according to the decompiler |
| Target | The start of an instruction in executable memory. For a call also a named external symbol |

A byte that is the result of arithmetic without a bound is treated as an input with all
256 values. That can add targets, but cannot lose one.

A value in writable memory is unknown. The bytes that the file holds for it are never
used as a proof.

### Limits

| Work | Limit |
|---|---|
| Nodes of one expression | 4096 |
| Combinations of input values | 256 |
| Node evaluations | 2,000,000 |
| Depth of the expression | 96 |
| Instructions searched for definitions | 32,768 |

Over a limit the target is unknown, and the transfer stays as it is.

## Branches

### Admission

- The function is AArch64 or x86-64 code.
- The target is one value, or two values that one comparison selects.
- Together with all targets that were found for this jump before, there are at most 128.

What the pseudocode shows depends on where the targets are:

| Target | Pseudocode |
|---|---|
| Part of the function, or a [piece of it](#shared-frames) | The code of the target |
| In no function | `JUMPOUT` |
| A function of its own that does not use the frame | The computed call stays. Only the comment and the references are new |

### Effect

A new target means that the function has more code than Hex-Rays has read. chernobog
records the target, asks for a new start of the decompilation, and adds the edge to the
flowchart before the microcode is generated. The original jump is evaluated once, into a
temporary, and compared with the recorded targets. If a later pass proves the target
again in the complete graph, the comparison becomes a `goto` or a condition. Otherwise
the original jump stays as the default.

| Result | Pseudocode | Database |
|---|---|---|
| All targets proved | `goto` or `if` | Comment, and a jump reference to each target |
| Found in writable memory | `switch` with a default | Nothing |

The comment is `DEOBF: exact indirect target -> …` or
`DEOBF: conditional indirect targets: false=…, true=…`. For a jump that Hex-Rays reads
as a call at the end of a function, the words are `continuation target`. The comment
ends with `(authentication retained)` when the jump also checks a pointer signature, and
with `(disassembly boundary unresolved)` when no instruction starts at a target yet.

No instruction byte changes. The comment and the references belong to chernobog. The
previous comment comes back when they are removed.

### Example: a read-only table

```asm
4000dc  LDUR            W8, [X29,#var_4]
4000e0  CMP             W8, #5
4000e4  CSET            W8, GT
4000e8  ADRL            X9, two_way_table
4000f0  LDR             X9, [X9,X8,LSL#3]
4000f4  MOV             W10, #0x1C4E5
4000fc  SUB             X9, X9, X10
400100  BR              X9
```

With `CHERNOBOG_DISABLE=1`:

```c
void __fastcall two_way(int a1)
{
  __asm { BR              X9 }
}
```

With deobfuscation:

```c
__int64 __fastcall two_way(int a1)
{
  if ( two_way_table[a1 > 5] == 4310525 )
    return (unsigned int)(a1 + 7);
  else
    return (unsigned int)(a1 + 100);
}
```

```text
400100  BR  X9 ; … DEOBF: conditional indirect targets: false=400104, true=400118
```

The condition compares the table entry. `4310525` is `0x41C5FD`, the entry of the target
`400118`, which the comment gives as the target for `a1 > 5`.

### Example: a table in writable memory

The same code, with the table in `.data`:

```c
  v1 = a1 > 5;
  switch ( writable_table[v1] )
  {
    case 0x41C649LL:
      result = (unsigned int)(a1 + 100);
      break;
    case 0x41C65DLL:
      result = (unsigned int)(a1 + 7);
      break;
    default:
      result = ((__int64 (*)(void))(writable_table[v1] - 115941LL))();
      break;
  }
```

The current bytes of the table only told where to look for code. The default says that
the table can hold something else at run time. There is no comment and no reference.

On x86-64 the same table gives nothing: this search reads plain `BR` instructions only.

### Closing the default

`CHERNOBOG_WRITABLE_CONST=2` removes the default in AArch64 Mach-O files. All unresolved
jumps of the function must fit one form, or none is closed:

- The target is a pointer from memory, plus or minus a constant.
- The pointer comes from one fixed slot, or from two slots that a condition selects.
- Each slot is 8-byte aligned, is in a data segment, and has a loader fixup that agrees
  with its bytes. No data reference writes to it.

This **assumes** that nothing writes to the slots indirectly.

## Shared frames

The pieces of an obfuscated function use one stack frame, but IDA often makes a function
of each piece. chernobog can read such a piece as part of the function that jumps to it.

### Admission

The target is the start of a function in the database, and that function:

- has at most 4096 bytes and no tail chunks,
- is not a library function or a thunk, has no name from you or from symbols, and no
  type from you,
- is not called from anywhere,
- uses `SP` or the frame pointer of its caller within its first 32 instructions, or
  reaches a jump there after it reads a register that only the caller can have set
  (`X19`-`X28`, or `RBX` and `R12`-`R15`),
- does not start with a prologue of its own, and has no call before that use.

The function that jumps has a frame pointer. When there are two targets, both must be
covered, or none is taken.

### Effect

The ranges are added for this decompilation only. Function boundaries in the database do
not change. The stack depth of the piece is translated to that of the caller, and a
return in the piece at depth zero is a return of the function.

### Targets without a function

A target can be in no function at all, because nothing referred to it. The condition is
then written, but leads out of the function. This is the same function on x86-64:

```c
int two_way(int a1)
{
  if ( two_way_table[a1 > 5] != 2217692 )
    JUMPOUT(0x2011EB);
  JUMPOUT(0x2011F7);
}
```

[`chernobog_recover_indirect_regions(0x2011C4, 1)`](../../reference/idc/native.md)
creates the two functions. After that the pieces are read as part of `two_way`:

```c
int two_way(int a1)
{
  if ( two_way_table[a1 > 5] == 2217692 )
    return a1 + 7;
  else
    return a1 + 100;
}
```

Set the type of the function before you decompile it. In this example Hex-Rays guessed a
function without a return value from the first form. The second form was then empty.

## Indirect calls

### Admission

- The target is one value. Two targets are not written, even when both are proved.
- The target is the start of a function, or a named address that is not code.
- Hex-Rays has collected the arguments of the call, that is from `MMAT_CALLS` on.

### Effect

The call becomes a direct call. Arguments, their types and the calling convention stay
those of the call site. If the target has a type in the database, chernobog gives it to
Hex-Rays before the arguments are collected (AArch64 and x86-64). An expression with
side effects is still evaluated.

| Comment | Meaning |
|---|---|
| `DEOBF: Resolved indirect call -> name (0x…)` | Written |
| `… (not a function start, not replaced)` | Target known, no function there. Create it and decompile again |
| `DEOBF: Indirect call (unresolved)` | No single target |

The comment replaces the one that was there, also one of yours.

### Example

`second[first[i] ^ 0xAB] ^ i` is `0x61` for every byte `i`. The code uses it as an
index:

```asm
4011a1  movzx   eax, dil
4011a5  movzx   ecx, ds:first[rax]
4011ac  xor     rcx, 0ABh
4011b3  movzx   ecx, ds:second[rcx]
4011ba  xor     ecx, eax
4011bc  add     ecx, 0FFFFFFA0h
4011bf  call    ds:handlers[rcx*8]; DEOBF: Resolved indirect call -> unlock (0x401140)
```

```c
// CHERNOBOG_DISABLE=1
  return ((unsigned int (__fastcall *)(__int64))handlers[((unsigned __int8)a1
                                                        ^ (unsigned int)(unsigned __int8)second[…]) - 96])(a1)
       + 1;
// deobfuscated
  return (unsigned int)unlock(a1) + 1;
```

A constant index into a read-only table can need no plugin. Since IDA 9.4, Hex-Rays reads
read-only memory on x64 by itself.

### Last form, in the ctree

If `(table[n] - constant)(…)` is still there in the final ctree, it is resolved from the
printed form. The index is a constant, the constant is greater than `0x10000`, the table
is a global variable in a segment that is not writable, and the entry leads to the start
of a function or to a named address that is not code.

### Known wrong result

In a call through a function pointer in a global variable, `(*slot)(…)`, the operand of
the call is the variable. chernobog takes the address of the variable for the target,
not the pointer in it. The comment then reads
`DEOBF: Resolved indirect call -> slot (0x…)` with the address of data, and the
microcode becomes a direct call to that address. The pseudocode still reads `slot(…)`,
but the microcode no longer reads the variable. Do not use such a comment as the target
of the call.

## Proof and assumptions

- **Proved**, by enumeration of all inputs: a target set that has a comment and
  references. It contains every destination of the transfer. It does not say that each
  one is reached.
- **Not proved:** targets from writable memory. They are places where code was found.
- **Assumed:** read-only segments keep the bytes that the database has. The frame and
  the stack depth that IDA computed are right. Functions follow the usual calling
  convention. An [authenticated](../arm64/pointer-authentication.md) transfer passes its
  check.

### Lifetime

Each result keeps what it was made from: the bytes and permissions of the tables, the
code, the function ranges, the frame, and the stack depth at the jump. All are compared
before the result is used again. After a change, the references and the comment of
chernobog are removed and the function is analyzed again. References of the user stay.

A target that was found through one path can be wrong for another path into the same
block. For this reason a recorded target is only a place to look. The branch is written
from a proof in the graph that contains all edges found so far.

## Limits

- Results are kept for 128 functions. Each has at most 32 jumps, or 64 with those from
  writable memory, 128 targets and 8192 table reads for a jump.
- Targets that only exist after a loop or in another function are not found. There is no
  copy of a block for each of its callers.
- One fixed target outside the function that is not the start of a function is shown as
  `JUMPOUT`. There can be no comment and no reference. Create the function yourself.
- When a jump is read as a call at the end of a function, the comment
  `DEOBF: Indirect call (unresolved)` can replace the comment with the targets. The
  references show them.
- Targets that emulation observed are written to the log, and are not used here.

## Source and tests

| Part | Source |
|---|---|
| Enumeration | `Graph` in `src/common/finite_domain.h` |
| Expressions from microcode | `evaluate_finite_targets`, `discover_snapshot_targets` in `src/deobf/analysis/finite_targets.cpp` |
| Branches, frames, lifetime | `src/deobf/handlers/indirect_branch.cpp` |
| Calls | `src/deobf/handlers/indirect_call.cpp`, `ctree_indirect_call.cpp` in the same directory |

- CTest: `chernobog.finite_domain` tests the enumeration without IDA.
- IDA probes: `tests/ida_finite_dispatch_probe.py` with
  `tests/build_finite_dispatch_fixture.py`, `tests/ida_cfg_join_probe.py` with
  `tests/build_cfg_join_fixture.py`, `tests/ida_x86_finite_probe.py` with
  `tests/build_x86_finite_fixture.py`, and `tests/ida_hikari_demo_dispatch_probe.py` for
  the Hikari demo programs.
- Unverified: the last form in the ctree. No test covers it.
- Record: [Indirect targets](../../records/samples/INDIRECT_TARGETS.md)
