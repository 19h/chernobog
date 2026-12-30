[← Native x86](README.md) · [Indirect control flow](../hikari/indirect-control.md) · [Control-flow repair](control-flow-repair.md)

# Finite dispatch on AMD64

Indirect jumps and calls whose target is calculated from tables, so that only one or two
targets are possible. This page has the AMD64 part: which targets are proved, what
happens when a target has no function or lies inside another instruction, and how
chernobog keeps registers correct when it inlines a callee. The evaluator is shared with
ARM64 and described in [indirect control flow](../hikari/indirect-control.md).

This is part of the deobfuscation of a function. It runs when a function is decompiled,
unless `CHERNOBOG_DISABLE=1` is set or deobfuscation is disabled for the function.

## Proved targets

### Form

An `m_ijmp` or an indirect call whose target is an expression of:

- constants, and loads from tables in readable memory that is not writable;
- unknown inputs that reach the expression through a small number of bits, for example
  one byte of a stack address, or the result of a comparison.

### Admission

Every admitted assignment of the unknown bits is calculated, and all of them must give

- the same target, or
- exactly two targets that one Boolean condition selects.

| Bound | Limit |
|---|---:|
| Assignments | 256 |
| Nodes of the expression | 4,096 |
| Depth | 96 |
| Evaluations | 2,000,000 |

Two rules are specific to AMD64:

- **Stack addresses** are unknown values. A result is proved for every address and every
  alignment of the stack. Two addresses in the same frame are related by their distance;
  two different objects are not related.
- **Values on the stack** are followed through calls and stores along a chain of single
  predecessors, if the list of possible definitions of Hex-Rays excludes the slot. A
  local whose address escapes to a call is unknown after that call.

### Effect

| Case | Microcode | Listing |
|---|---|---|
| One target of a call | A direct call. The type of the callee is used for its arguments | Comment `DEOBF: Resolved indirect call -> …` |
| One target of a jump | A direct jump | Reference, comment `DEOBF: exact indirect target -> …` |
| Two targets | A condition with two exits | References, comment `DEOBF: conditional indirect targets: false=…, true=…` |
| A `switch` with the cases 0 and 1 | An `if` | – |

The condition is captured where the original code evaluates it. A store or a call
between the comparison and the jump does not change it.

The references and comments of jumps are removed when a new decompilation finds that the
function, a table or a permission has changed. What chernobog has added is remembered in
memory only. After the database is closed and opened again, they are ordinary metadata.

**The comment replaces an existing regular comment** at the jump or call. For a jump,
the old text comes back when the result is withdrawn in the same session. For a call it
is lost. Use a repeatable comment for your own notes at such an instruction.

### Example

The index of the call table comes from a stack address and a writable global. The two
byte tables cancel the unknown part:

```asm
201b78  lea     rax, [rbp+var_28]
201b7c  add     rax, cs:runtime
201b83  imul    eax, 6Dh
201b86  movzx   ecx, al
201b89  lea     rdx, table1
201b90  movzx   edx, byte ptr [rdx+rcx]
201b94  xor     edx, 84h
201b9a  lea     rsi, table2
201ba1  xor     al, [rsi+rdx]
201ba4  movzx   eax, al
201ba7  lea     rdx, call_table
201bae  mov     rax, [rdx+rax*8]
201bb2  sub     rax, 12345678h
201bb8  mov     edi, 2Ah
201bbd  call    rax                 ; DEOBF: Resolved indirect call -> helper (0x201BD0)
```

With `CHERNOBOG_DISABLE=1`:

```c
return ((__int64 (__fastcall *)(__int64))(call_table[(unsigned __int8)(table2[table1[
    (unsigned __int8)(109 * (runtime + (unsigned __int8)&savedregs - 40))] ^ 0x84]
    ^ (109 * (runtime + (unsigned __int8)&savedregs - 40)))] - 305419896LL))(a1: 42);
```

By default:

```c
return helper(a1: 42);
```

## Continuations in other functions

A jump can lead to code that uses the frame of the function with the jump. Such a target
is decompiled as an additional range of that function. The database keeps its functions
as they are.

**Admission.**

- The function with the jump has a frame, and the jump has one or two proved targets.
- The target starts a function that IDA has named by itself, with at most 4,096 bytes,
  no tails, no user name or type, no calls to it, and no library or thunk flag.
- Within its first 32 instructions, the target reads `RBP` or `RSP`, or addresses memory
  with them. A target that only reads `RBX` or `R12`–`R15` before it defines them must
  also reach a jump within these instructions.
- Before that point there is no `PUSH`, `ENTER`, call, return, new value for `RBP` or
  `RSP`, or access below `RSP`. These are signs of an ordinary function.

**Limits.** The function with the jump has at most 128 chunks and 16 KiB. At most 32
jumps in a function are extended this way. The pseudocode can keep expressions that
manage the frame.

## Recovery of regions without a function

### Form

A proved target of a jump that belongs to no function, or that lies inside an existing
instruction. The comment then ends with `(disassembly boundary unresolved)`, and the
pseudocode keeps the native jump.

### Use

Decompile the function first. Then call the IDC function
`chernobog_recover_indirect_regions(ea, flags)` and decompile again:

| `flags` | Effect |
|---|---|
| `0` | Lists the regions. Changes nothing |
| `1` | Creates code and a function at each `ready` region without overlap |
| `3` | Also where the region overlaps other items |

### Admission

- The proof of the target is current.
- The region is linear: at most 256 instructions and 4,096 bytes, up to an instruction
  that does not continue. It passes the same test for the use of a frame as above.
- Every byte is executable, loaded, and belongs to no function.
- The items that are replaced have no name, comment, type, forced operand or manual
  instruction, and are not data.
- No call and no reference that a user has added leads into the region. No reference
  from outside leads to a byte that does not start an instruction of the region.

`status` tells why a region is refused, for example `protected incoming reference`,
`no bounded incoming-frame continuation` or `overlap requires flag 2`.

An overlap is your decision: the proof says that the jump reaches the target, not that
the other instructions are dead. Work on a copy when you need both. Created functions
are ordinary functions and are not removed again. Bytes are never patched.

### Example

```asm
201c47  jmp  rax      ; DEOBF: conditional indirect targets: false=201C50, true=201C63
                      ; (disassembly boundary unresolved)
```

| Step | Result |
|---|---|
| `flags` = `0` | Two regions, both `ready`. The one at `201C63` has `overlap: true` |
| `flags` = `1` | `201C50` is `recovered`. The other needs `flags` = `3` |
| `flags` = `3` | `201C63` is `recovered` |

The pseudocode was `__asm { jmp rax }` before. After the recovery, and with the
prototype `int region_root(void);`:

```c
if ( region_table[(_DWORD)runtime == 7] == 324508722 )
  return 43;
else
  return 42;
```

Set the prototype. Hex-Rays stored the guess `void()` in the first decompilation, when
no return was visible. With that type, the result is an empty function.

## Competing instruction streams

### Form

Junk bytes behind a branch let two decodings of the same bytes exist. The preview
decodes every address that control flow reaches, also inside existing instructions. It
reports which decodings overlap and which branches decide between them.

```c
chernobog_native_stream_preview(function_ea)
```

The function returns JSON and changes nothing. It takes the entry of an AMD64 function,
and it works with `CHERNOBOG_DISABLE=1`.

### Result

| Field | Contents |
|---|---|
| `available`, `truncated`, `reason` | Check these first. `complete`, `open_frontiers` and `open_overlaps` are results; others name the limit that was reached |
| `nodes` | Each decoded address with its bytes, the item in the database, and `reach`: `forced`, `possible` or `excluded` |
| `edges` | Both exits of each branch, also of a decided one. `frontier` marks returns and jumps that are not followed |
| `conflicts` | Pairs of addresses whose instructions overlap: `OPEN` or `excluded_competitor` |
| `records` | Each conditional branch with its outcome |
| `repairs` | Spans that can be exported |

A record has one of three states:

- `OPEN`: both exits are possible.
- `conditional`: decided on the paths that lead here, but it is not proved that
  execution reaches it.
- `proven`: decided, and on the only path from the entry. With `reason` = `certified`, a
  matching row in `repairs` exists.

### Proof and assumptions

The branches are decided by the [flag](flags.md) and [dataflow](dataflow.md) rules over
the decoded graph. Up to 64 bytes of memory behind one base register are followed. The
contents of writable memory in the database are not used.

- **Assumed:** ordinary memory, one thread, code that does not change, instructions that
  complete, and an entry only at the function start and at known references.
- A call is not followed, and what it writes is unknown.

Limits: 128 chunks, 16 KiB, 4,096 addresses, 8,192 edges, 512 conditions with 32
instructions of context each.

### Export of a repaired copy

`python/chernobog_stream_repair.py` applies the certified repairs to a **copy** of a
database. It needs a closed `.i64` without unpacked files beside it.

```sh
python3 -I python/chernobog_stream_repair.py source.i64 --root 0x1129 \
    --ida "$(command -v idat)" --plugin chernobog.so
python3 -I python/chernobog_stream_repair.py source.i64 --root 0x1129 \
    --ida "$(command -v idat)" --plugin chernobog.so --output recovered.i64
```

The first command prints the preview, the second also writes the new file. The worker
proves the repair again, applies it to a private copy, and compares stack deltas,
references, bytes and everything outside the span. A second IDA process opens the result
and must find the same state. An existing file is never replaced. The exit status is `2`
when nothing qualifies or a check fails.

One repair is supported: a branch that is always taken and leads into the middle of the
instruction after it. The function has one chunk and no open control flow. From the
target on, the new instructions contain no branch and no call, and meet an unchanged
instruction within 64 bytes. Nothing else leads into the span. Otherwise, `reason` in
the record names the condition that failed, for example `not_interior_skip`.

```asm
; source.i64                                   ; recovered.i64
113a  jnz  short near ptr loc_113C+2           113a  jnz  short loc_113E
113c  mov  rax, 9090900000002AB8h              113c  db   48h, 0B8h
                                               113e  mov  eax, 2Ah
                                               1143  nop
                                               1144  nop
                                               1145  nop
1146  test edi, edi                            1146  test edi, edi
1148  jnz  short near ptr loc_114A+2           1148  jnz  short near ptr loc_114A+2
114a  mov  rax, 9090900000002AB8h              114a  mov  rax, 9090900000002AB8h
```

The second branch depends on an argument. Both of its exits are possible, and the
overlap stays. Another export, from `recovered.i64`, prints `no certified repairs` and
writes no file.

## Outlined callee preservation

### Form

Hex-Rays inlines a function that is marked as outlined. When the callee saves `RBX` with
`PUSH` and restores it with `POP`, these instructions can be missing after inlining. The
caller then sees the value that the callee left in the register.

### Admission

- AMD64. The callee is marked as outlined, has one chunk of at most 16 KiB and 1,024
  instructions, and a known type with an ordinary calling convention.
- It starts with `push rbp`, `mov rbp, rsp` and pushes of `RBX` or `R12`–`R15`; in PE
  files also `RSI` and `RDI`.
- Each return has the matching `POP`s before it, with a matching stack delta.
- It does not jump outside, does not define `RBP` again, and does not write to the saved
  slots or directly through `RSP`.
- The generated microcode does not already restore the registers. The inlined part has
  at most 128 blocks and 8,192 instructions.

### Effect

The registers are captured before the inlined part and restored at each of its exits.
Addresses of locals of the callee are moved to the place that Hex-Rays has given to its
frame, and stores of such addresses that nothing reads are removed.

### Example

`inl_helper` is marked as outlined and uses `RBX` for its own purpose. `inl_caller`
returns its argument plus one:

| `CHERNOBOG_DISABLE` | Pseudocode of `inl_caller` | |
|---|---|---|
| `1` | `sink = source + 3; return (unsigned int)(source + 4);` | Wrong |
| `0` | `sink = source + 3; return (unsigned int)(a1 + 1);` | Right |

### Assumptions

The callee keeps to its calling convention and does not change a saved slot through a
pointer. A write through an unknown pointer is not excluded.

## Source and tests

| Part | Place |
|---|---|
| Evaluator | `src/deobf/analysis/finite_targets.cpp`: `evaluate_finite_targets` |
| Jumps, continuations, recovery | `src/deobf/handlers/indirect_branch.cpp` |
| Preview | `src/common/x86_stream.h`, `src/ida_analysis/x86_stream.cpp`: `inspect_x86_stream` |
| Export | `python/chernobog_stream_repair.py` |
| Callee preservation | `src/ida_analysis/inline_abi.cpp`: `preserve_inlined_abi`, `relocate_frame_addresses`, `remove_dead_inline_addresses` |

Tests: `chernobog.finite_domain`, `chernobog.x86_stream`, `chernobog.stream_repair`.
Probes for IDA: `tests/ida_x86_finite_probe.py`,
`tests/ida_x86_region_recovery_probe.py` and `tests/ida_x86_stream_probe.py`. The
fixtures of the first two come from
`tests/build_x86_finite_fixture.py`, which needs the tools of Xcode; the third uses
`tests/x86_stream_fixture.c`:

```sh
gcc -O0 -fcf-protection=none -fno-stack-protector tests/x86_stream_fixture.c -o streams
```
