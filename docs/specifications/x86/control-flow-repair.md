[← Native x86](README.md) · [Early Hex-Rays passes](early-hexrays.md) · [Flags](flags.md) · [Proof ownership](proof-ownership.md)

# Control-flow repair in the listing

Findings that correct references, item boundaries and function boundaries before
Hex-Rays lifts a function. They run during auto-analysis on x86; two of them also exist
for ARM. No instruction byte changes.

Every option on this page is on by default, and `0` turns it off. Set it before IDA
opens the database. `chernobog_native_stats()` counts each finding.

| Finding | Option | Processor | Result | Removed when its bytes change |
|---|---|---|---|---|
| [Redundant prefixes](#redundant-prefixes) | `CHERNOBOG_IDA_REDUNDANT_PREFIX` | x86 | Items | Decoded again |
| [Opposite branches](#opposite-branches) | `CHERNOBOG_IDA_OPPOSITE_BRANCHES` | x86, ARM | References, bytes, comment | No |
| [Entry predicates](#entry-predicates) | `CHERNOBOG_IDA_ENTRY_PREDICATES` | x86 | Comment | No |
| [Known conditions](#known-conditions) | `CHERNOBOG_IDA_KNOWN_FLAGS` | x86 | References, comment | Yes |
| [Zero register](#zero-register-branches) | `CHERNOBOG_IDA_ZERO_REGISTER` | AArch64 | References, comment | No |
| [Indirect branches](#indirect-branches) | `CHERNOBOG_IDA_INDIRECT_BRANCHES` | x86, ARM | Reference, comment | No |
| [Jump gaps](#jump-gaps) | `CHERNOBOG_IDA_JUMP_GAPS` | x86 | Bytes | No |
| [Direct jump targets](#direct-jump-targets) | `CHERNOBOG_IDA_DIRECT_JUMP_DECODE` | x86 | Code | No |
| [Orphan functions](#orphan-functions) | `CHERNOBOG_IDA_ORPHAN_FUNCTIONS` | x86, ARM | Functions | No |
| [Outlined wrappers](#outlined-wrappers) | `CHERNOBOG_IDA_OUTLINE_WRAPPERS` | x86, ARM | Function flag | No |

Only known conditions are proofs with a [receipt](proof-ownership.md). The rest is
matched by shape, or trusts the analysis of IDA, and stays in the database.

## Redundant prefixes

**Form.** `F2` or `F3` before a one-byte opcode for which the prefix has no meaning.

**Admission.** Decoding with and without the prefix gives the same instruction and the
same operands, one byte shorter. These are never split:

- a second prefix byte, `0F` opcodes, and `REX` in a 64-bit database;
- `F3 90` (`PAUSE`) and `F3` before a return;
- string instructions and string I/O;
- calls and every instruction that ends a block.

**Effect.** The prefix becomes an instruction of one byte, shown as `rep` or `repne`,
and the instruction after it is decoded by itself.

```asm
2011e0  f3                 rep                   ; without this finding:
2011e1  89 f8              mov   eax, edi        ;   xrelease mov eax, edi
2011e3  f2                 repne                 ;   repne add eax, 7
2011e4  83 c0 07           add   eax, 7
```

The pseudocode is the same in both cases.

## Opposite branches

**Form.** Two adjacent conditional branches with opposite conditions and one target.
Together they are an unconditional jump, and the bytes after them are never executed
from here.

**Admission.** Opposite pairs are matched by condition, not by the value of the flags:

- x86: `JZ`/`JNZ`, `JO`/`JNO`, `JS`/`JNS`, `JP`/`JNP`, `JB`/`JAE`, `JBE`/`JA`. The
  signed pairs `JL`/`JGE` and `JLE`/`JG` are not matched.
- ARM: opposite `B.cond`, `CBZ`/`CBNZ` on the same register, and `TBZ`/`TBNZ` on the
  same register and bit.

**Effect.** Bytes between the second branch and a forward target become `db` under the
rules for [jump gaps](#jump-gaps). The target becomes code. The first branch gets the
comment `adjacent opposite predicates cover both outcomes`.

```asm
2011d4  74 03              jz    short loc_2011D9   ; … adjacent opposite predicates
                                                    ; cover both outcomes
2011d6  75 01              jnz   short loc_2011D9
2011d8  e8                 db 0E8h                  ; without this finding: a call
2011d9  8d 47 0e           lea   eax, [rdi+0Eh]
```

**Limits.** The fall-through of the second branch stays, and it now leads to data. When
IDA has not created the function before, it refuses to create it, and Hex-Rays reports
`bad input ranges`. Delete the flow reference from the second branch and create the
function; for the code above, Hex-Rays then shows `return (unsigned int)(a1 + 14);`.
The microcode is not changed; folding the two branches is left to Hex-Rays.

## Entry predicates

**Form.** A conditional jump near a function entry that tests flags which nothing has
set. No calling convention defines the status flags at entry, so the program cannot
depend on them. Such a branch is often opaque.

**Admission.** The jump starts at most `CHERNOBOG_IDA_ENTRY_WINDOW` bytes after the
entry, and a linear scan from the entry finds only `MOV`, `LEA`, `NOP`, `PUSH`, `POP`,
`PUSHA`, `POPA`, `PUSHF`, `XCHG`, `BSWAP`, `JMP` and conditional jumps. `JL`, `JGE`,
`JLE` and `JG` are not recognized.

**Effect.** The comment `entry predicate consumes ABI-unspecified flags`. Both exits
stay, because the finding does not say which one is meant.

## Known conditions

**Form.** `Jcc`, `SETcc` or `CMOVcc` whose condition has one value on every path that
reaches it.

**Admission.** The [flag](flags.md) and [dataflow](dataflow.md) analyses decide the
condition. A reference that a user has added to the branch, and that contradicts the
result, prevents the change.

**Effect.** A `Jcc` keeps only the reference to the selected exit and gets the comment
`always taken` or `never taken`, with the known flags. `SETcc` and `CMOVcc` only get a
comment with the result. The bytes that a branch skips are not changed. Hex-Rays does
not use these comments; it [calculates `SETcc` and `CMOVcc`](early-hexrays.md) again.

```asm
201200  31 c0              xor   eax, eax
201202  74 02              jz    short loc_201206   ; [chernobog][ida-analysis] always
                                                    ; taken (locally proven x86
                                                    ; condition; basis=joined-or-
                                                    ; prefix-flags; known=3B value=0A)
201204  e8 11              db 0E8h, 11h
201206  8d 47 09           lea   eax, [rdi+9]
201209  c3                 retn
```

| `CHERNOBOG_DISABLE` | Result of Hex-Rays |
|---|---|
| `1` | `bad input ranges`, because `E8 11 8D 47 09` is decoded as a call |
| `0` | `return (unsigned int)(a1 + 9);` |

**Loops with a constant start value.** In the first round, the condition of such a loop
has one value:

```asm
1183  mov   edx, 5
1188  lea   edi, [rdi+rdi*2+1]       ; loop
118c  mov   eax, edi
118e  mov   edi, eax
1190  sub   edx, 1
1193  jnz   short loc_1188
1195  retn
```

When IDA analyzes the branch for the first time, its way back into the loop is not in the
database yet. The analysis takes it from the instruction, and does not use what is before
the loop. A jump that IDA finds later revokes the result as soon as it leads to an
instruction that the result depends on. So does a reference that chernobog adds itself, for
example for another branch that is always taken. A condition that lost its result four times
in this way stays undecided until the database is closed.

**Ends of functions.** A branch that loses a reference, even for a short time, can be where
IDA ends the function. When the queues of auto-analysis are empty, chernobog looks at each
function whose last instruction is such a branch:

- If the code goes on behind it, IDA calculates the bounds of the function again, and the
  function gets the new end.
- Functions and tails in between are removed first, for example a single `RET`. If one has a
  name or a type, is a library function, is called, or is reached from somewhere else, the
  function stays as it is.
- If the function was marked as not returning, and neither you nor a type says so, IDA
  decides that again, and analyzes the calls of the function again.

A function that already ends there when the database is opened is not changed. Move its end
yourself, and set its prototype if it was decompiled before.

## Zero-register branches

**Form.** On AArch64, `CBZ` or `TBZ` on `WZR` or `XZR` is always taken, `CBNZ` or
`TBNZ` never. This follows from the architecture and needs no other condition.

**Effect.** Only the reference to the selected exit stays. The comment is
`always taken (architectural zero register)` or `never taken (…)`.

**Limits.** For a branch that is never taken, the reference to the next instruction is
lost as well. The function ends at the branch and is marked as not returning, and
functions that call it end after the call. Open such a file with
`CHERNOBOG_IDA_ZERO_REGISTER=0`. The comment stays when the instruction is patched to
another register.

## Indirect branches

**Form.** `CALL r` or `JMP r`, and the ARM equivalents.

**Admission.** The register value tracker of IDA finds one address for the register, at
most `CHERNOBOG_IDA_REGISTER_SCAN_DEPTH` instructions back (`0` uses the default of
IDA). The address is executable, not inside an item, and the instruction has no
reference of the same kind yet.

**Effect.** A reference and the comment `resolved to … (IDA register tracker)`.

**Proof.** None of its own: the finding is as reliable as the tracker. Targets that
need tables or conditions are found later, by [finite dispatch](finite-dispatch.md) and
[indirect control flow](../hikari/indirect-control.md).

## Jump gaps

**Form.** A near `JMP` forward over a few bytes that nothing refers to.

**Admission.** For every byte between the jump and its target:

- there are at most `CHERNOBOG_IDA_MAX_GAP` bytes, and all are loaded;
- no name, comment, type, manual or forced operand;
- no reference to it, except from this jump;
- not the start of a function, and not in another function than the first byte.

**Effect.** Each byte becomes a `db` item, so that junk does not swallow the first bytes
of the target. The same rules apply to the bytes that a get-PC gadget or a pair of
opposite branches skips.

## Direct jump targets

**Form.** A near `JMP` into a segment that is executable but has the type of a data
segment. Loaders create such segments for some files without a section table. IDA does
not decode the target by itself.

**Admission.** The reference of the jump exists, the target is loaded, undefined,
belongs to no function, has no user name inside the instruction, and has the same
32-bit or 64-bit mode. A target that is decoded, but whose next instruction is not, is
queued again.

**Effect.** The target becomes code and analysis continues there. The type and the
permissions of the segment stay. At most `CHERNOBOG_IDA_DIRECT_JUMP_TARGETS` targets are
tried; `direct_jump_decode_truncated` reports that there were more.

## Orphan functions

**Form.** The target of a direct call that belongs to no function.

**Admission.** The target is executable and is not the instruction after the call. A
target inside an existing function is left alone; functions are never split.

**Effect.** After auto-analysis, chernobog lets IDA create the function. If IDA refuses,
the function ends at the first return, at most `CHERNOBOG_IDA_ORPHAN_SCAN_INSNS`
instructions further. That scan is linear. A function with a return in the middle gets
a wrong end.

## Outlined wrappers

**Form.** A function whose name contains `HikariFunctionWrapper` and that only calls
another function.

**Admission.** One chunk, at most `CHERNOBOG_IDA_WRAPPER_MAX_INSNS` instructions, one
direct call, no other branch, no store to a global address, one return at the end, and
at most `CHERNOBOG_IDA_WRAPPER_MAX_CALLERS` callers. The function is not already marked
as library, thunk, hidden or outlined.

**Effect.** The function is marked as outlined, and Hex-Rays inlines it:

| `CHERNOBOG_DISABLE` | Pseudocode of the caller |
|---|---|
| `1` | `return HikariFunctionWrapper_1();` |
| `0` | `return indirect_target();` |

Without the name, the function is not touched.
[Outlined callee preservation](finite-dispatch.md#outlined-callee-preservation) keeps
the registers of the caller correct after such inlining.

## Assumptions

- The references in the database show every entry into the skipped bytes. A jump that
  IDA has not found can make a gap or a pair of branches wrong.
- Code does not modify itself.

## Source and tests

| Part | Place |
|---|---|
| All findings | `src/ida_analysis/native_engine.cpp`: `redundant_rep_prefix`, `handle_opposite_pair`, `handle_entry_predicate`, `handle_known_x86_flag`, `handle_zero_register`, `handle_indirect_branch`, `handle_jump_gap`, `safe_gap_candidate`, `remember_direct_jump_decode`, `bounded_function_end` |
| Ends of functions | `src/ida_analysis/native_engine.cpp`: `repair_cut_functions`, `remove_fragments`, `revoke_entered_proofs` |
| Conditions | `src/ida_analysis/x86_analysis.cpp`: `analyze_x86_condition_before` |
| Options | `src/ida_analysis/analysis_config.cpp` |

Tests: `chernobog.x86_abstract` for the flag model. Probes for IDA:
`tests/ida_native_prefix_gate_smoke.py`, `tests/ida_native_proof_lifecycle_smoke.py`
(known conditions), `tests/ida_counted_loops_probe.py` (loops and ends of functions),
`tests/ida_direct_jump_decode_probe.py`.

Unverified, because no test covers them: opposite branches, entry predicates,
zero-register branches, indirect branches, jump gaps, orphan functions and outlined
wrappers. The examples and limits of this page come from single runs.

Records: [conditions and jumps](../../records/native-x86/README.md).
