[← Native x86](README.md) · [Stack transfers](stack-transfers.md) · [Proof ownership](proof-ownership.md)

# Get-PC gadgets

Code that uses `CALL` to obtain its own address, and not to call a function. The native
analysis recognizes four forms by what the target does with the return address, finds
where execution continues, and corrects the listing and the microcode. A second group,
`PUSH` of an address without `CALL`, only gets a comment.

## Gadgets that start with CALL

### Form

A near `CALL` with a direct target. The first instruction at the target selects the
form:

| Form | First instruction | What follows | Execution continues at |
|---|---|---|---|
| Pop | `POP r` | No `RET` in the scanned instructions, `r` still known | The instruction after `POP` |
| Pop and push | `POP r` | Changes of `r` by constants, `PUSH r`, `RET` | Return address plus the sum of the changes |
| Read | `MOV r,[SP]` | Changes of `r` by constants, `PUSH r`, `RET` | The same. The original return address stays on the stack |
| Adjust | `ADD [SP],imm` | `RET` | Return address plus `imm` |
| Discard | `ADD SP,4` or `ADD SP,8` | Nothing. The constant is exactly one stack word | The instruction after `ADD` |

`SP` is `ESP` or `RSP`, `r` is a full-width general register other than `SP`. The
changes of `r` that are followed are `ADD` and `SUB` with an immediate, `INC`, `DEC` and
`LEA r,[r+disp]`.

### Admission

- 32-bit or 64-bit code, with natural operand and address size.
- The gadget has at most `CHERNOBOG_IDA_POP_RET_DEPTH` instructions after the first one.
- All of them are in the segment, function and execution mode of the first.
- Only this `CALL` leads to the first instruction, and only the instruction before leads
  to each of the others. One more reference to any of them rejects the gadget.
- Between the first instruction and `PUSH` or `RET`, only these instructions occur, and
  only on registers: `NOP`, `MOV`, `MOVZX`, `MOVSX`, `MOVSXD`, `LEA`, `XCHG`, `BSWAP`,
  `ADD`, `SUB`, `ADC`, `SBB`, `INC`, `DEC`, `AND`, `OR`, `XOR`, `NOT`, `NEG`, `CMP`,
  `TEST`, `SHL`, `SHR`, `SAR`, `ROL`, `ROR`, `CLC`, `STC`, `CMC`.
- A store to memory, a write to `SP`, or another `PUSH` or `POP` rejects the gadget.
- `RET` is near, has the natural width and no immediate.
- The address where execution continues is not inside the gadget. A 64-bit sum does not
  overflow; a 32-bit sum wraps.
- A forward target is at most `CHERNOBOG_IDA_MAX_GAP` bytes after the `CALL`.
- No reference that a user has added leads from the `CALL` to somewhere else.

These sequences look similar and stay ordinary calls:

| Sequence | Why |
|---|---|
| `call f` … `f: mov ebx,[esp]` / `ret` | A normal function that returns its return address |
| `call $+5` / `pop eax` / `ret` | `RET` returns to the caller of the function, not to a computed address |
| `call $+5` / `pop eax` / `mov [edi],eax` | The store ends the scan |

### Effect in the listing

- The fall-through and the call reference of `CALL` are replaced by one jump reference
  to the target. The comment names the form (`call+pop` or `call+discard`), the end of
  the gadget, the net change of the stack pointer and the stack accesses that remain.
- `RET` gets a reference to the address where execution continues, and a comment
  (`exact call-context return target …; CALL at …`).
- The target loses its function status. Target and continuation become code and, when
  they belong to no function, tails of the function with the `CALL`. Bytes between
  `CALL` and target become `db` under the rules for
  [jump gaps](control-flow-repair.md#jump-gaps).
- The stack delta at the target is corrected by one word.

No instruction byte changes. When a byte, boundary or permission that the result depends
on changes, chernobog removes its references and comments again. See
[proof ownership](proof-ownership.md).

**Separate function at the target.** IDA often makes a function of the gadget first.
After auto-analysis, chernobog deletes that function and adds its range as a tail. It
does so only for a function that IDA created by itself: it starts at the target and ends
with the `RET`, has no tails, user name, type, comment or data reference, is at most
4,096 bytes long, and has known stack deltas. The deleted function is recorded and comes
back when the proof is revoked. If you delete the tail yourself, the same change is not
made again until a byte at the `CALL` is patched.

**No-return flag.** A function that starts with the `CALL` can be marked as not
returning, because IDA saw no path to its end. The flag is cleared when the continuation
leads to a plain `RET` with a balanced stack within 16 instructions, and these are only
`NOP`, `MOV` of an immediate or register to a register, and `LEA SP,[SP+disp]` with a
displacement up to 64. A flag from a type or from the user stays.

### Effect in Hex-Rays

| Part | Change | Option |
|---|---|---|
| Flowchart | An edge from the block of `RET` to the block that starts at the continuation | `CHERNOBOG_IDA_CALL_POP_FLOWCHART` |
| Microcode | `RET` becomes `m_pop` of one word and `m_goto` to the continuation | `CHERNOBOG_IDA_CALL_POP_CODEGEN` |
| Generated microcode | An `m_ijmp` that is left at a resolved `RET` becomes `m_goto` | `CHERNOBOG_IDA_GENERATED_GOTOS` |

`CALL`, `RET` and the continuation must belong to the function that is decompiled. The
`RET` must have one `CALL` as its only context, found within
`CHERNOBOG_IDA_GADGET_SCAN_DEPTH` instructions. The `m_pop` keeps the stack access of
`RET`.

### Example

`E8` and `E8 11` are junk that a linear disassembler reads as the start of a call.

```asm
201120  55                 push  rbp
201121  48 89 e5           mov   rbp, rsp
201124  e8 01 00 00 00     call  loc_20112A      ; [chernobog][ida-analysis] call+pop
                                                 ; get-PC idiom; summary end=201130;
                                                 ; width=64 bits; net SP delta=0 bytes;
                                                 ; 3 modeled stack accesses retained;
                                                 ; flags effects retained
201129  e8                 db 0E8h
20112a  48 83 04 24 09     add   [rsp+8+var_8], 9
20112f  c3                 retn                  ; [chernobog][ida-analysis] exact
                                                 ; call-context return target 201132;
                                                 ; CALL at 201124; …
201130  e8 11              db 0E8h, 11h
201132  8d 47 07           lea   eax, [rdi+7]
201135  5d                 pop   rbp
201136  c3                 retn
```

| `CHERNOBOG_IDA_CALL_POP` | Function | Result of Hex-Rays |
|---|---|---|
| `0` | `201120`–`201130` | `positive sp value has been found` |
| `1` (default) | also `201132`–`201137` | `return (unsigned int)(a1 + 7);` |

The generated microcode at the `RET` keeps the read of the stack word:

```text
pop    kr00_8                  ; 20112F
goto   $in_adjust_resume       ; 20112F
```

### Limits

- A gadget with junk after the `CALL` that is entered from the first instruction of a
  function can stay split. IDA then attaches the continuation to the function that it
  made of the gadget. That function has a tail and is not moved, so the caller shows
  a call and `JUMPOUT`.
- The no-return flag stays set when the continuation uses other instructions, for
  example `ADD ESP,4`. The function is then shown as `__noreturn` without its return
  value. Clear the flag in the function properties.
- The stack column of the listing is not corrected after the continuation. Hex-Rays
  calculates its own deltas.
- The added tails and the corrected stack delta at the target are not removed when the
  proof is revoked. Only a function that was moved is restored.
- `CHERNOBOG_IDA_CALL_POP=0` turns off the listing part and the next section.

## Address on the stack without CALL

### Form

```text
push  imm32            ; 32-bit code, imm32 is the address after this instruction

push  r                ; 64-bit code
lea   r, [rip+disp]
xchg  [rsp], r
```

Both leave an address on the stack and restore the register.

### Admission

The instructions are adjacent, use the natural width and the same register, belong to
one function and segment, and are reached only from the one before. The register is not
`RSP`.

### Effect

A comment at the `PUSH`, no reference, and no change in the microcode:

```text
[chernobog][ida-analysis] stack address materialization 2011E0; width=64 bits; net SP
delta=-8 bytes; flags preserved; saved register restored; both stack writes and locked
XCHG retained
```

A `PUSH` that is part of a [stack transfer](stack-transfers.md) gets that comment
instead of this one.

## Proof and assumptions

- **Proved:** form, continuation, stack delta and whether the flags survive, by exact
  decoding of every instruction of the gadget. `chernobog_native_evidence(ea)` lists
  them as `get-pc-call`, `call-context-return` and `stack-address-materialization`, with
  the bytes that the result depends on.
- **Assumed:** a flat stack, completion without an exception, and that the references in
  the database show every entry into the gadget. An entry that IDA does not know, such
  as a computed jump into the middle, makes the result wrong.
- The return target holds for the call context of this `CALL`. It says nothing about
  other executions of the same `RET`.

## Source and tests

| Part | Place |
|---|---|
| Forms and values | `src/ida_analysis/native_classifier.cpp`: `classify_get_pc_gadget`, `classify_push_get_pc` |
| Decoding and entries | `src/ida_analysis/get_pc_ida.cpp`: `classify_ida_get_pc_call` |
| Listing | `src/ida_analysis/native_engine.cpp`: `handle_call_pop`, `install_call_return_fact`, `handle_push_get_pc`, `transfer_auto_get_pc_function`, `repair_get_pc_noreturn_flags` |
| Flowchart and microcode | `src/ida_analysis/early_hexrays.cpp`: `repair_flowchart`, `resolve_gadget_return_summary`, `convert_resolved_returns` |

Tests: `chernobog.core`. Probes for IDA: `tests/ida_get_pc_smoke.py`,
`tests/ida_get_pc32_smoke.py`, `tests/ida_get_pc32_rejections.py`,
`tests/ida_get_pc_region_probe.py`, `tests/ida_get_pc_noreturn_probe.py`,
`tests/ida_get_pc_microcode_probe.py`, `tests/ida_native_negative_smoke.py`. The
fixtures are `get_pc*.S` in `tests/vmp_native/`.

Records: [get-PC](../../records/native-x86/README.md).
