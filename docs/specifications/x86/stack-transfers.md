[← Native x86](README.md) · [Get-PC](get-pc.md) · [Dataflow](dataflow.md)

# Stack transfers

Jumps that are written as a return: a push of the target followed by `RET`, and the
32-bit stubs that also leave a continuation on the stack. The native analysis finds
the target before the function is lifted, so that IDA and Hex-Rays see the edge.

## PUSH and RET

### Form

```text
push  source        ; immediate, register or memory
ret                 ; near, optionally with an adjustment
```

Both instructions are adjacent and use the natural stack width: 32 bits in 32-bit
code, 64 bits in 64-bit code.

### Admission

The pair is a stack transfer when all of these hold:

- Address size and operand size are natural, and the `PUSH` is not 16 bits wide.
- `RET` is a near return in the same segment, function and execution mode.
- Nothing except the fall-through from `PUSH` leads to `RET`.
- An immediate is `6A ib` or `68 id` without prefixes, and its bytes agree with the
  decoded operand. It is sign-extended to the stack width.
- An adjustment is `C2 iw`, and its bytes agree with the decoded operand.

The target is known when the source has one value on every path that the
[dataflow](dataflow.md) admits:

| Source | The value comes from | `target_basis` |
|---|---|---|
| Immediate | The instruction | `immediate` |
| Register | The definitions of the full register | `register-definition` |
| `[ESP]` or `[RSP]` | A complete word that the same code stored there before | `stack-definition` |
| Memory that cannot change | The loaded bytes | `immutable-memory` |
| Writable memory | Stores by the same code that cover the complete word | `memory-definition` |

Memory cannot change when its segment is readable and not writable, is not an
external segment, every byte is loaded, and no data reference writes to it. The bytes
that the file holds for writable memory are never used as a value. A segment override
leaves the target unknown, because the base of `FS` and `GS` is not known.

The target must also be executable.

### Effect

| Result | In the database |
|---|---|
| Known target, plain `RET` | A jump reference from `RET` to the target and a comment. An undefined target becomes code |
| Known target, `RET imm16` | A comment with the target. No reference, because the stack is also adjusted |
| Unknown target | A comment that calls it a candidate. No reference |

No instruction byte changes. The stack write of the `PUSH` stays part of the program:
the net change of the stack pointer is zero, or the adjustment, but the word below it
has been overwritten. The comment says so.

The references and comments belong to chernobog. They are removed when a byte, a
function boundary or a permission that they depend on changes. See
[proof ownership](proof-ownership.md).

### Example

```asm
4010c3  b9 bd 10 40 00    mov   ecx, 4010BDh
4010c8  83 c1 11          add   ecx, 11h
4010cb  51                push  ecx
4010cc  c3                retn            ; [chernobog][ida-analysis] exact push/return
                                          ; target 4010CE; width=32 bits; net SP
                                          ; delta=0; stack write=4 bytes retained
4010cd  cc                db 0CCh
4010ce  b8 09 00 00 00    mov   eax, 9
4010d3  c3                retn
```

| `CHERNOBOG_IDA_PUSH_RET` | Function | Pseudocode |
|---|---|---|
| `0` | Ends at the `RET` | `return push_reg_target();` |
| `1` (default) | Includes the code at `4010CE` | `return 9;` |

For the immediate form, Hex-Rays prints the same pseudocode with and without this
analysis. The reference in the listing is the difference.

`chernobog_native_evidence(0x4010C3)` returns the proof:

```json
{
  "kind": "stack-transfer",
  "truth": "native-proof",
  "fresh": "true",
  "source": "0x4010cb",
  "site": "0x4010cc",
  "target": "0x4010ce",
  "target_basis": "register-definition",
  "width_bits": "32",
  "stack_delta_bytes": "0",
  "stack_write_bytes": "4",
  "stack_write_offset_bytes": "-4",
  "dependency_0": "0x4010cb:51;code;owner=0x4010c3;permissions=5;segment_bitness=1",
  …
}
```

### Target sets

When paths carry different values, there is no single target. The evidence then has a
target cover: up to eight alternative states are followed separately, and the cover
lists the value that each of them pushes.

| Field | Meaning |
|---|---|
| `target_cover_complete` | `true` when every represented input has an exact value |
| `target_cover_values` | The values |
| `target_cover_unknown_inputs` | Inputs whose value is unknown |
| `target_cover_widened` | More than eight alternatives were joined into one |

A complete cover contains every destination of a normal completion. It does not say
that each member is reached, and it adds no reference.

### Proof and assumptions

- **Proved:** the target, by exact decoding and by dataflow over the admitted graph.
- **Assumed:** `CS`, `DS`, `ES` and `SS` are flat, the instructions complete without
  an exception, and nothing outside the analyzed code writes to the memory in
  question, for example another thread or a debugger.

### Limits

- The dataflow follows at most 64 instructions before the `PUSH`.
  `CHERNOBOG_IDA_REGISTER_SCAN_DEPTH` lowers this, and `0` selects 64.
- At most 128 bytes of local writable memory are tracked at a time.
- Far returns, and pairs with an instruction between them, are not stack transfers.
- `CHERNOBOG_IDA_PUSH_RET=0` turns off this analysis and the listing part of the
  stubs below.

## Stack stubs

A 32-bit stub that jumps to a handler and leaves a continuation for it on the stack.

### Form

`R` is any general register except `ESP`. `PUSH R` can also be written as
`LEA ESP,[ESP-4]` and `MOV [ESP],R`.

```text
push  R
push  R
lea   R, [imm32]          ; continuation, in two parts
lea   R, [R+disp]
mov   [esp+4], R
lea   R, [imm32]          ; handler, in two parts
lea   R, [R+disp]

push  R                   xchg  [esp], R
mov   R, [esp+4]    or    ret
ret   4
```

At the entry of the handler, with `S` as the value of `ESP` before the stub:

```text
EIP = handler    ESP = S-4    [ESP] = continuation    R = its value before the stub
```

### Admission

The bytes must match exactly, without prefixes. Every instruction is code, belongs to
the same function and segment, and is reached only from the one before it. The handler
is not inside the stub.

### Effect

- **Listing.** A comment with the handler, the continuation and the adjustment. If the
  handler is executable, also a jump reference from `RET` to it.
- **Flowchart.** An edge from the block of the `RET` to the block of the handler.
- **Microcode.** The `RET` becomes `m_pop` of one word, `m_add` of the adjustment to
  `ESP` if there is one, and `m_goto` to the handler. All other instructions of the
  stub are generated as usual.

The flowchart and the microcode change only when the complete stub and the handler
belong to the function that is being decompiled. Otherwise only the listing changes.
`CHERNOBOG_IDA_CALL_POP_FLOWCHART` and `CHERNOBOG_IDA_CALL_POP_CODEGEN` control these
two parts.

The continuation is an ordinary value on the stack. It is not treated as the target,
and the handler is not skipped.

### Proof and assumptions

- **Proved:** target, stack contents and the restored register, by exact decoding.
- **Assumed:** a flat 32-bit stack and completion without an exception.
- **Kept:** all flags, every stack access, and the implicit lock of `XCHG` with memory.

### Limits

128 bytes and 32 instructions. Up to 256 references into the stub are inspected; one
more rejects it.

## Source and tests

| Part | Place |
|---|---|
| Classification of `PUSH`/`RET` | `src/ida_analysis/native_classifier.cpp`: `classify_push_return` |
| Decoding and memory checks | `src/ida_analysis/get_pc_ida.cpp`: `classify_ida_push_return` |
| Values and target sets | `src/ida_analysis/x86_analysis.cpp` |
| Stubs | `src/ida_analysis/stack_stub.cpp`, `classify_ida_stack_stub32` |
| References and comments | `src/ida_analysis/native_engine.cpp`: `handle_push_return`, `handle_stack_stub` |
| Flowchart and microcode | `src/ida_analysis/early_hexrays.cpp` |

Tests: `chernobog.core`, `chernobog.stack_stubs`. Probes for IDA:
`tests/ida_stack_transfer_smoke.py`, `tests/ida_push_immediate32_probe.py`,
`tests/ida_stack_stub_smoke.py`. `tests/vmp_native/stack_stubs32.S` is a bootable
image that executes all 84 variants of the stubs in QEMU and compares registers,
flags and stack. Execution on a physical 32-bit processor is unverified.

Records: [stack transfers](../../records/native-x86/README.md#stack-transfers).
