[← Virtualized code](README.md) · [Summaries](summaries.md) · [Capture](capture.md) · [IDC functions](../../reference/idc/vm.md)

# Regions

`chernobog_vm_regions(ea)` lists the places in a function that read a virtual
instruction, optionally decode it, and jump through it. It also reports how far the
native code can be followed from the start of the function, and what stops it. The
result is a list of candidates. A candidate is matched by shape and is not a confirmed
virtual machine.

## Form

A candidate is a path of 3 to 256 instructions with one entry. It consists of these
stages, in this order:

```text
read      load  value, [vip]          forward: the load comes first
          add   vip, n                backward: sub vip, n comes first
decode    add/sub/xor  value, key     optional
          ...                         any number of steps on value
          same operation  key, value
push      sub   vsp, w                optional, followed by a second read and decode
          mov   [vsp], value
          stack check                 optional
dispatch  jmp   [base + value*8]      table, for an 8-bit read
          add base, value; jmp base   relative, for a 32-bit read
```

No register is fixed. The recognizer assigns the roles from the operands:

| Role | Field | Meaning |
|---|---|---|
| Virtual instruction pointer | `vip_register` | Base of the read. It moves by the size of the read |
| Value | `value_register` | Receives the last read and selects the target |
| Key | `key_register` | Used to decode, and changed by the decoded value |
| Dispatch base | `dispatch_base_register` | Handler table, or base of a relative target |
| Virtual stack | `virtual_stack_register` | Only in a handler that pushes |
| Payload | `payload_value_register` | The immediate that is pushed |

Register numbers follow the encoding: 0 to 7 are `AX CX DX BX SP BP SI DI`, 8 to 15 are
`R8` to `R15`. `-1` means that the candidate has no such role.

## Admission

### Read

- The operand is plain `[reg]`: no displacement, no index, no segment prefix, natural
  address size.
- The read has 8, 16, 32 or, in 64-bit code, 64 bits. A read of 8 or 16 bits is
  zero-extended into a 32-bit register, as in `movzx eax, byte ptr [rsi]`. A 64-bit
  destination is not recognized.
- The pointer moves with `ADD` or `SUB`, by exactly the number of bytes that were read.
  `INC`, `DEC` and `LEA` do not count.
- Value and pointer are different registers, and neither is the native stack pointer.

### Decode

- The first step combines value and key with `ADD`, `SUB` or `XOR`, at the width of the
  read.
- Steps on the value alone may follow: `ADD`, `SUB`, `XOR`, `ROL`, `ROR` with an
  immediate, and `NEG`, `NOT`, `INC`, `DEC`, `BSWAP`.
- The key is then changed by the first operation, with the value as its source. In
  64-bit code with 32-bit reads this change has the form
  `push key; op [rsp], value; pop key`.
- A decoding without a key is not recognized.

### Push

- The virtual stack moves down by the width of the payload, at least 16 bits, and the
  payload is stored at its new top.
- A second read with the same pointer and direction follows. If both reads are decoded,
  they use the same key.
- A stack check is `lea r, [rsp+d]; cmp vsp, r; ja continue`, where `d` is `100h` or
  `140h`, or `60h` or `80h` in 32-bit code. It follows the store. With a relative
  dispatch it stands before the last jump instead. Only the taken `JA` is part of the
  candidate. The code that moves the stack is not.

### Dispatch

| Last read | Accepted dispatch |
|---|---|
| 8 bits, 64-bit code | `jmp [base+value*8]`, no displacement |
| 8 bits, 32-bit code | `jmp [table+value*4]`, no base register |
| 32 bits, 64-bit code | `movsxd value, value32`, `add base, value`, `jmp base` |
| 32 bits, 32-bit code | `add base, value`, `jmp base` |
| 16 or 64 bits | None |

`push target; ret` counts as `jmp target`. The record then says
`transfer_kind: "push/near-return"`.

### Path

- Every instruction follows the previous one, or is the target of its direct `JMP`. The
  path may therefore consist of several pieces.
- No other code reference leads into the path after its first instruction. An
  instruction with more than 64 references also ends it.
- Instructions do not overlap, and have no `LOCK` or `REP` prefix.
- `NOP` is ignored. So are `CMP`, `TEST`, `STC`, `CLC` and `CMC` on registers, unless
  the path has a stack check.
- Any other instruction between the stages rejects the path. There are two exceptions:
  changes of the value register before a backward read, and changes of a key between its
  `push` and `pop`.

## Search

The search starts from the function that contains `ea`, in three passes:

| Pass | Where | Limit | When reached |
|---|---|---|---|
| Linear | Items of the function | 1024 instructions | `truncated` |
| Reachable code | Existing code references, also into code without a function | 1024 heads, 4096 references | `reachability_truncated` |
| Paths | From each load, or `SUB reg, 1/2/4/8` | 8192 steps | `path_scan_truncated` |

Code of another function is not searched. `foreign_function_stops` counts such places.
At most 64 candidates are returned, and `omitted` counts the rest.

The start of a candidate is the read, not the start of the handler. Work before the
read, such as the addition of a virtual `ADD`, is not in the candidate. A handler that
pushes gives two candidates: the complete one, and one that starts at its second read.

## Boundary

`boundary_audit` in the same result answers how far the native code can be followed from
the start of the function without a guess. It decodes instructions, follows direct
transfers, and stops at each place that needs more knowledge. The limits are 1024
instructions, 64 references into one instruction, and 8192 references in total.

| `reason` | Meaning |
|---|---|
| `unresolved_indirect` | An indirect jump |
| `unresolved_return` | A return. It may be a dispatch, so it does not prove an exit |
| `call_requires_summary` | A call. Neither its target nor the code after it is followed |
| `external_code_entry` | Code outside the audited part refers into it |
| `unverified_internal_xref` | A reference inside that the decoding does not explain |
| `unsupported_control` | Another control transfer |
| `shared_function_tail`, `foreign_function` | The code belongs to several functions, or to another one |
| `overlapping_instruction`, `missing_code_head` | The target is inside an instruction, or is not code |
| `unmapped_target`, `nonexecutable_target` | The target cannot be executed |
| `unloaded_instruction_byte` | The database has no value for a byte |
| `mode_boundary` | The bitness changes |
| `head_limit`, `incoming_limit` | A limit |

`execution_admitted` is always `false`: the audit never permits a later step to run
code.

## Example

This handler decodes a byte, pushes it on the virtual stack, and dispatches:

```text
2011b5  movzx   edx, byte ptr [rsi]
2011b8  add     rsi, 1
2011bc  xor     dl, bl
2011be  rol     dl, 3
2011c1  add     dl, 7
2011c4  xor     bl, dl
2011c6  sub     rbp, 2
2011ca  mov     [rbp+0], dx
2011ce  movzx   eax, byte ptr [rsi]
2011d1  add     rsi, 1
2011d5  xor     al, bl
2011d7  rol     al, 3
2011da  add     al, 7
2011dc  xor     bl, al
2011de  jmp     qword ptr [rdi+rax*8]
```

The record, without the fields that are empty here:

```text
vm_candidate            0x2011b5:0x2011de
classification          local immediate-push scaffold; source continuation unproved
payload_read            0x2011b5      payload_bits             8
payload_store           0x2011ca      stored_bits              16
read                    0x2011ce      direction                forward
vip_register            6             key_register             3
value_register          0             payload_value_register   2
dispatch_base_register  7             virtual_stack_register   5
dispatch_kind           indexed table
truth                   candidate
```

The function has six candidates. A handler of the same program is missing from the list:

```text
2011a8  movzx   eax, byte ptr [rsi]
2011ab  inc     rsi                     ; not ADD
2011ae  xor     al, bl
2011b0  xor     bl, al
2011b2  jmp     qword ptr [rdi+rax*8]
```

The boundary audit decodes 14 instructions and stops at the first dispatch with
`unresolved_indirect`, although IDA knows the five targets of its table.

## Nothing was found

| Observation | Likely reason |
|---|---|
| `available: false` | No function at `ea`, not x86, or 16-bit code |
| No records, no limit reached | The dispatch has another form. Compare it with the stages above |
| `truncated` or another limit | The function is too large. Handlers after the limit are not listed |
| `foreign_function_stops` is not zero | IDA made separate functions of the handlers. Ask for each of them |
| A handler in the middle is missing | Another code reference leads into it |

## Proof and assumptions

- **Matched by shape:** the candidate and all roles.
- **Assumed:** the code references of the database. An entry that IDA does not know is
  not noticed.
- **Unverified:** that the code belongs to a virtual machine, that the path is ever
  executed, and that the bytes at run time are those of the database.

`shape_group` numbers candidates with the same `normalized_shape`: the same instructions
after the registers are replaced by their roles. It is an index for sorting. Equal
[effects](summaries.md) are proved separately.

## Source and tests

| Part | Place |
|---|---|
| Recognizer | `src/vm/region.cpp`: `recognize`, `normalized_shape` |
| Decoding and search | `src/vm/ida_regions.cpp`: `decode`, `inspect_regions` |
| Boundary | `src/vm/boundary.cpp`: `audit_boundaries` |

Tests: `chernobog.vm_regions`, `chernobog.vm_push_handlers`, `chernobog.vm_boundaries`.
Probes for IDA: `tests/ida_vm_regions_probe.py`, `tests/ida_vm_path_probe.py`,
`tests/ida_vm_stack_dispatch_probe.py`, `tests/ida_vm_push_handlers_probe.py`,
`tests/ida_vm_boundary_probe.py`.

Records: [candidates and summaries](../../records/vm-regions/README.md#candidates-and-summaries).
