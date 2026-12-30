[← Native x86](README.md) · [State](state.md) · [Stack transfers](stack-transfers.md)

# Memory

When a memory operand has a value in the native x86 analysis, and which writes take the
value away again.

## Two sources

| Source | Used by | Rule |
|---|---|---|
| Bytes that the analyzed code stored | Every instruction that reads memory | The store and the read are on the followed paths, at known addresses |
| Bytes of the file in memory that cannot change | Only the direct operand of a `PUSH` before `RET` | See [stack transfers](stack-transfers.md) |

The file's bytes of writable memory are never used as a value. The state does not use
the bytes of read-only memory either: after `mov eax, [constant]`, `EAX` is unknown in
this analysis. Hex-Rays and the later passes of chernobog fold such loads by their own
rules.

[Finite dispatch](finite-dispatch.md) reads tables by separate rules.

## Address

The address of an operand is known when all of these hold:

- The address size is natural: 32 bits in 32-bit code, 64 bits in 64-bit code.
- There is no segment override, also not a redundant one. The bases of `FS` and `GS`
  are unknown.
- Base and index register are complete, or the operand is direct or relative to `RIP`.

The bytes must lie in one segment that is readable and is not an external segment. A
store must also find the segment writable, otherwise it is not tracked.

## Store and load

A store of 1, 2, 4 or 8 bytes with a known value and address is remembered byte by
byte. A load has a value when each of its bytes is known. Size and alignment of the
stores do not matter:

```asm
mov   word ptr [cell], 5678h
mov   word ptr [cell+2], 1234h
mov   eax, [cell]                 ; 12345678h
```

| Reads tracked bytes | Writes tracked bytes |
|---|---|
| `MOV` `MOVZX` `MOVSX` `MOVSXD`, except into the stack pointer | `MOV` |
| Arithmetic, logic, shifts and rotates | The same, with a memory destination |
| `XCHG` `XADD` `SHLD` `SHRD` `BTC` `BTR` `BTS` | The same |
| `BT` `BSF` `BSR` `MUL` `IMUL` | |
| `LODS` `CMPS` `SCAS` `MOVS` | `MOVS` `STOS` |

`CMOVcc`, `PUSH` and `SETcc` do not take part: `CMOVcc` and `PUSH` do not read tracked
bytes, and `SETcc` does not store its result.

## Loss

| Event | Tracked bytes that become unknown |
|---|---|
| Store of an unknown value to a known address | The bytes that it overwrites |
| Store to an unknown address, or with a segment override or an address-size prefix | All |
| `PUSH`, `POP`, `PUSHF`, `POPF`, `PUSHA`, `POPA` | All |
| `CALL`, and any instruction outside the model | All |
| Paths that meet with different bytes | Those bytes |
| A 129th byte | The one with the lowest address |

There is no alias analysis. `mov byte ptr [rdi], 0` with an unknown `RDI` may hit any
address, so that everything is forgotten.

Stack words are a separate list. They are described in [state](state.md).

## Example

```asm
401030  c7 04 25 … 4f 10 40 00    mov     dword ptr cell, offset cell_landing
40103b  c7 04 25 … 00 00 00 00    mov     dword ptr cell+4, 0
401046  ff 34 25 …                push    cell
40104d  c3                        retn    ; [chernobog][ida-analysis] exact push/return
                                          ; target 40104F; …
```

`chernobog_native_evidence(0x401030)` names the source of the target:

```json
…
"kind": "stack-transfer",
…
"target": "0x40104f",
"target_basis": "memory-definition",
…
```

The jump reference exists only with the analysis. The pseudocode is
`return cell();` with and without it, because Hex-Rays keeps the load from writable
memory.

With `mov byte ptr [rdi], 0` before the `PUSH`, the same pair stays unresolved:

```asm
401080  c3                        retn    ; [chernobog][ida-analysis] stack-mediated
                                          ; transfer candidate; unresolved target; …
```

## Proof and assumptions

- **Proved:** a tracked byte was stored by the analyzed code on every followed path,
  and no modelled instruction has overwritten it since.
- **Assumed:** the [common assumptions](README.md). In particular, nothing outside the
  analyzed code writes to tracked memory. For memory that a device, another thread,
  the kernel or a debugger changes, a tracked value can be wrong, and there is no check
  for it.
- **Assumed:** segment permissions in the database are those of the running program.

## Limits

- 128 bytes at a time, stored in the last instructions that the
  [dataflow](dataflow.md) follows.
- Values that are read from outside the program, for example by `IN`, `CPUID` or a
  system call, are never known. Except for `RDTSC`, these instructions also discard the
  state.

## Source and tests

| Part | Place |
|---|---|
| Addresses | `src/ida_analysis/x86_analysis.cpp`: `State::memory_address`, `readable_range`, `writable_range` |
| Load, store and loss | The same file: `State::read_memory`, `store_memory`, `invalidate_memory` |
| Query for one word | The same file: `analyze_x86_memory_before` |
| Memory that cannot change | `src/ida_analysis/get_pc_ida.cpp`: `classify_ida_push_return` |

Probes for IDA: `tests/ida_dataflow_probe.py`, `tests/ida_native_evidence_probe.py`,
`tests/ida_indirect_jump_memory_probe.py`.

Records: [writable memory](../../records/native-x86/README.md#writable-memory).
