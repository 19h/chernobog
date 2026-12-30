[← Native x86](README.md) · [Dataflow](dataflow.md) · [Memory](memory.md)

# State

What the native x86 analysis knows at one instruction, how much of it can be held at a
time, and which events make it unknown again.

## Contents

| Part | What is held | Bound |
|---|---|---|
| Registers | For each of the 16 general registers, which of its 64 bits are known, and their values | 16 × 64 bits |
| Status flags | `CF`, `PF`, `AF`, `ZF`, `SF`, `OF`, each known or unknown | 6 |
| Direction flag | Known clear, known set, or unknown | 1 |
| Stack | Words relative to the stack pointer, starting at the top | 64 words |
| Memory | Single bytes at known addresses | 128 bytes |

Everything is unknown at the start: at the entry of a function, after a call, and
wherever control can arrive from code that is not followed. Nothing is assumed about
arguments, `DF`, preserved registers or the initial contents of writable memory.

There are no symbolic values. "`EAX` equals `EDI`" cannot be expressed; a register is
known only as constant bits. XMM, x87, segment, control and debug registers are not
part of the state.

## Registers and slices

A register operand is a slice: `AL` is bits 0 to 7 of `RAX`, `AH` is bits 8 to 15.

- A write of 8 or 16 bits changes only its slice. The other bits keep what was known.
- A write of 32 bits in 64-bit code makes the upper half known zero, also when the
  written value itself is unknown.
- `SPL`, `BPL`, `SIL`, `DIL` and `R8B` to `R15B` are slices like `AL`.

Known bits do not have to form a complete value. After `or eax, 10h`, bit 4 of an
unknown `EAX` is known to be one, which is enough to decide `ZF`. Only some
instructions use and produce such partial knowledge; others need all bits of an
operand. The tables in [arithmetic](arithmetic.md) and
[data movement](data-movement.md) tell which.

## Stack

The stack is a list of words on top of memory that is otherwise unknown. The stack
pointer itself does not have to be known.

| Instruction | Effect on the list |
|---|---|
| `PUSH`, `PUSHF` | Adds a word, known or unknown. Beyond 64 words the deepest one is dropped |
| `POP`, `POPF` | Removes the top word. An empty list gives an unknown value |
| `MOV [SP], register` with a full word | Replaces the top word |
| `XCHG` of `[SP]` with a full register | Exchanges the top word |

`[SP]` stands for `[ESP]` or `[RSP]` without displacement, index and segment override,
at full width. These instructions can read the top word: `MOV`, `PUSH`, `POP`, `XCHG`,
`XADD`, `SHLD`, `SHRD`, `BSF`, `BSR`, `MUL` and `IMUL`. `CMP`, `ADD` and the other
arithmetic instructions cannot, and no instruction reads a deeper word such as
`[RSP+8]`.

## Direction flag

`CLD` and `STD` define it, as single bytes `FC` and `FD`. `PUSHF` stores it and `POPF`
restores it. It matters only for [string instructions](string-instructions.md).

## What becomes unknown when

| Event | Registers | Flags | Stack | Memory |
|---|---|---|---|---|
| Instruction outside the model, `CALL` | All | All, and `DF` | All | All |
| Store to an unknown address | | By instruction | All | All |
| Store to a known address | | By instruction | All, except for the two `[SP]` forms above | The bytes that it overwrites |
| `PUSH`, `POP`, `PUSHF`, `POPF` | | By instruction | See above | All |
| Any other write to the stack pointer, such as `add rsp, 8` | The written slice | By instruction | All | |
| `PUSHA`, `POPA` | All | | All | All |
| `PUSH` or `POP` with a 16-bit operand or an address-size prefix | Stack pointer, and the destination of `POP` | `POPF`: all | All | All |
| `POP` into memory or a segment register | Stack pointer for memory | | All | All |

Two rows surprise most often:

- A store anywhere clears the stack list, because the stack may be what was
  overwritten.
- A `PUSH` clears the tracked memory, because the pushed word may overwrite it.

## Joins

Where paths meet, a bit, flag or memory byte stays known only if every path has it with
the same value. Stack lists are compared from the top; the shorter length remains.
[Dataflow](dataflow.md) describes how several states are kept apart to avoid this loss.

## Example

The target is assembled from slices of `ECX`. The upper half of `RCX` is known because
`xor ecx, ecx` is a 32-bit write.

```asm
401000  31 c9       xor     ecx, ecx
401002  b5 40       mov     ch, 40h
401004  b1 10       mov     cl, 10h
401006  c1 e1 08    shl     ecx, 8
401009  b1 0e       mov     cl, 0Eh
40100b  51          push    rcx
40100c  c3          retn                ; [chernobog][ida-analysis] exact push/return
                                        ; target 40100E; …
40100d  cc          db 0CCh
40100e  b8 05 …     mov     eax, 5
401013  c3          retn
```

| Analysis | Pseudocode |
|---|---|
| Off (`CHERNOBOG_DISABLE=1`) | `JUMPOUT(0x40100E);` |
| On | `return 5;` |

## Proof and assumptions

- **Proved:** each known bit has its value on every followed path, by exact decoding
  and by the transfer rules of the instructions.
- **Assumed:** the [common assumptions](README.md). Two of them concern the state
  directly. A `MOV` to a segment register does not discard tracked memory, because the
  bases of `DS`, `ES` and `SS` are taken to be zero before and after it. A write to
  tracked memory by another thread or by an exception handler goes unnoticed.

## Limits

- When a 129th memory byte is stored, the byte with the lowest address is dropped.
- 16-bit code is not analyzed.

## Source and tests

| Part | Place |
|---|---|
| Known bits, slices and joins | `src/common/x86_abstract.h`: `Word`, `Flags` |
| The complete state | `src/ida_analysis/x86_analysis.cpp`: `State`, `State::step`, `register_slice` |

Tests: `chernobog.x86_abstract`. Probes for IDA: `tests/ida_dataflow_probe.py`,
`tests/ida_direction_probe.py`, `tests/ida_register_logic_probe.py`.

Records: [values and flags](../../records/native-x86/README.md#values-and-flags).
