[← Native x86](README.md) · [State](state.md) · [Memory](memory.md)

# Data movement

Instructions that copy, exchange, extend or select values. None of them changes a
status flag, except `XADD`, `SAHF` and `POPF`.

## Register and memory moves

"Complete" means that all bits of the source are known. "Partial" means that single
known bits are carried over.

| Instruction | Source | Effect |
|---|---|---|
| `MOV r, r` and `MOV r, imm` | Complete | The destination is known. A partly known source gives an unknown destination |
| `MOV r, [m]` | Tracked bytes, or the word at the stack top | The destination is known |
| `MOV [m], r` and `MOV [m], imm` | Complete | The bytes are tracked if the address is known |
| `MOV [SP], r` with a full register | Complete or unknown | Replaces the word at the stack top |
| `MOV` to or from a segment, control or debug register | | A general destination is unknown. Writing a segment register clears the stack list |
| `MOVZX` `MOVSX` `MOVSXD` | Complete register, or tracked bytes | The extended value |
| `LEA` | Base and index complete | The address, cut to the operand size. A segment override has no effect. 16-bit addresses are unknown |
| `BSWAP`, 32 and 64 bits | Partial | The bytes in reverse order |
| `BSWAP`, 16 bits | | The complete 64-bit register is unknown, because the result is undefined |
| `CBW` `CWDE` `CDQE` | Partial | The low half is kept. The upper half is known if the sign bit is known |
| `CWD` `CDQ` `CQO` | Partial | `DX`, `EDX` or `RDX` is known if the sign bit of the accumulator is known |

Three points explain most missing values:

- `MOV`, `MOVZX` and `MOVSX` do not copy partial knowledge. After `or eax, 1` and
  `mov ecx, eax`, `EAX` is known to be nonzero and `ECX` is not.
- Loads from read-only data are unknown. Only bytes that the analyzed code stored are
  tracked. See [memory](memory.md).
- A write to a register that aliases the stack pointer clears the stack list.

`BSWAP` with 16 bits is accepted in the encodings `66 0F C8+r`, and in 64-bit code also
`66 40 0F C8+r` and `66 41 0F C8+r`. Other encodings, and `BSWAP` with a `LOCK`, `REP`
or `REPNE` prefix, make the complete state unknown. The sign extensions are accepted
without redundant prefixes only.

## Exchanges

| Instruction | Effect |
|---|---|
| `XCHG r, r` | Each register receives the other value, if that value is complete |
| `XCHG r, [m]` with a known, writable address | The register receives the tracked bytes, the memory receives the register |
| `XCHG r, [SP]` with a full register | The register and the word at the stack top are exchanged |
| `XADD` | The source receives the old destination, partial for a register. The destination receives the sum, if both are complete. The flags are those of `ADD` |
| `CMPXCHG`, `CMPXCHG8B`, `CMPXCHG16B` | Not in the model. The complete state is unknown |

Both operands are read before either is written. `XADD` with a `LOCK` prefix is
accepted for a memory destination only.

## Stack instructions

| Instruction | Effect |
|---|---|
| `PUSH r`, `PUSH imm`, `PUSH [SP]` | Adds the word. Immediates are sign-extended |
| `PUSH [m]` | Adds an unknown word, even if the bytes are tracked |
| `POP r` | The register receives the top word |
| `POP [m]` | The word is discarded. The stack pointer and all tracked memory are unknown |
| `PUSHF` | Adds a word with the known status flags and `DF` |
| `POPF` | Restores them from the known bits of the word |
| `PUSHA` `POPA` | All registers, the stack and tracked memory are unknown. The flags stay |

`PUSH [m]` followed by `RET` is the exception for memory: the target of such a pair is
looked up separately, as described in [stack transfers](stack-transfers.md).

Every `PUSH`, `POP`, `PUSHF` and `POPF` clears the tracked memory. See
[state](state.md).

## CMOVcc and SETcc

[Flags](flags.md) describes when the condition is decided.

| Instruction | Condition decided | Condition not decided |
|---|---|---|
| `SETcc r8` | The byte is 0 or 1 | The byte is unknown |
| `SETcc [m]` | The byte in memory is unknown | The byte in memory is unknown |
| `CMOVcc r, r` | The selected register, if it is complete | Unknown, even if both have the same value |
| `CMOVcc r, [m]` | False: the old value of the destination, if it is complete. True: unknown | Unknown |

A 32-bit `CMOVcc` in 64-bit code clears the upper half in every case.

These are the rules for the state of the analysis. In microcode, a decided `SETcc` to
memory stores its constant, and a decided `CMOVcc` from memory reads it.

## LAHF and SAHF

`LAHF` copies each known flag to its bit of `AH`. Bit 1 of `AH` is one, bits 3 and 5 are
zero. `SAHF` takes `CF`, `PF`, `AF`, `ZF` and `SF` from the known bits of `AH`. Only the
encodings without prefix, `9F` and `9E`, are accepted. Others make the complete state
unknown.

## Example

```asm
401000  b9 00 40 10 1f    mov     ecx, 1F104000h
401005  0f c9             bswap   ecx           ; 0040101Fh
401007  ba 01 00 00 00    mov     edx, 1
40100c  0f c1 ca          xadd    edx, ecx      ; edx = 00401020h, ecx = 1
40100f  87 d1             xchg    edx, ecx
401011  51                push    rcx
401012  c3                retn                  ; [chernobog][ida-analysis] exact
                                                ; push/return target 401020; …
…
401020  b8 06 00 00 00    mov     eax, 6
401025  c3                retn
```

The comments behind `BSWAP` and `XADD` are added here; the one behind `RET` is from
chernobog.

| Analysis | Function | Pseudocode |
|---|---|---|
| Off (`CHERNOBOG_DISABLE=1`) | Ends at the `RET` | `return move_landing(a1, a2, a3: 1);` |
| On | Includes the code at `401020` | `return 6;` |

## Proof and assumptions

- **Proved:** the values, by exact decoding and the rules above.
- **Tested:** all byte positions of `BSWAP`, the extensions, `LAHF`, `SAHF` and writes
  to parts of a register. On x86-64 hosts, `BSWAP` and `XADD` are also compared with
  executed instructions.
- **Assumed:** the [common assumptions](README.md).

## Source and tests

| Part | Place |
|---|---|
| Transfer of each instruction | `src/ida_analysis/x86_analysis.cpp`: `State::step` |
| Encodings | The same file: `abstract_bswap16_fallthrough`, `exact_accumulator_extension_encoding`, `exact_status_ah_encoding` |
| Bit operations | `src/common/x86_abstract.h`: `byte_swap`, `sign_extend_accumulator`, `load_status_into_ah`, `store_ah_into_status` |

Tests: `chernobog.x86_abstract`. Probes for IDA: `tests/ida_partial_bswap_probe.py`,
`tests/ida_partial_bswap32_probe.py`, `tests/ida_bswap16_rex_fixture_probe.py`,
`tests/ida_sign_extension_probe.py`, `tests/ida_xadd_probe.py`.

Records: [values and flags](../../records/native-x86/README.md#values-and-flags),
[writable memory](../../records/native-x86/README.md#writable-memory).
