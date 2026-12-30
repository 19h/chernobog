[← Native x86](README.md) · [Control-flow repair](control-flow-repair.md) · [Flags](flags.md) · [Dataflow](dataflow.md)

# Early Hex-Rays passes

Changes between the flowchart and `MMAT_PREOPTIMIZED`, before the optimizer of Hex-Rays
runs. They use facts of the machine code that are hard to find later. Nothing in the
listing changes, with one exception: character formats are stored in the database.

| Pass | Option | Hook | Processor |
|---|---|---|---|
| [Resolved returns](#resolved-returns) | `CHERNOBOG_IDA_CALL_POP_FLOWCHART`, `CHERNOBOG_IDA_CALL_POP_CODEGEN`, `CHERNOBOG_IDA_GENERATED_GOTOS` | `hxe_flowchart`, microcode filter, `hxe_microcode` | x86 |
| [Known `SETcc` and `CMOVcc`](#known-setcc-and-cmovcc) | `CHERNOBOG_IDA_CONDITION_CODEGEN` | Microcode filter | x86 |
| [Early constants](#early-constants) | `CHERNOBOG_IDA_EARLY_CONSTANTS` | `hxe_microcode`, `hxe_preoptimized` | All |
| [Character stores](#character-stores) | `CHERNOBOG_IDA_FORCE_CHAR_STRINGS` | `hxe_preoptimized` | All |
| [Paired returns](#paired-returns) | None of its own | `hxe_build_callinfo`, `hxe_callinfo_built` | AMD64 ELF |

The options are on by default. `CHERNOBOG_IDA_EARLY_HEXRAYS=0` turns off everything on
this page. The passes run in every decompilation and do not wait for automatic
deobfuscation. A function with more than `CHERNOBOG_IDA_EARLY_MAX_BLOCKS` blocks or
`CHERNOBOG_IDA_EARLY_MAX_INSNS` instructions is skipped; `bounded_skips` in
`chernobog_early_stats()` counts these.

The microcode for [ARM64 pointer authentication](../arm64/pointer-authentication.md)
uses the same filter, but it is not controlled by these options.

## Resolved returns

A `RET` whose destination is known from a [get-PC gadget](get-pc.md) or a
[stack stub](stack-transfers.md#stack-stubs) becomes a jump. Those pages have the
conditions.

- **Flowchart:** an edge from the block of the `RET` to the block that starts exactly at
  the destination. The change is counted in `flowchart_edges`; it stays zero when the
  reference in the listing already gave IDA the edge.
- **Filter:** `m_pop` of the stack word and `m_goto`.
- **`hxe_microcode`:** an `m_ijmp` at the end of a block becomes `m_goto` if its native
  `RET` is resolved and a block starts at the destination. An `m_ret` is not changed.

## Known SETcc and CMOVcc

### Admission

- The [flag](flags.md) analysis decides the condition, with at most
  `CHERNOBOG_IDA_FLAG_SCAN_DEPTH` instructions of context. It is calculated again for
  each decompilation; comments in the listing are not used.
- The instruction belongs to the function that is decompiled, and so do all instructions
  that decide the condition. None of these has a `LOCK` or `REP` prefix.
- `SETcc` writes one byte. `CMOVcc` has 16, 32 or 64 bits.
- A memory operand uses the natural address size and no segment override.

### Effect

| Instruction | Microcode |
|---|---|
| `SETcc` | A store of `0` or `1` |
| `CMOVcc r,r` | A move of the source, or of the old destination. A 32-bit form still clears the upper half |
| `CMOVcc r,[m]` | A call of `__chernobog_read_u16`, `_u32` or `_u64`, and the move |

The processor reads the memory operand of `CMOVcc` even when the condition is false. The
helper keeps that read, because it can fault. It appears in the pseudocode.

### Example

```asm
2011d0  31 c0              xor     eax, eax
2011d2  0f 45 07           cmovnz  eax, [rdi]
2011d5  c3                 retn
```

| `CHERNOBOG_DISABLE` | Pseudocode |
|---|---|
| `1` | `__int64 cmov_mem()` … `return 0;` |
| `0` | `__int64 __fastcall cmov_mem(const volatile unsigned __int32 *a1)` … `__chernobog_read_u32(a1);` `return 0;` |

## Early constants

### Form

Constants that a block calculates from immediates and from memory that cannot change.

### Admission and effect

At `hxe_preoptimized`, values are followed forward through one block at a time:

- Registers and stack slots with one base register. Each block starts without knowledge.
- `m_mov`, `m_ldc`, `m_xdu`, `m_xds`, `m_low`, `m_neg`, `m_lnot`, `m_bnot`, `m_add`,
  `m_sub`, `m_mul`, `m_and`, `m_or`, `m_xor`, `m_shl` and `m_shr` on 1, 2, 4 or 8 bytes.
- Memory at a constant address, if its segment is readable, not writable and not
  external, all bytes are loaded, and no data reference writes to them.
- A call removes all knowledge. So does a write to an unknown address, for stack slots.
- At most 256 register values, and expressions of 16 levels. No floating point.

A known operand becomes a number:

```text
CHERNOBOG_DISABLE=1                          default
mov  #0x12345678, eax                        mov  #0x12345678, eax
xor  eax, #0x55AA55AA, eax                   mov  #0x479E03D2, eax
mov  eax, ecx                                mov  #0x479E03D2, ecx
add  ecx, #3, ecx                            mov  #0x479E03D5, ecx
```

Hex-Rays finds the same constant later in this example, and the pseudocode is equal. The
early form matters when a later pass has to see the number, for example as the state of
a [flattened function](../hikari/flattening.md).

The option also controls two passes at `hxe_microcode`:

- The simplification of generated expressions, described in [MBA](../mba/README.md).
- Correlated branches in AMD64 code. After `CMP a,b` of two 32-bit registers, where `a`
  has a known value up to `0x7FFFFFFF`, a taken `JAE` implies that `a - b` is not
  negative. A `JNS` in the block at its target is then always taken, if only this branch
  leads there and only `MOV` and `NOP` stand before the `JNS`. This also needs
  `CHERNOBOG_IDA_CONDITION_CODEGEN`, at most 1,024 blocks, and a function without
  volatile inputs.

## Character stores

### Form

Numbers that are stored to consecutive addresses and are readable as text.

### Admission

- The store writes a constant of 1, 2, 4 or 8 bytes through a **calculated** address
  (`m_stx`). A store that names the address directly is `m_mov` at this point and is not
  considered. In practice this is mostly AArch64 code with `ADRP` and `ADD`.
- The instruction has one data reference that writes. It gives the address.
- The target bytes are loaded, in one segment, not part of a string literal, and without
  a user name.
- Every byte is `0` or in the range `0x20`–`0x7E`, and no address gets two values.
- The run has at least four bytes, or at least two with a zero at the end, and no zero
  before the end.

### Effect

The number is shown as characters. The value does not change:

```c
dword_410270 = 1819043176;    // CHERNOBOG_IDA_FORCE_CHAR_STRINGS=0
dword_410270 = 'lleh';        // default
```

The format is saved in the function, like one that you set by hand, and it stays when
chernobog is removed. A format that already exists is not replaced.

## Paired returns

A function that returns two 64-bit words in `RAX` and `RDX`, where Hex-Rays has guessed
one. Without this, the second word has no definition in the caller.

**Admission.**

- The caller stores `RAX` and then `RDX` to adjacent stack slots directly after a direct
  call.
- The callee is framed, has no tails, and at most 2,048 bytes and 256 instructions. It
  loads `RAX` and `RDX` from adjacent frame slots before its only return. A stack check
  with a call that does not return may stand between.
- Its type is a guess of Hex-Rays for an integer in `RAX`. A type from you, at the
  callee or at the call, prevents the change.
- Deobfuscation is not disabled for the function.

**Effect.** The call returns `unsigned __int128`. That is a container for two registers
and no claim about the type in the source code.

## Proof and assumptions

- **Proved:** the conditions of `SETcc` and `CMOVcc`, the destinations of returns, by
  exact decoding and dataflow over the admitted graph; constants, by calculation within
  one block.
- **Assumed:** read-only memory has the value that is loaded in the database. Code does
  not modify itself.
- **Matched by shape:** character stores and paired returns. A character format does not
  change the value.

## Source and tests

| Part | Place |
|---|---|
| Passes | `src/ida_analysis/early_hexrays.cpp`: `repair_flowchart`, `convert_resolved_returns`, `known_condition`, `apply_condition`, `fold_constants`, `force_character_strings`, `recover_pair_return` |
| Correlated branches | `src/ida_analysis/x86_stream.cpp`: `simplify_stream_conditions` |
| Generated expressions | `src/deobf/handlers/mba_smt_generated.cpp`: `simplify_generated` |
| Events | `src/plugin/deobf_plugin.cpp` |

Tests: `chernobog.x86_abstract`, `chernobog.x86_stream`, `chernobog.mba_generated`.
Probes for IDA: `tests/ida_conditions_microcode_probe.py`,
`tests/ida_condition_lifecycle_probe.py`, `tests/ida_x86_stream_probe.py`,
`tests/ida_get_pc_microcode_probe.py`. `tests/ida_early_constants_smoke.py` checks
constants and character formats at fixed addresses of a program that is not in this
repository. Paired returns have no test and are unverified.

Records: [conditions and microcode](../../records/native-x86/README.md).
