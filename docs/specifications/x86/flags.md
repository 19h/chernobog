[← Native x86](README.md) · [Arithmetic](arithmetic.md) · [Dataflow](dataflow.md)

# Flags and conditions

How the six status flags are tracked, when `Jcc`, `SETcc` and `CMOVcc` are decided from
them, and what a decided condition changes in the listing and in microcode.

## Flags

`CF`, `PF`, `AF`, `ZF`, `SF` and `OF` are each known or unknown. A flag that the
processor manual calls undefined is unknown. The value that a particular processor
leaves there is never used.

| Instruction | Defines | Makes unknown | Keeps |
|---|---|---|---|
| `ADD` `SUB` `CMP` `NEG` `XADD` | All six, if both operands are complete | All six otherwise | |
| `ADC` `SBB` | All six, if both operands and `CF` are known | All six otherwise | |
| `INC` `DEC` | `PF` `AF` `ZF` `SF` `OF`, if the operand is complete | The same five otherwise | `CF` |
| `AND` `OR` `XOR` `TEST` | `CF`=0 `OF`=0; `ZF` `SF` `PF` from the known bits of the result | `AF` | |
| `SHL` `SAL` `SHR` `SAR` | `CF`, `OF` for a count of one; `ZF` `SF` `PF` from the known bits | `AF`, `OF` for other counts, `CF` when `SHL` or `SHR` shifts by the operand width or more | |
| `SHLD` `SHRD` | As for the shifts | As for the shifts; all six when a 16-bit operand is shifted by more than 16 | |
| Any shift by a masked count of zero | | | All |
| Any shift by an unknown count | | All six | |
| `ROL` `ROR` `RCL` `RCR` | `CF`; `OF` for a count of one | `OF` for other counts | `PF` `AF` `ZF` `SF` |
| `MUL` `IMUL` | `CF` and `OF` | `PF` `AF` `ZF` `SF` | |
| `BT` `BTC` `BTR` `BTS` | `CF`, the selected bit | `PF` `AF` `SF` `OF` | `ZF` |
| `BSF` `BSR` | `ZF` | The other five | |
| `CLC` `STC` `CMC` | `CF` | | The other five |
| `SAHF` | `CF` `PF` `AF` `ZF` `SF`, each if its bit in `AH` is known | Those with an unknown bit | `OF` |
| `POPF` | Each flag whose bit in the popped word is known | The others | |
| `CMPS` `SCAS` | As `CMP`, see [string instructions](string-instructions.md) | | |
| `NOT` `BSWAP` `LEA` `XCHG` `RDTSC` `NOP`, moves, extensions, `LAHF`, `PUSH`, `POP`, `PUSHF`, `CMOVcc`, `SETcc`, `MOVS`, `STOS`, `LODS`, `PUSHA`, `POPA`, `CLD`, `STD` | | | All |
| Everything else, and `CALL` | | All six | |

Details that decide whether a flag is known:

- `SUB r, r`, `CMP r, r` and `XOR r, r` define their flags for an unknown register.
  `SBB r, r` does not, even if `CF` is known.
- `ZF` is known to be clear as soon as one bit of a logical or shifted result is known
  to be one. `SF` needs the top bit, `PF` the complete low byte.
- Partly known operands count only for registers, and for a second operand that is a
  register or an immediate. With a memory operand, `AND`, `OR`, `XOR` and `TEST` need
  both operands, or one that forces the result (zero for `AND`, all ones for `OR`).

## Conditions

A condition is decided when every combination of the unknown flags gives the same
answer. Not every flag that it reads has to be known.

| Condition | Test | Decided early |
|---|---|---|
| `O` / `NO` | `OF` | |
| `B` / `AE` | `CF` | |
| `E` / `NE` | `ZF` | |
| `BE` / `A` | `CF` or `ZF` | By one of them set |
| `S` / `NS` | `SF` | |
| `P` / `NP` | `PF` | |
| `L` / `GE` | `SF` differs from `OF` | Never, both are needed |
| `LE` / `G` | `ZF`, or `SF` differs from `OF` | By `ZF` set |

The aliases (`JC`, `JNAE`, `JZ`, `SETPE` and so on) are treated alike. `JCXZ`, `JECXZ`,
`JRCXZ` and `LOOPcc` are not conditions in this sense.

If paths with different flags meet, the condition is also tried on each of the paths
separately. It is decided when all of them give the same answer. See
[dataflow](dataflow.md).

## Admission

| Requirement | Listing | Microcode |
|---|---|---|
| Options, on by default | `CHERNOBOG_IDA_KNOWN_FLAGS` | `CHERNOBOG_IDA_CONDITION_CODEGEN` and `CHERNOBOG_IDA_EARLY_HEXRAYS` |
| Instructions | `Jcc`, `SETcc`, `CMOVcc` | `SETcc`, `CMOVcc` |
| The condition is decided within `CHERNOBOG_IDA_FLAG_SCAN_DEPTH` instructions (default 8, 1 to 64) | Yes | Yes |
| No `LOCK`, `REP` or `REPNE` prefix on the condition | Yes | Yes |
| For `Jcc`: the selected successor is mapped code or can be decoded, and no reference that the user made contradicts it | Yes | |
| The instruction belongs to the function that is being decompiled | | Yes |
| A memory operand has natural address size and no segment override | | Yes |
| No instruction that the fact depends on has a `LOCK`, `REP` or `REPNE` prefix | | Yes |

The last row is stricter than it looks. When the branches of a function can be
followed, a fact depends on every instruction of the function. One `lock inc` or
`rep movsb` anywhere in it then keeps `SETcc` and `CMOVcc` as they are in the
pseudocode, although the listing has the comment.

## Effect

**`Jcc` in the listing.** The code references of the instruction are replaced by the one
that is taken, and a comment says `always taken` or `never taken`. The bytes stay. The
branch is not folded in microcode by this analysis.

**`SETcc` and `CMOVcc` in the listing.** A comment with the result. No reference and no
byte changes.

**`SETcc` in microcode.** The destination receives the constant 0 or 1.

**`CMOVcc` in microcode.** The destination receives the selected operand. The write
always happens, so that a 32-bit `CMOVcc` still clears the upper half of the register.
A memory source is read even if the condition is false, because the processor reads it
too: the access appears as a call to `__chernobog_read_u16`, `__chernobog_read_u32` or
`__chernobog_read_u64`.

## Examples

`AF` reaches `AH` through `LAHF`:

```asm
401020  b0 0f       mov     al, 0Fh
401022  04 01       add     al, 1
401024  9f          lahf
401025  f6 c4 10    test    ah, 10h
401028  0f 95 c0    setnz   al          ; [chernobog][ida-analysis] SETcc byte result 1
                                        ; (locally proven condition)
40102b  0f b6 c0    movzx   eax, al
40102e  c3          retn
```

| `CHERNOBOG_IDA_CONDITION_CODEGEN` | Pseudocode |
|---|---|
| `0` | `return (v0 & 0x10) != 0;` with an undefined `v0` |
| `1` (default) | `return 1;` |

The same function with `mov eax, edi` and `cmovz eax, [rsi]` after the `TEST`:

```c
// CHERNOBOG_DISABLE=1
result = a1;
if ( (v2 & 0x10) == 0 )
  return *a2;
return result;

// default
__chernobog_read_u32(a2);
return a1;
```

With `jnz` over three garbage bytes in place of `SETNZ`, IDA alone does not create the
function. With the analysis it does, and the garbage is not code:

```asm
401005  f6 c4 10    test    ah, 10h
401008  75 03       jnz     short loc_40100D  ; [chernobog][ida-analysis] always taken
                                              ; (locally proven x86 condition; …
                                              ; known=3B value=00)
40100d  b8 07 …     mov     eax, 7
401012  c3          retn
```

The pseudocode still contains the test, with a `JUMPOUT` for the impossible side.

## Reading the numbers

`known` and `value` are masks in chernobog's own encoding, not in that of `EFLAGS`:

| `CF` | `PF` | `AF` | `ZF` | `SF` | `OF` |
|---|---|---|---|---|---|
| 01 | 02 | 04 | 08 | 10 | 20 |

`known=3B value=00` means that all flags except `AF` are known, and all of them are
clear. `basis=universal-alternatives` marks a condition that was decided path by path;
`known` can then be `00`.

## Proof and assumptions

- **Proved:** the outcome of the condition, by exact decoding, the transfer rules of
  this page and dataflow over the followed graph.
- **Tested:** the evaluation of conditions, for all 729 combinations of known, unknown,
  set and clear flags with all 16 conditions. `ADD`, `ADC`, `SUB` and `SBB`, for all
  8-bit operands and both carries. On an x86-64 host the results are also compared
  with executed instructions.
- **Assumed:** the [common assumptions](README.md).

## Limits

- The default depth is 8 instructions. A definition that is farther away is not seen;
  raise `CHERNOBOG_IDA_FLAG_SCAN_DEPTH`.
- **Functions can be cut off** behind a branch, also behind an ordinary loop with a
  constant start value. See [known conditions](control-flow-repair.md#known-conditions).
- At most 4096 native proofs of all kinds are held for a database.

## Source and tests

| Part | Place |
|---|---|
| Flags and conditions | `src/common/x86_abstract.h`: `transfer`, `partial_result_flags`, `evaluate`, `evaluate_alternatives` |
| Mnemonics and aliases | `src/ida_analysis/x86_analysis.cpp`: `x86_condition` |
| Listing | `src/ida_analysis/native_engine.cpp`: `handle_known_x86_flag` |
| Microcode | `src/ida_analysis/early_hexrays.cpp`: `known_condition`, `apply_condition` |

Tests: `chernobog.x86_abstract`. Probes for IDA:
`tests/ida_conditions_microcode_probe.py`, `tests/ida_relational_conditions_probe.py`,
`tests/ida_condition_diagnostics_probe.py`, `tests/ida_partial_status_probe.py`.

Records: [values and flags](../../records/native-x86/README.md#values-and-flags),
[conditions](../../records/native-x86/README.md#conditions).
