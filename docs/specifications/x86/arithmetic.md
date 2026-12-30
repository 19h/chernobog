[← Native x86](README.md) · [Flags](flags.md) · [State](state.md)

# Arithmetic and bit operations

When the result of an arithmetic, logical, shift, rotate or bit instruction is known.
The flags of the same instructions are in [flags](flags.md).

## Results

"Complete" means that every bit of the operand is known. "Partial" means that known
bits are carried into the result one by one.

| Instruction | The result is known when |
|---|---|
| `ADD` `SUB` `NEG` `INC` `DEC` | The operands are complete. `SUB r, r` is zero for any register |
| `ADC` `SBB` | The operands are complete and `CF` is known. There is no special case for `SBB r, r` |
| `AND` `OR` `XOR` with an immediate or two registers | Partial. A zero bit in one operand of `AND` and a one bit in `OR` fix the result bit. `XOR r, r` is zero for any register |
| `AND` `OR` `XOR` with memory | Both operands are complete, or one is zero for `AND` or all ones for `OR` |
| `NOT` | The operand is complete |
| `SHL` `SAL` `SHR` `SAR` of a register, count immediate or `CL` | Partial, if the count is known. Zeros that are shifted in are known |
| `SHL` `SAL` `SHR` `SAR` of memory | The operand is complete and the count is known |
| `SHLD` `SHRD` | Partial, if the count is known. Unknown for a 16-bit operand and a count above 16 |
| `ROL` `ROR` | The operand is complete and the count is known. All zeros and all ones survive an unknown count |
| `RCL` `RCR` | The operand is complete, and the count and `CF` are known. An unknown count is survived only if `CF` equals all bits of the operand |
| `MUL` `IMUL`, all forms | The operands are complete, or one of them is zero |
| `BTC` `BTR` `BTS` of a register | Partial. With an unknown bit number, the bits that are equal for every possible number |
| `BSF` `BSR` | The first one bit in scan direction is known, and all bits before it are known to be zero |
| `RDTSC` | Never. `EAX` and `EDX` are unknown, in 64-bit code with a zero upper half |

Counts are masked as the processor does: 6 bits for 64-bit operands, 5 bits otherwise.
A masked count of zero changes nothing.

Memory operands follow the rules in [memory](memory.md). An instruction that modifies
memory reads the old value first. The result is stored if it is complete and the
address is known. If only the address is known, the bytes become unknown.

## Special cases

**`MUL` and `IMUL`.** The product is computed at double width and written to the pair of
registers, or truncated for the forms with two and three operands. If one operand is one
and the other is unknown, `CF` and `OF` are still known to be clear, and the upper half
of an unsigned product is known to be zero.

The encoding is checked against the bytes. A form with one operand is accepted when IDA
decodes it as the source alone, or as the accumulator followed by the source. If the
decoded instruction has a third operand, the form is not recognized and the complete
state becomes unknown. The forms with two and three operands do not have this
restriction.

**`BSF` and `BSR`.** If the source can be zero, the complete 64-bit destination becomes
unknown, because the processor leaves it undefined. If one bit of the source is known to
be one, `ZF` is known to be clear even when the index is not known.

**Bit strings in memory.** With a register as bit number, `BT` and its relatives address
memory beyond the operand: the number is signed and selects the word. The address is
computed accordingly, and only the byte that contains the bit is read or changed.

**Prefixes.** `LOCK` on a shift, a rotate, `TEST` or a logical instruction with a
register destination makes the complete state unknown, because the processor rejects
these instructions.

## Example

The argument is unknown, but bit 0 of `EAX` is one, so `BSF` returns zero:

```asm
401000  89 f8                mov     eax, edi
401002  83 c8 01             or      eax, 1
401005  0f bc c8             bsf     ecx, eax
401008  0f ba e9 16          bts     ecx, 16h
40100c  81 c1 15 10 00 00    add     ecx, 1015h
401012  51                   push    rcx
401013  c3                   retn       ; [chernobog][ida-analysis] exact push/return
                                        ; target 401015; …
401014  cc                   db 0CCh
401015  b8 0b 00 00 00       mov     eax, 0Bh
40101a  c3                   retn
```

```c
// CHERNOBOG_DISABLE=1
_BitScanForward(&v1, a1 | 1);
__asm { retn }

// default
return 11;
```

## Proof and assumptions

- **Proved:** the known bits of each result, by the rules above. No solver is used.
- **Tested:** 8-bit `ADD`, `ADC`, `SUB` and `SBB` for all inputs. The other instructions
  have tests with selected and enumerated partial operands. On x86-64 hosts, shifts,
  `SHLD`, `SHRD`, `XADD`, `BSWAP`, the bit tests, the bit scans and `RDTSC` are also
  compared with executed instructions.
- **Assumed:** the [common assumptions](README.md).

## Limits

- No relation between registers is kept. `(x + 1) - x` with an unknown `x` is unknown.
- `ADD` loses all partial knowledge: after `and eax, 0F0h` and `add eax, 1`, bit 0 is
  unknown.
- `DIV`, `IDIV`, the BCD instructions, `TZCNT`, `LZCNT`, `POPCNT` and the BMI
  instructions are not in the model. They make the complete state unknown.

## Source and tests

| Part | Place |
|---|---|
| Arithmetic, logic, rotates | `src/common/x86_abstract.h`: `transfer`, `bitwise_register_result`, `and_constant`, `or_constant`, `xor_constant` |
| Shifts, multiplication, bit instructions | The same file: `partial_shift`, `double_shift`, `multiply`, `bit_test_register`, `bit_string_word_delta`, `bit_scan` |
| Operands and encodings | `src/ida_analysis/x86_analysis.cpp`: `State::step`, `operation`, `multiply_encoding` |

Tests: `chernobog.x86_abstract`. Probes for IDA: `tests/ida_register_logic_probe.py`,
`tests/ida_partial_logic_probe.py`, `tests/ida_partial_shift_probe.py`,
`tests/ida_rotate_probe.py`, `tests/ida_multiply_probe.py`,
`tests/ida_double_shift_probe.py`, `tests/ida_bit_test_probe.py`,
`tests/ida_bit_scan_probe.py`, `tests/ida_rdtsc_probe.py`.

Records: "Values and flags" and "Instructions used as garbage" in the
[native x86 records](../../records/native-x86/README.md).
