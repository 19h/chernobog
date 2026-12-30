[← Native x86](README.md) · [Memory](memory.md) · [Flags](flags.md)

# String instructions

What is known after `MOVS`, `STOS`, `LODS`, `CMPS` and `SCAS`, alone or with a repeat
prefix. `SI`, `DI` and `CX` stand for the registers of the natural address size.

## Common rules

- Memory effects and comparisons are modelled in 64-bit code only. There, `DS` and `ES`
  both have base zero. In 32-bit code a string instruction uses `ES`, and the analysis
  does not assume that it equals `DS`. Only a repeat count of exactly zero is modelled
  completely; for the rest, the worst case below applies.
- An address-size prefix or a segment override leads to the worst case. Only `LODS`
  without `REP` in 64-bit code still keeps the upper part of the accumulator.
- `MOVS`, `STOS` and `LODS` keep all status flags, in every form.
- `LODS`, `CMPS` and `SCAS` keep tracked memory and the stack list. `MOVS` and `STOS`
  clear the stack list, unless the count is zero.
- The elements must lie in readable segments, and those that are written in writable
  ones.

## Without a repeat prefix

| Instruction | Known afterwards |
|---|---|
| `MOVS` | The destination bytes, if both addresses and the source bytes are known. If only the destination address is known, only those bytes are lost |
| `STOS` | The same with the accumulator as source |
| `LODS` | The accumulator slice, if the bytes are tracked. Otherwise only this slice is unknown |
| `CMPS` | All flags, if both elements are tracked, or if both addresses are equal. Equal addresses compare equal even when the bytes are unknown |
| `SCAS` | All flags, if the accumulator and the bytes are known |

`SI` and `DI` are unknown afterwards, even if `DF` and the old value are known.

## REP MOVS and REP STOS

The count does not have to be known completely. The known bits of `CX` give a set of
possible counts. If none of them is greater than 8, the instruction is replayed for
every possible count and, when `DF` is unknown, in both directions. What is equal in
all replays is known afterwards.

| Item | After the replay |
|---|---|
| Memory | The bytes that are the same in every replay. Overlapping copies follow the order of the processor |
| `CX` | Zero |
| `SI`, `DI` | The bits that are equal for all counts and directions |

The destination address must be known, and every element that a replay can write must
be in a writable segment. If the source is unknown, only the destination range is
lost. A count of zero changes nothing.

## REP LODS

The same rule for the count. The accumulator holds the last element that was read; for
a possible count of zero it keeps its old value. Every element must be readable, not
only the last one.

## REPE and REPNE with CMPS and SCAS

The count must be known exactly.

| Count | Known afterwards |
|---|---|
| 0 | Nothing changes |
| 1 | `CX` is zero, and the flags are those of one comparison |
| 2 or more | `CX` and the flags, if the end of the loop is certain |

For a count of 2 or more the comparisons are replayed one by one, at most 128 of them.
The end is certain when every comparison up to the last one has a known `ZF`. If the
first comparison already stops the loop, one element is enough. With an unknown `DF`,
both directions must end with the same count; flags that differ are unknown.

`SI` and `DI` are always unknown afterwards.

## Worst case

When a condition above does not hold:

| Instruction | Lost |
|---|---|
| `MOVS` `STOS` | All tracked memory, the stack list, and the index registers |
| `LODS` | The complete accumulator register and `SI` |
| `CMPS` `SCAS` | The flags and the index registers |

`CX` is still known to be zero after `REP MOVS`, `REP STOS` and `REP LODS`, because
these end only at zero. It is unknown after `REPE` and `REPNE` comparisons, after
`MOVS`, `STOS` or `LODS` with a `REPNE` prefix, and with an address-size prefix.

## Example

The code address is copied before it is used:

```asm
4010c0  c7 04 25 …        mov     src, offset movs_landing
4010cb  c7 04 25 …        mov     dword_40305C, 0
4010d6  48 8d 34 25 …     lea     rsi, src
4010de  48 8d 3c 25 …     lea     rdi, dst
4010e6  b9 08 00 00 00    mov     ecx, 8
4010eb  fc                cld
4010ec  f3 a4             rep movsb
4010ee  ff 34 25 …        push    dst
4010f5  c3                retn            ; [chernobog][ida-analysis] exact push/return
                                          ; target 4010F7; …
```

The target is known through the 8 bytes of the copy, and `RET` gets a jump reference to
it. The pseudocode still calls through `dst`, because Hex-Rays keeps the load from
writable memory.

Without the `CLD`, the direction is unknown. A descending copy would leave other bytes
at `dst`, so that the target is not resolved:

```asm
401134  c3                retn            ; [chernobog][ida-analysis] stack-mediated
                                          ; transfer candidate; unresolved target; …
```

With `mov ecx, 1` and `rep movsq`, the target is known without `CLD`, because one
element does not depend on the direction.

## Proof and assumptions

- **Proved:** the values, by replaying every count and direction that the known bits
  allow.
- **Tested:** the sets of possible counts, for all combinations of known and unknown
  bits in the low byte. Repeated stores and copies, including overlapping copies, are
  compared with a separate byte-by-byte model. The comparison with executed
  instructions exists in the same test, but only when it is compiled with
  `CHERNOBOG_NATIVE_REPEAT_ORACLE`. The CTest target does not define it.
- **Assumed:** the [common assumptions](README.md), and that the instruction completes.
  A fault in the middle of a repetition is not modelled.

## Limits

- `DF` is not assumed to be clear at the entry of a function. This is the most frequent
  reason for a missing result with more than one element.
- 8 repetitions for `MOVS`, `STOS` and `LODS`, 128 for `CMPS` and `SCAS`, and 128
  tracked bytes in total.
- A `REP` prefix anywhere in a function also prevents the folding of `SETcc` and
  `CMOVcc` in microcode. See [flags](flags.md).

## Source and tests

| Part | Place |
|---|---|
| Possible counts, replay of stores and copies, index registers | `src/common/x86_string_memory.h`: `repeat_counts`, `repeat_string_memory`, `repeat_index` |
| Replay of comparisons | `src/common/x86_abstract.h`: `first_compare_early_stop`, `bounded_compare_repeat` |
| Operands, `LODS`, worst case | `src/ida_analysis/x86_analysis.cpp`: `State::step`, `finish_unconditional_repeat` |

Tests: `chernobog.x86_abstract`. Probes for IDA: `tests/ida_repeat_indices_probe.py`,
`tests/ida_rep_lods_zero_probe.py`, `tests/ida_rep_lods_bounded_probe.py`,
`tests/ida_rep_compare_bounded_probe.py`, `tests/ida_rep_compare_early_delta_probe.py`,
`tests/ida_direction_probe.py`.

Records: [string instructions](../../records/native-x86/README.md#string-instructions).
