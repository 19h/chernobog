[← Specifications](../README.md)

# Native x86

The native x86 analysis finds values, flags and jump targets in the instructions of the
database, before Hex-Rays generates microcode. It covers 32-bit and 64-bit code. It
does not execute the program, does not use a solver and changes no instruction byte.

For one instruction it computes which bits of the registers, flags, stack and memory
have the same value on every path that it follows. Everything else is unknown. A result
is used only when it follows from the known bits alone.

## Chapters

| Chapter | Subject |
|---|---|
| [State](state.md) | What is tracked, its bounds, and what makes it unknown again |
| [Flags](flags.md) | The six status flags, the 16 conditions, and what a decided condition changes |
| [Arithmetic](arithmetic.md) | Results of arithmetic, logic, shifts, rotates and bit instructions |
| [Data movement](data-movement.md) | Moves, exchanges, extensions, `LEA`, `PUSH`, `POP`, `CMOVcc`, `SETcc` |
| [Memory](memory.md) | When a memory operand has a value |
| [String instructions](string-instructions.md) | `MOVS`, `STOS`, `LODS`, `CMPS`, `SCAS` and their `REP` forms |
| [Dataflow](dataflow.md) | How facts reach an instruction across branches, joins and loops |
| [Stack transfers](stack-transfers.md) | `PUSH`/`RET` and the 32-bit stack stubs |
| [Get-PC](get-pc.md) | Sequences that load the program counter |
| [Control-flow repair](control-flow-repair.md) | Other repairs of references, functions and prefixes |
| [Early Hex-Rays passes](early-hexrays.md) | Changes to the microcode before Hex-Rays optimizes it |
| [Finite dispatch](finite-dispatch.md) | Indirect jumps and calls with one or two possible targets |
| [Proof ownership](proof-ownership.md) | Lifetime and removal of references and comments |

## What uses the facts

| Use | Result | Chapter |
|---|---|---|
| `Jcc`, `SETcc`, `CMOVcc` in the listing | A comment. For `Jcc` also the code references | [Flags](flags.md) |
| `SETcc`, `CMOVcc` in microcode | The instruction is generated for the decided condition | [Flags](flags.md), [Early Hex-Rays passes](early-hexrays.md) |
| `PUSH` followed by `RET` | A comment, and a jump reference to the target | [Stack transfers](stack-transfers.md) |
| Code without a function | A report on request. Nothing is changed | [Dataflow](dataflow.md) |

All of them are on by default. `CHERNOBOG_IDA_ANALYSIS=0` turns them off together. The
chapters name the options for single parts.

## Instruction index

"Partial" means that single known bits survive although the complete value is unknown.

| Instructions | What is modelled | Chapter |
|---|---|---|
| `MOV` | Registers, immediates, tracked memory, the word at the stack top | [Data movement](data-movement.md) |
| `MOVZX` `MOVSX` `MOVSXD` | Register or tracked memory source | [Data movement](data-movement.md) |
| `XCHG` `XADD` | Registers and tracked memory | [Data movement](data-movement.md) |
| `BSWAP` | 32 and 64 bits, partial. 16 bits: the register becomes unknown | [Data movement](data-movement.md) |
| `LEA` | 32-bit and 64-bit addresses | [Data movement](data-movement.md) |
| `PUSH` `POP` `PUSHF` `POPF` | Natural stack width | [Data movement](data-movement.md) |
| `PUSHA` `POPA` | All registers become unknown, flags stay | [Data movement](data-movement.md) |
| `CMOVcc` `SETcc` | Value when the condition is decided | [Data movement](data-movement.md) |
| `CBW` `CWDE` `CDQE` `CWD` `CDQ` `CQO` | Partial | [Data movement](data-movement.md) |
| `LAHF` `SAHF` | Flag by flag | [Data movement](data-movement.md) |
| `ADD` `ADC` `SUB` `SBB` `CMP` `INC` `DEC` `NEG` | Complete operands only | [Arithmetic](arithmetic.md) |
| `AND` `OR` `XOR` `TEST` `NOT` | Partial, except `NOT` | [Arithmetic](arithmetic.md) |
| `SHL` `SAL` `SHR` `SAR` `SHLD` `SHRD` | Partial, with a known count | [Arithmetic](arithmetic.md) |
| `ROL` `ROR` `RCL` `RCR` | Complete operands only | [Arithmetic](arithmetic.md) |
| `MUL` `IMUL` | Both halves, `CF` and `OF` | [Arithmetic](arithmetic.md) |
| `BT` `BTC` `BTR` `BTS` | Partial, also with an unknown bit number | [Arithmetic](arithmetic.md) |
| `BSF` `BSR` | `ZF`, and the index when it is certain | [Arithmetic](arithmetic.md) |
| `CLC` `STC` `CMC` | `CF` | [Flags](flags.md) |
| `CLD` `STD` | `DF` | [State](state.md) |
| `MOVS` `STOS` `LODS` `CMPS` `SCAS` | Memory, counts and flags, mostly in 64-bit code | [String instructions](string-instructions.md) |
| `RDTSC` | `EAX` and `EDX` become unknown, the rest stays | [Arithmetic](arithmetic.md) |
| `NOP`, also the long forms | No change | |
| `Jcc`, `JMP` with a direct target | No change of the state | [Dataflow](dataflow.md) |
| `CALL` | Everything becomes unknown at the return | [Dataflow](dataflow.md) |

## Instructions that are not in the model

An instruction that is missing in the table makes the **complete** state unknown:
registers, flags, direction flag, stack and memory. This is so even if the instruction
is harmless. `PAUSE`, `ENDBR64`, `LEAVE`, `CPUID`, `CMPXCHG`, `POPCNT` and all SSE and
x87 instructions have this effect.

The same happens for a modelled instruction in an encoding that the analysis does not
accept, for example a `LOCK` prefix where the processor does not allow one. The
chapters name these cases.

Some instructions also keep the analysis from following the branches of the function
that contains them, for example `LOOP`, `JCXZ`, `UD2` and indirect jumps. See
[dataflow](dataflow.md).

## Common assumptions

- `CS`, `DS`, `ES` and `SS` have base zero. `FS` and `GS` have an unknown base.
- The instructions complete without an exception, and the code does not change.
- Nothing else writes to the tracked memory: no other thread, handler or debugger.
- No calling convention is assumed. Registers are unknown at the entry of a function
  and after a call, and `DF` is not assumed to be clear.

## Inspection

| Function | Shows |
|---|---|
| `chernobog_native_condition_diagnostics(ea)` | Every condition of a function, decided or not, with the known flags |
| `chernobog_native_evidence(ea)` | The conclusions that were published for a function |
| `chernobog_native_region_facts(ea)` | Facts for code without a function |

The first one is the quickest answer to "why did nothing happen here". Its fields are
explained in [dataflow](dataflow.md) and [flags](flags.md).

## Records

[Native x86 records](../../records/native-x86/README.md).
