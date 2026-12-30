[← Virtualized code](README.md) · [Regions](regions.md) · [Transitions](transitions.md) · [Capture](capture.md)

# Summaries

`chernobog_vm_summaries(ea)` describes what each [candidate](regions.md) does to
registers, flags and memory, as formulas over its input. Candidates with the same effect
share one summary, but only after the solver proved that they are equal.

## Form

The result contains the regions of `chernobog_vm_regions` and two more lists:

| List | Content |
|---|---|
| `summary_bindings` | One row for each candidate: which summary it has, and why |
| `summaries` | One row for each different effect, taken from the first candidate that has it |

A formula uses these inputs. Its notation is SMT-LIB, as Z3 prints it.

| Input | Meaning |
|---|---|
| `input_vip`, `input_value`, `input_key`, `input_base` | Register with that role before the first instruction |
| `input_virtual_stack`, `input_payload_value`, `input_stack_check_value` | The same, for a handler that pushes |
| `input_sp` | Native stack pointer |
| `input_memory` | Memory, as an array of bytes |

A summary row has these outputs:

| Field | Meaning |
|---|---|
| `out_<role>` | Value of the register after the dispatch |
| `next_pc` | Address that the dispatch goes to |
| `flag_CF` … `flag_OF` | Final flag, or `undefined` where the processor manual leaves it undefined |
| `access_<n>_kind`, `_bits`, `_address`, `_value` | Memory accesses, in program order |
| `domain` | Condition on the input. `true` for a handler without a stack check |

Registers without a role are not in the row. The comparison includes them.

## Admission

A candidate gets no summary, and the status `unsupported; no summary`, when:

- one of the final flags `CF`, `PF`, `ZF`, `SF` or `OF` is undefined;
- an instruction reads a flag that is undefined at that point.

Summaries are made for the first 16 candidates. `summary_omitted` counts the others.

## Normal form

The registers are replaced by their roles before two candidates are compared. The same
handler with other registers therefore has the same inputs and outputs. Nothing else is
normalized: two different sequences of instructions are compared by their formulas.

The comparison requires the same bitness, the same roles, the same number, kind and
width of memory accesses, and the same undefined flags. It then asks Z3 three questions:

| Query | Needed answer |
|---|---|
| Is there an input for which the summaries apply? | SAT |
| Is there an input for which only one of them applies? | UNSAT |
| Is there an input for which an output differs? | UNSAT |

The outputs of the third query are the target, all general registers, all defined flags,
the final memory, and address and value of every access in order. Memory accesses may
overlap in any way, because addresses are formulas.

Each query is limited to 100 ms and 200000 solver steps. One call makes at most 32
comparisons (`comparison_attempts`).

## Effect

| `status` | Meaning |
|---|---|
| `reference` | The first candidate with this effect, or one that was not proved equal to an earlier one |
| `reused after UNSAT` | The effect is proved equal to that of `reference_candidate` |
| `unsupported; no summary` | See above |

`reason` of a new reference describes only its last comparison. A timeout also makes a
new reference. Two summaries can therefore be equal although they have two numbers.

`register_map` tells which register has which role in this candidate. Use it to read the
shared formula. The queries are in `chernobog_solver_evidence(ea)`, with the phase
`vm-local-summary`.

## Example

Three tails of the [example program](README.md#example):

```text
A                                B                                C
201195 movzx eax, [rsi]          2011e5 movzx r9d, [r13]          201200 movzx eax, [rsi]
201198 add   rsi, 1              2011ea add   r13, 1              201203 add   rsi, 1
20119c xor   al, bl              2011ee xor   r9b, r8b            201207 xor   al, bl
20119e rol   al, 3               2011f1 rol   r9b, 3              201209 rol   al, 3
2011a1 add   al, 7               2011f5 add   r9b, 7              20120c add   al, 9
2011a3 xor   bl, al              2011f9 xor   r8b, r9b            20120e xor   bl, al
2011a5 jmp   [rdi+rax*8]         2011fc jmp   [r10+r9*8]          201210 jmp   [rdi+rax*8]
```

A and B share summary 1, which comes from the entry of the program. C adds 9 instead of
7 and has its own:

```text
0x201195:0x2011a5  reused after UNSAT  1  value=GPR0;key=GPR3;sp=GPR4;vip=GPR6;base=GPR7;
0x2011e5:0x2011fc  reused after UNSAT  1  sp=GPR4;key=GPR8;value=GPR9;base=GPR10;vip=GPR13;
0x201200:0x201210  reference           3  value=GPR0;key=GPR3;sp=GPR4;vip=GPR6;base=GPR7;
```

For C the solver answered the third query with SAT: an input exists for which A and C
differ.

Some fields of summary 2, the handler that pushes a byte:

```text
domain               true
out_vip              (bvadd ((_ extract 63 0)
                              (bvadd ((_ extract 63 0) input_vip) #x0000000000000001))
                            #x0000000000000001)
out_virtual_stack    (bvsub ((_ extract 63 0) input_virtual_stack) #x0000000000000002)
out_base             input_base
flag_CF              false
flag_AF              undefined
accesses             4
access_1_kind        write
access_1_bits        16
access_1_address     (bvadd #x0000000000000000
                            (bvsub ((_ extract 63 0) input_virtual_stack) #x0000000000000002))
expressions_omitted  8
```

In words: the instruction pointer moves by two bytes, the virtual stack grows by two,
and a 16-bit value is stored at its new top.

## Proof and assumptions

- **Proved:** that two candidates with the same `summary_id` have the same effect, for
  every input that the contract admits.
- **Assumed** (`contract`): every instruction and memory access completes; memory is
  flat and little-endian; the code does not change; no other thread, device, segment
  base or exception takes part. A dispatch with `RET` also assumes that the shadow stack
  of the processor is off.
- **Tested:** the translation of instructions into formulas. `chernobog.vm_semantics`
  compares it with an independent calculation, for selected inputs.
- **Unverified:** the bytes at run time. A [checked transition](transitions.md) compares
  the summary with an executed step.

A summary describes one local step. It does not cover work of the handler before the
read, and it does not say which targets the dispatch has.

## Limits

- A formula is left out when it has more than 512 nodes or 64 levels, or when the row
  reaches about 31 KiB. `expressions_omitted` counts these. The comparison is not
  affected.
- A printed formula ends after 2048 characters. The field with the suffix `_complete` is
  then `false`.
- An omitted `domain` is reported as such. Do not read it as "applies always".

## Source and tests

| Part | Place |
|---|---|
| Translation | `src/vm/semantics.cpp`: `summarize` |
| Comparison | `src/vm/semantics.cpp`: `compare` |
| Rows and reuse | `src/vm/summary_view.cpp`: `project_summaries` |

Tests: `chernobog.vm_semantics`, `chernobog.vm_push_handlers`. Probes for IDA:
`tests/ida_vm_regions_probe.py`, `tests/ida_vm_push_handlers_probe.py`. The program
`tests/vmp_native/vm_semantics_oracle.c` executes such sequences on the processor and
prints the results. The test program of `chernobog.vm_semantics` compares them with the
formulas when it gets that output as an argument; the CTest run does not.

Records: [candidates and summaries](../../records/vm-regions/README.md#candidates-and-summaries).
