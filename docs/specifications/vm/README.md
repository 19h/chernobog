[← Documentation home](../../../README.md) · [Actions](../../reference/actions.md) · [IDC functions](../../reference/idc/vm.md)

# Virtualized code

chernobog can recognize the dispatch of a virtual machine in x86 code, describe what one
handler does to registers and memory, execute the code in an emulator, and check the
executed steps against the description. It does not translate a virtualized program back
into native code or pseudocode.

## What you get, and what you do not get

| Question | Answer |
|---|---|
| Does the pseudocode of a virtualized function become readable? | No. Nothing in this family changes the listing, the microcode or the pseudocode |
| Do I learn where the handlers are? | Yes, for handlers of one [form](regions.md): read, optional decoding, dispatch |
| Do I learn what a handler does? | Yes, for those handlers: a [formula](summaries.md) for every register, flag and memory access |
| Do I learn which handlers run, and in which order? | Yes, for one input: a [native trace](capture.md) |
| Do I get strings that the program decodes at run time? | Often, when they reach a function such as `strlen`: [temporal strings](transitions.md) |
| Do I get the bytecode as a list of virtual instructions? | No. There is no disassembler for bytecode |
| Is a region confirmed to be a virtual machine? | No. Every result says "candidate", and every trace says `vm_identity_proved: false` |

The database stays as it is. No function of this family writes bytes, items, functions,
references, names, types or comments.

**Simplified expressions are a different subject.** Pseudocode of a protected program
can still improve, because chernobog simplifies
[mixed Boolean-arithmetic expressions](../mba/README.md) in it. That includes the
expressions of VM handlers. It works during decompilation and has its own options.

## When it runs

Only when you ask for it. No part of this family runs when a database is opened or a
function is decompiled, and no option turns it on.

| Way | What it does |
|---|---|
| IDC functions `chernobog_vm_*` and `chernobog_warbird_*` | Everything in these chapters. Results are JSON text |
| *View > Open subviews > Chernobog evidence* | The tables "VM candidates" and "VM states" for the current function |
| *View > Open subviews > Chernobog temporal VM capture* | A capture from the cursor, with its visits, memory accesses and transfers |
| *View > Open subviews > Chernobog shadow call use* | The argument string of one call, with bytes from a file |

The two capture windows ask for their input in dialogs. The evidence window compares its
candidates with the database every time it refreshes. A row that no longer agrees is
marked as historical. Refreshing does not repeat a capture or a solver query.

## What it needs

- **Processor.** 32-bit and 64-bit x86. Other processors give no regions.
- **Emulator.** Regions and summaries work without rax. Captures, temporal strings and
  the WARBIRD exploration need it. With `CHERNOBOG_RAX_DISABLE=1` they fail with
  `native decoder/emulator unavailable` or `RAX disabled or unavailable`.
- **Evidence.** `chernobog_vm_states` and `chernobog_vm_transitions` read the current
  [emulation evidence](../emulation/evidence.md) of a function. Without it they answer
  `no capture for selected function`. `chernobog_rax_explore(ea)` creates it.
- **Decompiler.** Not needed. `CHERNOBOG_DISABLE=1` does not affect regions and
  summaries.

## Example

All chapters use one small program. It has a rolling key in `RBX`, an instruction
pointer in `RSI`, a table of five handlers in `RDI` and a virtual stack in `RBP`. This
is one of its handlers. It adds one to an accumulator and dispatches the next
instruction:

```text
201192  add     ecx, 1
201195  movzx   eax, byte ptr [rsi]     ; read
201198  add     rsi, 1
20119c  xor     al, bl                  ; decode with the key
20119e  rol     al, 3
2011a1  add     al, 7
2011a3  xor     bl, al                  ; change the key
2011a5  jmp     qword ptr [rdi+rax*8]   ; dispatch
```

The bytecode is `05 24 3d 2c 4d`. IDA finds the table, so the pseudocode is a loop
around a `switch`. It shows the handlers, but not the program that the bytecode encodes:

```c
  while ( 1 )
  {
    switch ( v10 )
    {
      case 0LL:
        return (unsigned int)v8;
      case 1LL:
        ++v8;
        v10 = (unsigned __int8)*v9++;
        LOBYTE(v10) = __builtin_rotateleft8(v11 ^ v10, 3) + 7;
        v11 ^= v10;
        break;
```

A capture with this bytecode shows the program. The transfers of
`chernobog_vm_trace_walk` are, in order:

| From | To | Handler |
|---|---|---|
| `0x20118a` | `0x201192` | add one |
| `0x2011a5` | `0x2011b5` | push an immediate |
| `0x2011de` | `0x201192` | add one |
| `0x2011a5` | `0x20118d` | exit |

The pseudocode before and after all queries is the same text.

## Chapters

| Chapter | Subject |
|---|---|
| [Regions](regions.md) | Which code is a candidate, and why other code is not |
| [Summaries](summaries.md) | The effect of one handler as formulas, and when two handlers share them |
| [Capture](capture.md) | Executing a region: input, limits, what is recorded |
| [Transitions](transitions.md) | Checking executed steps, and strings at their use |
| [WARBIRD](warbird.md) | Exploring three known Windows dispatchers by key |

## Trust

| Result | Basis |
|---|---|
| Candidate | Matched by shape. The registers have the roles that the shape implies |
| Summary | The instructions, translated into formulas. The translation itself is tested, not proved |
| Shared summary | Proved by the solver for all inputs, under the stated contract |
| Capture | Observed in the emulator, for one input |
| Checked transition | The solver finds no difference between one observed step and the summary |
| Temporal string | Observed in four runs, with models in place of the named functions |

## Source and tests

Code: `src/vm/`. IDC functions: `src/plugin/idc_api.cpp`. Windows:
`python/chernobog_evidence.py`. Each chapter names its functions and tests.

Tests: `chernobog.vm_boundaries`, `chernobog.vm_regions`, `chernobog.vm_semantics`,
`chernobog.vm_observations`, `chernobog.vm_native_observations`,
`chernobog.vm_transitions`, `chernobog.vm_push_handlers`, `chernobog.warbird`.

Records: [VM regions](../../records/vm-regions/README.md),
[WARBIRD](../../records/warbird/README.md),
[implementation ledger](../../records/VMP_IMPLEMENTATION.md).
