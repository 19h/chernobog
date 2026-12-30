[← Virtualized code](README.md) · [Transitions](transitions.md) · [Regions](regions.md) · [IDC functions](../../reference/idc/vm.md) · [Execution model](../emulation/execution-model.md)

# Native capture

A native capture executes code from one address in the emulator, for one input, and
returns what happened: instructions, transfers, memory accesses and registers. It
follows code across function boundaries, which ordinary emulation of a function does
not. It is an observation of one run and changes nothing in the database.

## Form

All capture functions work in two steps. They first *plan* a region without executing
it, and then *run* inside the plan.

| Function `chernobog_vm_trace…` | Input | Leaves the first region | In addition |
|---|---|---|---|
| (no suffix) | Seed | No | |
| `_input` | Arguments and memory objects | No | |
| `_walk` | The same | Yes, at observed transfers | |
| `_check` | The same | Yes | Registers at every instruction, and [checks](transitions.md) |
| `_temporal` | Arguments and call models | Yes | Allocations, and bytes at their use |
| `_temporal_check` | The same | Yes | Both |

The functions with `_candidate` start at bytes that are not code in the database. Those
with `_shadow` or `_replay` take the code, registers, stack or data of a real process
from the caller. The [reference](../../reference/idc/vm.md#inputs) defines their inputs.

## Admission

- The processor is x86. Functions with a shadow need 64-bit code.
- `ea` is in a function. The capture starts at the start of the function.
- `_candidate`: the address is a data item in an executable segment, without a function
  and without a name of its own. Otherwise the reason is
  `not_unlabeled_executable_data_head` or `not_unlabeled_executable_shadow_entry`.
- The copy of the program has at most 64 MiB. Otherwise the reason is
  `incomplete or unsupported image snapshot`.
- The input has exactly the documented keys, or the reason is
  `invalid bounded native input`.

A failure has `available: false` and a `reason`.

### The plan

From the entry, the plan follows fall-through, direct jumps, both sides of conditional
branches, direct calls and the code after them. It never guesses the target of an
indirect jump or a return. Each place where it stops is in `frontiers`:

| `reason` | Meaning |
|---|---|
| `indirect_targets_not_enumerated`, `return_targets_not_enumerated` | Known only at run time |
| `unsupported_control` | An interrupt, a system call, `HLT`, `UD2` or similar |
| `nonexecutable_or_external`, `unloaded_code` | No executable bytes at the target |
| `invalid_decode`, `overlapping_decode` | No instruction, or one inside another |
| `mode_boundary` | The bitness changes |
| `head_limit` | 4096 instructions, or 16384 with a shadow |

### The run

- It works on a private copy of the loaded segments, with their permissions.
- Before each instruction, its bytes in memory are compared with the plan. Code that
  changed itself stops the run.
- With seed 0, all argument registers are zero. Another seed gives them typical values,
  always the same for the same seed. Explicit arguments replace the first of them.
- A memory object is placed at a free address, and its argument is set to that address.
- `FS` and `GS` have no memory behind them. There is no operating system and no loader.

## Effect

`stop` tells why the run ended:

| `stop` | Meaning |
|---|---|
| `region-return-sentinel` | The code returned to its caller. `reached_sentinel` is `true` |
| `native-region-boundary` | The next instruction is outside the plan, see `boundary_target` |
| `environment-model-failure` | Access to memory that does not exist, for example through a zero argument |
| `unmodeled-external` | Call of an imported function without a model |
| `region-code-changed` | The bytes of an instruction are not those of the plan |
| `permission-violation` | Access that the segment does not permit |
| `instruction-budget`, `timeout` | See the limits below |

The lists of the result:

| List | Content |
|---|---|
| `execution` | Each instruction in order, with the function that contains it |
| `edges` | Each taken transfer: jump, call or return |
| `data` | Each memory access, with address, size and value |
| `states` | Registers at the entry and at transfer targets, or at every instruction with `_check` |
| `final_writes`, `final_registers` | Memory that changed, and the registers at the end |
| `input_arguments`, `input_objects` | The input, and the objects before and after the run |
| `allocations`, `uses` | Filled only with `_temporal`: memory from modeled calls, and the bytes at each read or modeled argument |
| `native_vm_candidates` | Only with `_temporal`: [candidates](regions.md) on the executed path |
| `native_observations` | Only with `_check`: checked [transitions](transitions.md) |

`sequence` orders the rows of all lists. The first number of a register in `states` is
its number in rax. `ownerless_executed_heads` and `foreign_executed_heads` count
instructions without a function, or in another one.

`data_trace_complete` is `true` when no access is missing. A modeled call makes it
`false`, because the accesses of the real function are not known. So does a run that
ended in missing memory, a forbidden access, an external function or changed code.

### Walk

When the run reaches the end of the plan through an indirect jump, an indirect call or a
return, `_walk` adds the code at the target and continues from there. Each step is in
`native_admissions`. `native_walk_stop` is empty when the run ended by itself:

| `native_walk_stop` | Meaning |
|---|---|
| `extension_limit` | 64 extensions |
| `instruction_budget`, `time_budget` | The limits of the run |
| `non_transfer_boundary` | The plan ended at another instruction |
| `unobserved_transfer` | The transfer was not recorded, see [Limits](#limits) |
| `incomplete_prefix` | A list is truncated |
| Another text | The target was not added. `native_admissions` has the reason |

### Call models

The functions with `_temporal` take a list of addresses with their names. A call to such
an address does not execute the function. A model of its behavior takes its place: for
memory and string functions, `malloc`, `calloc`, `free` and a few others. The caller
chooses the addresses. That the code there behaves like the named function is not
checked.

## Example

The [example program](README.md#example) gets its bytecode as an argument. With seed 0
the argument is zero, and the first read fails:

```text
chernobog_vm_trace(0x201160, 0)

stop                environment-model-failure
stop_pc             0x20117a
instruction_count   7
```

With the address of the bytecode, the run reaches the first handler. The handler is
outside the plan, because the plan ends at the first indirect jump:

```text
chernobog_vm_trace_input(0x201160, 0, {"args":["0x200158"],"objects":[]})

stop                native-region-boundary
boundary_source     0x20118a
boundary_target     0x201192
instruction_count   14
planned_heads       14
```

The walk continues to the end:

```text
chernobog_vm_trace_walk(0x201160, 0, {"args":["0x200158"],"objects":[]})

stop                region-return-sentinel
instruction_count   49
planned_heads       41
native_admissions   0x20118a -> 0x201192   added_heads  8
                    0x2011a5 -> 0x2011b5   added_heads 15
                    0x2011a5 -> 0x20118d   added_heads  4
```

The same walk with other bytecode, as an object:

```text
{"args":["0x0"],"objects":[{"argument":0,"offset":0,"bytes":"05046500"}]}

edges               0x20118a -> 0x201192   add one
                    0x2011a5 -> 0x201192   add one
                    0x2011a5 -> 0x20118d   exit
input_objects       address 0x7ffd00020000   initial 05046500   final 05046500
```

## Proof and assumptions

- **Observed:** everything in the lists, for this input, seed and copy of the program.
- **Assumed:** a flat address space, no other thread, and call models where they are
  used. Instructions that ask the processor, such as `CPUID` and `RDTSC`, have the
  result that rax gives them.
- **Unverified:** that a real process reaches the same path. With a shadow or a replay,
  chernobog does not check where the bytes and registers come from.

A run that ends early is still valid up to its end.

## Lifetime

The returned text is the only result. It is not evidence of the function
(`function_evidence_published` is `false`), so it does not appear in the evidence of
emulation and does not become a comment. A later change of the database does not
change it.

## Limits

| Limit | Value |
|---|---|
| Instructions of a run | 4096 |
| Time | 250 ms. 1000 ms for `_temporal_check`, and for shadows that record states |
| Arguments | 32 |
| Memory objects | 16, each up to 4096 bytes, together up to 65536 |
| Named calls | 32 |

- **A jump to the next address.** A transfer is recorded only when its target differs
  from the address after the instruction. If a dispatch goes to a handler that begins
  directly behind it, `edges` has no row for it, and a walk ends there with
  `unobserved_transfer`.
- **`BSWAP` of a 16-bit register** has no defined result. The run stops before it with
  `native-region-boundary`, and `boundary_target` is its address. Only the functions
  with `_temporal` continue, when they can show that the result is never used.
  `undefined_result_slices` lists these places.
- **32-bit code.** An argument above `0xffffffff` gives
  `argument exceeds architecture width`.

## Source and tests

| Part | Place |
|---|---|
| Plan and extension | `src/vm/native_region.cpp`: `plan_native_region`, `extend_native_region` |
| Requests and results | `src/vm/ida_native_trace.cpp`: `trace_native_region_impl` |
| Execution | `src/hybrid/emu_driver.cpp`: `emulate_region`, `emulate_region_walk`, `emulate_region_temporal` |
| Undefined results | `src/vm/native_undefined.hpp`: `certify_native_undefined_slice` |
| Names of modeled functions | `src/hybrid/call_summary_policy.cpp`: `hybrid_classify_call_summary_name` |

Tests: `chernobog.vm_native_observations`, `chernobog.rax_hybrid`. Probes for IDA:
`tests/ida_vm_native_trace_probe.py`, `tests/ida_vm_native_input_probe.py`,
`tests/ida_vm_native_walk_controls.py`, `tests/ida_vm_native_trace_disabled_probe.py`,
`tests/ida_vm_empty_bindings_probe.py`, `tests/ida_region_temporal_probe.py`,
`tests/ida_native_candidate_trace_probe.py`,
`tests/ida_native_extension_quota_probe.py`,
`tests/ida_native_shadow_trace_probe.py`, `tests/ida_native_shadow_replay_probe.py`.

Records: [capture](../../records/vm-regions/README.md#capture), and
[replay against a process](../../records/samples/README.md#morok-replay-against-a-process).
