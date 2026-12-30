[← IDC functions](README.md) · [VM specification](../../specifications/vm/README.md)

# VM region functions

Find dispatch regions in x86 code, run parts of them with rax, and compare the runs with
the static model. All results are JSON. No function on this page changes the database,
and none stores its result as evidence of a function.

## Regions

| Function | Returns |
|---|---|
| `chernobog_vm_regions(ea)` | [Candidates](../../specifications/vm/regions.md) for dispatch regions in the function |
| `chernobog_vm_summaries(ea)` | The same with [summaries](../../specifications/vm/summaries.md) of their handlers |
| `chernobog_vm_states(ea)` | The same with the registers that the rax evidence of the function has seen there |
| `chernobog_vm_transitions(ea)` | The same, and compares these registers with the [model](../../specifications/vm/transitions.md) |

The last two need evidence from `chernobog_rax_explore(ea)`. Without it, the answer is
`states_available: false`.

## Captures

A capture runs code from one address with one input and returns what happened.
[Capture](../../specifications/vm/capture.md) defines the result. `seed` chooses the
values that the input leaves open.

Captures that start in a function (`ea`):

| Function | Runs |
|---|---|
| `chernobog_vm_trace(ea, seed)` | The function with values from the seed |
| `chernobog_vm_trace_input(ea, seed, input_json)` | With these arguments and objects |
| `chernobog_vm_trace_walk(ea, seed, input_json)` | Also continues into code that the run reaches outside of the first region |
| `chernobog_vm_trace_check(ea, seed, input_json)` | The walk, and compares its steps with the model |
| `chernobog_vm_trace_temporal(ea, seed, input_json, bindings_json)` | The walk with models of external functions |
| `chernobog_vm_trace_temporal_check(ea, seed, input_json, bindings_json)` | Both |
| `chernobog_vm_trace_owned_shadow_replay_memory(owned_code_head_ea, seed, entry_json)` | From an instruction inside a function, with a saved state |

Captures that start at bytes without a function. `data_head_ea` is a data item in an
executable segment that has no name of its own. Those with a shadow need 64-bit code:

| Function | Runs |
|---|---|
| `chernobog_vm_trace_candidate(data_head_ea, seed)` | The bytes of the database |
| `chernobog_vm_trace_candidate_input(data_head_ea, seed, input_json)` | With these arguments and objects |
| `chernobog_vm_trace_candidate_shadow(root_ea, seed, local_file_path)` | The bytes of a file instead of those of the database |
| `chernobog_vm_trace_candidate_shadow_states(data_head_ea, seed, local_file_path)` | The same, with the registers at every instruction |
| `chernobog_vm_trace_candidate_shadow_use(root_ea, seed, local_file_path, use_json)` | The same, and reads a string at one call |
| `chernobog_vm_trace_candidate_shadow_replay(data_head_ea, seed, entry_json)` | From a saved state |
| `chernobog_vm_trace_candidate_shadow_checkpoint(observed_pc, seed, entry_json)` | From a saved state at an address that has no bytes in the database |
| `chernobog_vm_trace_candidate_shadow_replay_memory(data_head_or_observed_tail_ea, seed, entry_json)` | From a saved state with data |

A *shadow* is a file with the code as it was in memory, for example after unpacking. It
has 1 to 65536 bytes and begins at the start address of the capture.

## Strings

| Function | Returns |
|---|---|
| `chernobog_vm_temporal_strings(ea, input_json, bindings_json)` | Strings that four walks with different seeds read in the same way |
| `chernobog_vm_temporal_prefix_strings(ea, input_json, bindings_json)` | The same, also from walks that did not reach an end |
| `chernobog_vm_temporal_string_state(ticket, lease)` | Whether the last result still matches the database. Takes `ticket` and `lease` from it |

## Inputs

An object must have exactly the listed keys. Numbers in quotes are hexadecimal with `0x`.

`input_json`, for example
`{"args":["0x1","0x0"],"objects":[{"argument":1,"offset":0,"bytes":"41424300"}]}`:

| Key | Value |
|---|---|
| `args` | Up to 32 arguments |
| `objects` | Up to 16 memory objects, 65536 bytes together. Must be empty for the functions with `bindings_json` |
| `argument` | Index of an argument that is `0x0`. It gets the address of the object |
| `offset` | Where the argument points inside the object, 0–4095 |
| `bytes` | The contents in hexadecimal, up to 4096 bytes |

`bindings_json`, for example `[{"address":"0x401030","name":"strlen"}]`, has up to 32
external functions. The name must be the name in the database at this address, and one
that has a [model](../../specifications/emulation/execution-model.md). The list can be
empty for the two `chernobog_vm_trace_temporal` functions.

`use_json` has `source`, the address of a call; `target`, where it goes; `register`, one
of `rdi`, `rsi`, `rdx`, `rcx`, `r8` and `r9`; and `max_bytes`, 1–256.

`entry_json` is a saved state:

| Key | Value |
|---|---|
| `shadow_file` | Path of the shadow |
| `gprs` | 16 registers in the order of their encoding: `rax`, `rcx`, `rdx`, `rbx`, `rsp`, `rbp`, `rsi`, `rdi`, `r8` to `r15` |
| `rflags`, `observed_sp` | Flags and stack pointer. `rsp` in `gprs` must be the same |
| `stack_above` | The stack from `observed_sp` up, in hexadecimal: 8 to 512 bytes, a multiple of 8 |
| `stack_relative_gprs` | Indexes of registers that point into the stack, always with `4` for `rsp` |
| `stack_relative_words` | Offsets in `stack_above` of words that point into the stack |
| `max_insns` | `…_checkpoint`: 1–64. `…_replay_memory`: 1–4096; needed for a capture that starts in a function or inside a data item. Not a key of `…_replay` |

The two functions that end in `replay_memory` also need these keys:

| Key | Value |
|---|---|
| `stack_below`, `stack_relative_below_words` | The same for the stack below `observed_sp`, up to 4096 bytes |
| `data_start`, `data_hex` | Address and contents of data, up to 4096 bytes |
| `observed_pc` | The start address of the capture again. Needed inside a function, can be left out otherwise |

The stack of the capture lies at another address than the saved one. The three
`relative` lists tell which values have to move with it.

## WARBIRD

| Function | Returns |
|---|---|
| `chernobog_warbird_profiles()` | The known profiles with their `index` and entry keys |
| `chernobog_warbird_start(ea, profile_index, hexadecimal_key)` | Starts a job for the function in the background |
| `chernobog_warbird_poll()` | State and result of the job |
| `chernobog_warbird_cancel()` | Stops the job |

One job can run at a time. It works on a copy of the image, and its result is discarded
when the database changes. See [WARBIRD](../../specifications/vm/warbird.md).
