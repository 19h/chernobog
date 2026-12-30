[← Virtualized code](README.md) · [Summaries](summaries.md) · [IDC functions](../../reference/idc/vm.md) · [WARBIRD records](../../records/warbird/README.md)

# WARBIRD

Some Windows components contain a virtual machine whose instruction pointer is a 64-bit
key: each handler returns the key of the next one. chernobog knows the dispatcher of
three such files. From one key, it follows the handlers symbolically and reports which
keys come next and where it had to stop.

The result is a diagnostic. It is not decompiled code, and no recovered function is
offered. Every report contains `semantic_equivalence_checked: false`,
`memory_faults_checked: false` and `pseudocode_eligible: false`. The pseudocode, the
listing and the database do not change.

## Form

```text
dispatcher:  slot = key & mask
             handler = table[slot]
             next key = handler(context, key)
             repeat until the key is zero
```

The three profiles, as `chernobog_warbird_profiles()` lists them:

| Index | Name | Table | Dispatcher | Dispatch | Slots | Keys |
|---:|---|---|---|---|---:|---:|
| 0 | `ci` | `b9b20` | `b27c4` | `b28b3` | 2048 | 6 |
| 1 | `clipsp` | `392f0` | `d9cc8` | `d9dd8` | 2048 | 1 |
| 2 | `peauth` | `be2a0` | `ad00c` | `ad0fe` | 4096 | 4 |

Addresses are relative to the image base. A profile fits one build of the file. Another
build has other addresses, and is rejected. A profile is not searched for: chernobog
does not recognize this virtual machine in other files.

## Admission

`chernobog_warbird_start(ea, profile_index, hexadecimal_key)` begins a job in the
background. The checks compare instructions, permissions and table entries at the
addresses of the profile:

| `reason` | What failed |
|---|---|
| `RAX disabled or unavailable` | rax is needed |
| `another WARBIRD job is active` | One job at a time in the process, also with several databases |
| `invalid profile`, `select an existing function` | The arguments |
| `key must be an unsigned 64-bit hexadecimal value` | The key. `0x` is optional |
| `AMD64 little-endian image required` | The processor |
| `dispatcher bytes unavailable or mutable` | There is no read-only code at the address. Usually another file or build |
| `dispatcher signature mismatch`, `table mask, handler ABI or zero-key exit mismatch` | The code there is not this dispatcher |
| `dispatcher transfer pointer unavailable`, `dispatcher target is not an admitted JMP RAX` | The call of the handler goes through another function |
| `handler table unavailable`, `table target is not immutable loaded executable code` | The table |
| A text with `context`, `zero-slot`, `maintenance` or `frame` | The code before the first handler |

- **The key** can be any 64-bit value. It does not have to be one of the listed keys,
  and a wrong key is not detected: every value selects some slot of the table.
- **The address** `ea` must be inside a function. It has no influence on the
  exploration.
- **The file hash** is not checked. The profile stores the hash of the file that it was
  made from, but admission depends only on the checks above.

## Effect

`chernobog_warbird_poll()` returns `state: "running"` or the report:

| Field | Content |
|---|---|
| `keys` | All keys that were reached |
| `edges` | For each step: key, next key, and `condition`. That is `true`, or a note that the step has a condition. The condition itself is not in the report |
| `frontiers` | Each place where a path stopped: key, address and `reason` |
| `exploration_complete` | `true` when there is no frontier and the job was not cancelled |
| `recovery` | How many instructions, effects, states and joins were recorded. Not their content |
| `imports` | Import table of the file, as used for calls |
| `limits` and counters | The budget and what was used of it |

`exploration_complete` is about the structure: all paths from the key were followed to
the end. It does not say that the model equals the native code. For key `0` it is `true`
with no keys, because zero is the exit.

### How a handler is followed

- The start code of the dispatcher and each dispatch are executed symbolically, not
  assumed. Uninitialized context remains unknown.
- A next key can depend on input. It is then split into all possible values, at most 16.
  A solver query must show that there is no other one.
- Reads of read-only bytes have their value. Bytes of writable segments are unknown.
- A write that may hit the image, the handler table, the import table or the pointer of
  the dispatcher becomes a frontier. The path continues under the condition that it does
  not.
- Two paths of one handler that meet again are joined when a query shows that their
  conditions exclude each other.
- One form of loop, which fills memory with 16-byte stores, is summarized instead of
  repeated.
- Of the imported functions, `ExAllocatePoolWithTag` and `ExFreePoolWithTag` of
  `ntoskrnl.exe` have a model. Every use also leaves a frontier, because the kernel
  itself is not modeled.

### Diagnostics

| `reason` of a frontier | Condition |
|---|---|
| `external import: module!name` | A call of an imported function without a model |
| `pool runtime binding, IRQL and kernel effects unverified` | A modeled allocation or release. The path continues |
| `unsupported pool type, flags or zero-sized/tagged allocation` | Only the pool types 0, 1 and 512 |
| `pool free has no matching live base and tag` | The memory does not come from a modeled allocation |
| `next key set exceeds exhaustive value limit` | More than 16 next keys |
| `next key domain solver did not prove completeness` | No proof that all next keys are known |
| `RAX complete SMIR lift unavailable` | rax does not describe an instruction completely |
| `symbolic native transfer`, `unsupported native flow`, `native trap` | An unknown target, or an instruction that ends the path |
| `native target not immutable executable code`, `unloaded native instruction` | The code can change, or has no bytes |
| `exact native cycle requires CFG lowering` | A loop that returned to exactly the same state |
| `possible nonlocal native return` | The return address may have been overwritten |
| `handler violates admitted nonvolatile stack ABI` | `RBP`, `RBX` or `RSP` may differ after the handler |
| `dispatcher stack probe semantics unverified` | The dispatcher reserved more stack. The path continues |
| `dispatcher transfer binding unverified` | The pointer of the dispatcher is writable. The path continues with the value in the file |
| `write to immutable image`, `possible write to …`, `possible … write`, `possible repeated store to …` | A write to protected memory, certain or possible |
| `mutable dispatch table may have been overwritten`, `import table may have been overwritten`, `dispatcher transfer pointer overwritten` | A later use of memory after such a write |
| `misaligned vector memory address`, `possible misaligned vector memory address` | An aligned access that faults, or may fault |
| `resource quota`, `unexplored queued state`, or another text with `quota` | A limit |
| `cancelled` | The job was cancelled |

A report with frontiers is the normal case. All entries that were measured are
[partial](../../records/warbird/README.md).

## Lifetime

The worker has its own copy of the program and does not touch the database. Before a
report is returned, bytes, permissions, imports and image base are compared again.

| Event | Result |
|---|---|
| Any change of the database, also a comment | The job is cancelled and its report discarded: `stale result discarded` or `no result` |
| `chernobog_warbird_cancel()` | `cancellation requested`. Later polls have no report |
| Another job in the same database | The previous report is gone |
| A job in another database | A report that was not polled yet is lost. One that was polled stays readable |
| The database is closed | IDA waits until the job has stopped |

## Example

No sample is in this repository. On another program, only the profiles and the rejection
can be shown:

```text
chernobog_warbird_start(0x201160, 0, "0xFAF1D7C599A70ADD")
{"ok": false, "reason": "dispatcher bytes unavailable or mutable"}

chernobog_warbird_poll()
{"ok": false, "reason": "no result"}
```

## Proof and assumptions

- **Proved:** that a set of next keys is complete, that joined paths exclude each other,
  and that a write misses private memory where the model relies on it. All of these are
  statements about the model.
- **Assumed:** each access succeeds. The import table names the functions that are
  called at run time. The pointer of the dispatcher has the value in the file.
- **Tested:** instruction semantics against direct execution in rax, for small programs.
- **Unverified:** that a complete exploration behaves like the original for any key.

## Limits

| Limit | Value |
|---|---|
| Copy of the program | 64 MiB |
| States, instructions, operations | 4096, 65536, 1000000 |
| Estimated memory | 256 MiB, of which 32 MiB for recorded relations |
| Time | 60 seconds, checked between instructions |
| Nested native calls | 32 |
| Additional stack of the dispatcher | 65536 bytes |
| Joined states | 128 |
| Iterations of a summarized loop | 4096 |

The memory limit is an estimate. The solver can use more. The job runs inside IDA, so a
crash of the solver ends IDA.

## Source and tests

| Part | Place |
|---|---|
| Profiles, admission, report | `src/vm/warbird/model.cpp`: `profiles`, `admit`, `Report::json` |
| Exploration | `src/vm/warbird/explorer.cpp`: `explore` |
| Next keys | `src/vm/warbird/key_domain.cpp` |
| Memory, aliases, stack, pool | `byte_memory.cpp`, `alias.cpp`, `stack_model.cpp`, `pool_model.cpp` in the same directory |
| Recorded relations | `src/vm/warbird/recovery.cpp` |
| Job, freshness | `src/vm/warbird/ida.cpp`: `start`, `poll`, `cancel` |

Test: `chernobog.warbird`. Probe for IDA: `tests/ida_warbird_probe.py`, which needs one
of the three files. The development tool `tests/warbird_corpus.cpp` explores a file
without IDA.

Records: [WARBIRD](../../records/warbird/README.md).
