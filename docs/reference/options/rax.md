[← Options](README.md) · [Emulation specification](../../specifications/emulation/README.md)

# rax options

rax executes the current function on a copy of the program and records what happens. These
options set its budget, choose what is recorded, and choose what may be written to the
database. All switches accept `0`, `false`, `no` and `off` as off.

`chernobog_set_option` with a `CHERNOBOG_RAX_*` variable discards the current evidence.

## Execution

| Variable | Default | Range | Meaning |
|---|---:|---|---|
| `CHERNOBOG_RAX_ENABLED` | on | | Emulation as a whole. Static processing does not need it |
| `CHERNOBOG_RAX_EXPLORE_RUNS` | 4 | 1–32 | Runs with generated arguments |
| `CHERNOBOG_RAX_MAX_CALLSITE_INPUTS` | 8 | 0–32 | Additional runs with arguments from call sites in the database |
| `CHERNOBOG_RAX_MAX_INSNS` | 200000 | 1–100000000 | Instructions of one run |
| `CHERNOBOG_RAX_TIMEOUT_MS` | 1000 | 1–60000 | Time of one run, in milliseconds |
| `CHERNOBOG_RAX_MAX_IMAGE_BYTES` | 512 MiB | 1 MiB–4 GiB | Size of the copied program. A larger program is not executed |
| `CHERNOBOG_RAX_MAX_RUNTIME_BYTES` | 1 MiB | 0–64 MiB | Final memory and use-time bytes that are kept |
| `CHERNOBOG_RAX_STRICT_PERMS` | on | | Enforce the segment permissions of the database |
| `CHERNOBOG_RAX_IMPORT_SUMMARIES` | on | | Model known library functions instead of stopping at their call |
| `CHERNOBOG_RAX_POLL_MS` | 50 | 10–1000 | How often IDA looks for finished runs, in milliseconds |

For the two budgets of a run, `0` selects the default. There is no unlimited run.

`CHERNOBOG_RAX_DISABLE=1` makes rax unavailable for the whole process. It is read once, at
the first use.

## What is recorded

| Variable | Default | Records |
|---|---|---|
| `CHERNOBOG_RAX_STATIC` | on | Decoded instructions, compared with IDA |
| `CHERNOBOG_RAX_SMIR` | on | Effects of instructions |
| `CHERNOBOG_RAX_MAX_STATIC_INSNS` | 65536 | Limit for both, 1–1000000 instructions |
| `CHERNOBOG_RAX_DREFS` | on | Data accesses |
| `CHERNOBOG_RAX_RUNTIME_STRINGS` | on | Strings in memory, at the end of a run and at their use |
| `CHERNOBOG_RAX_SMC_EVIDENCE` | on | Changes of executed code |

[Evidence](../../specifications/emulation/evidence.md) defines each record. Some records serve
several purposes, so a single switch can have less effect than its name says. See
[what the switches turn off](../../specifications/emulation/evidence.md#what-the-switches-turn-off).

## What is written to the database

`CHERNOBOG_RAX_APPLY_ANALYSIS=0` turns off everything in this section. So do
`CHERNOBOG_IDA_ANALYSIS=0` and `CHERNOBOG_DISABLE=1`. The evidence can still be read.

| Variable | Default | Writes |
|---|---|---|
| `CHERNOBOG_RAX_APPLY_CREFS` | on | Code references |
| `CHERNOBOG_RAX_APPLY_DREFS` | on | Data references |
| `CHERNOBOG_RAX_MAKE_CODE` | on | Instructions at undefined targets |
| `CHERNOBOG_RAX_FUNCTION_RECOVERY` | on | Functions at call targets that belong to no function |
| `CHERNOBOG_RAX_POINTER_OFFSETS` | on | Offsets at pointers that were read |
| `CHERNOBOG_RAX_TYPE_DATA` | on | Scalar types at undefined data |
| `CHERNOBOG_RAX_CREATE_STRINGS` | on | String items |
| `CHERNOBOG_RAX_COMMENTS` | on | Comments about references, pointers and register arguments |
| `CHERNOBOG_RAX_PURGE` | on | Purged bytes of 32-bit x86 functions |
| `CHERNOBOG_RAX_ARGREGS` | on | Comments about registers that are read as arguments |
| `CHERNOBOG_RAX_NORET` | on | A comment when no run returned |
| `CHERNOBOG_RAX_SET_NORET` | off | The no-return flag of the function |
| `CHERNOBOG_RAX_SWITCH` | off | Switch information from observed targets. The targets can be incomplete |
| `CHERNOBOG_RAX_OPAQUE` | off | Comments at branches that always went the same way |

| Variable | Default | Range | Meaning |
|---|---:|---|---|
| `CHERNOBOG_RAX_MIN_DYNAMIC_RUNS` | 2 | 1–32 | Runs that must agree before an observation is written |
| `CHERNOBOG_RAX_MIN_NORET_RUNS` | 3 | 2–64 | Conclusive runs without a return that are needed for `NORET` and `SET_NORET` |

## Batch and log

| Variable | Use |
|---|---|
| `CHERNOBOG_RAX_BATCH_EA` | Function for the plugin argument `0x524158`. See [actions](../actions.md) |
| `CHERNOBOG_RAX_LOG_LEVEL` | 0–2, default 1. `chernobog_status()` reports it. It does not change the output |
