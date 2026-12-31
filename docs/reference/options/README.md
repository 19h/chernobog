[← Documentation home](../../../README.md)

# Options

Every option is an environment variable of the IDA process. Many also have a short
alias for scripts. This page says how to set them and when a change takes effect. The
values are in the three pages below.

| Page | Contents |
|---|---|
| [Deobfuscation](deobfuscation.md) | Automatic mode, MBA engines, constants, opt-in passes, logs |
| [Native analysis](native.md) | `CHERNOBOG_IDA_*`: listing, flowchart and early microcode |
| [rax](rax.md) | `CHERNOBOG_RAX_*`: emulation, evidence, and what it may write to the database |

[Choosing options](../../guides/choosing-options.md) explains which of them fit a sample.

## Setting an option

| Way | Applies to |
|---|---|
| Environment, before IDA starts | The process |
| `chernobog_set_option(name, value)` | The process, from now on |
| *Runtime settings… (Chernobog)* in the pseudocode menu | The process, from now on |
| `~/.chernobog_auto`, any content | Automatic mode only, and only when `CHERNOBOG_AUTO` is not set |

Nothing is saved. A new IDA process starts with its environment again.

```c
chernobog_set_option("rax_runs", 8);                      // alias
chernobog_set_option("CHERNOBOG_IDA_FLAG_SCAN_DEPTH", 16); // variable
chernobog_set_option("rax_runs", "");                     // back to the default
msg("%s", chernobog_list_options());                      // aliases and values
```

- A name is an alias or a variable that begins with `CHERNOBOG_`. For any other name the
  function returns `0`. A misspelled `CHERNOBOG_` variable is accepted and does nothing.
- A number is written in decimal. For a variable that ends in `_EA` it is written as an
  address.
- An empty value counts as "not set". For `CHERNOBOG_AUTO` it means off.

## Values

| Kind | Accepted |
|---|---|
| Switch in the native and rax pages | `0`, `false`, `no` and `off` turn it off. Any other text turns it on. The words are lower case |
| Switch in the deobfuscation page | As its table says. Most are on only when the value begins with `1` |
| Number | Decimal, `0x…` or `0…` for octal. An invalid or negative number selects the default. A number outside the range is moved to its nearest end |

## When a change takes effect

| Options | Read |
|---|---|
| `CHERNOBOG_IDA_*` for the listing | When the database is opened. Set them before IDA starts |
| `CHERNOBOG_IDA_*` for Hex-Rays | When chernobog attaches to Hex-Rays, normally at the end of the first auto-analysis |
| `CHERNOBOG_MAX_FUNCSIZE_KB`, `CHERNOBOG_RESET` | At the same time |
| `CHERNOBOG_DEBUG`, `CHERNOBOG_VM`, `CHERNOBOG_VM_CARRIER_POOL`, `CHERNOBOG_MBA_INPUT_LIMIT` | At their first use, once for the process |
| `CHERNOBOG_AUTO`, `CHERNOBOG_VERBOSE`, `CHERNOBOG_WRITABLE_CONST`, `CHERNOBOG_DEAD_GLOBAL_STORES` | At their first use. `chernobog_set_option` and the settings dialog update them |
| All others | At each use |

A change does not update functions that are already decompiled. The settings dialog
clears the decompiler cache. A script calls `chernobog_clear_cache()`, or
`chernobog_deobfuscate_text(ea)` for one function.

## Runtime settings

The dialog changes thirteen options:

| Group | Options |
|---|---|
| Execution | `auto`, `rax`, `rax_runs`, `rax_timeout_ms`, `rax_max_insns` |
| Static processing | `mba_smt`, `mba_affine`, `mba_backend`, `inline_forwarders` |
| Memory assumptions | `writable_const`, `stack_alias_objects` |
| Execution recordings | `trace_priority` |
| Output | `verbose` |

*Apply* also clears the state that chernobog keeps for the database and refreshes the
current pseudocode.

## Aliases

| Alias | Variable |
|---|---|
| `auto` | `CHERNOBOG_AUTO` |
| `verbose` | `CHERNOBOG_VERBOSE` |
| `debug` | `CHERNOBOG_DEBUG` |
| `reset` | `CHERNOBOG_RESET` |
| `disable` | `CHERNOBOG_DISABLE` |
| `max_funcsize_kb` | `CHERNOBOG_MAX_FUNCSIZE_KB` |
| `ida_analysis` | `CHERNOBOG_IDA_ANALYSIS` |
| `early_hexrays` | `CHERNOBOG_IDA_EARLY_HEXRAYS` |
| `hikari_cfg` | `CHERNOBOG_HIKARI_CFG` |
| `native_opaque` | `CHERNOBOG_NATIVE_OPAQUE` |
| `patch_branches` | `CHERNOBOG_PATCH_BRANCHES` |
| `writable_const` | `CHERNOBOG_WRITABLE_CONST` |
| `stack_alias_objects` | `CHERNOBOG_STACK_ALIAS_OBJECTS` |
| `dead_global_stores` | `CHERNOBOG_DEAD_GLOBAL_STORES` |
| `mba_affine` | `CHERNOBOG_MBA_AFFINE` |
| `mba_backend` | `CHERNOBOG_MBA_BACKEND` |
| `mba_smt` | `CHERNOBOG_MBA_SMT` |
| `trace_priority` | `CHERNOBOG_TRACE_PRIORITY` |
| `trace_priority_deterministic` | `CHERNOBOG_TRACE_PRIORITY_DETERMINISTIC` |
| `inline_forwarders` | `CHERNOBOG_INLINE_FORWARDERS` |
| `vm` | `CHERNOBOG_VM` |
| `vm_z3` | `CHERNOBOG_VM_Z3` |
| `vm_carrier_pool` | `CHERNOBOG_VM_CARRIER_POOL` |
| `rax` | `CHERNOBOG_RAX_ENABLED` |
| `rax_runs` | `CHERNOBOG_RAX_EXPLORE_RUNS` |
| `rax_max_insns` | `CHERNOBOG_RAX_MAX_INSNS` |
| `rax_timeout_ms` | `CHERNOBOG_RAX_TIMEOUT_MS` |
| `rax_log_level` | `CHERNOBOG_RAX_LOG_LEVEL` |
| `rax_poll_ms` | `CHERNOBOG_RAX_POLL_MS` |
| `rax_static` | `CHERNOBOG_RAX_STATIC` |
| `rax_smir` | `CHERNOBOG_RAX_SMIR` |
| `rax_runtime_strings` | `CHERNOBOG_RAX_RUNTIME_STRINGS` |
| `rax_apply_analysis` | `CHERNOBOG_RAX_APPLY_ANALYSIS` |
| `rax_min_dynamic_runs` | `CHERNOBOG_RAX_MIN_DYNAMIC_RUNS` |
| `rax_set_noret` | `CHERNOBOG_RAX_SET_NORET` |
| `rax_switch` | `CHERNOBOG_RAX_SWITCH` |
| `rax_opaque` | `CHERNOBOG_RAX_OPAQUE` |
| `rax_batch_ea` | `CHERNOBOG_RAX_BATCH_EA` |
| `cff_batch_ea` | `CHERNOBOG_CFF_BATCH_EA` |

## Other variables

| Variable | Read by | Meaning |
|---|---|---|
| `CHERNOBOG_TRACE_CACHE` | Recordings, `chernobog-trace` | Directory for indexes and converted recordings. The default is `chernobog/trace` in the user's cache directory |
| `CHERNOBOG_TRACE_WORKSPACE` | Recordings in IDA | File for names, notes and bookmarks of recordings. The default is `chernobog/traces.sqlite` in the user's data directory |
| `CHERNOBOG_IDAT`, `CHERNOBOG_PLUGIN` | `tests/run_ida_smoke.py`, `python/chernobog_stream_repair.py` | IDA executable and plugin file |
| `CHERNOBOG_REPORT_MAX`, `CHERNOBOG_REPORT_RAX`, `CHERNOBOG_REPORT_TEXT` | `idc/chernobog_report.idc` | How many functions to transform, whether to explore them with rax, whether to print the result |

Options of the build, such as `CHERNOBOG_WITH_COBRA`, are in
[building](../../getting-started/building.md).
