[← IDC functions](README.md) · [Deobfuscation options](../options/deobfuscation.md)

# Deobfuscation functions

State of the plugin, options, detection and transformation. The
[conventions](README.md#conventions) apply to all of them.

## State

| Function | Returns |
|---|---|
| `chernobog_help()` | Text: every registered function with one line |
| `chernobog_version()` | Text: revision, source fingerprint, SDK version and rax revision of the build |
| `chernobog_status()` | Object, below |
| `chernobog_activate()` | `1` when chernobog is attached to Hex-Rays. Tries to attach if it is not |

| Attributes of the status | Meaning |
|---|---|
| `revision`, `dirty`, `source`, `sdk`, `rax_revision` | The build |
| `loaded`, `database_id` | Whether the plugin works for this database, and its number |
| `hexrays`, `components`, `component_count` | Whether it is attached to Hex-Rays, and its parts are started |
| `auto_mode`, `disabled`, `verbose` | Modes |
| `rax_enabled`, `rax_available`, `rax_unavailable_reason` | Emulation |
| `rax_runs`, `rax_max_insns`, `rax_timeout_ms`, `rax_log_level` | Its options |
| `hikari_cfg_mode`, `native_opaque_mode` | [Native rewrites](../options/deobfuscation.md#native-rewrites) |
| `rule_count`, `pattern_count` | The MBA catalog |
| `arm64`, `x86_64` | The processor of the database. Both are `0` for 32-bit x86 |
| `idc_functions` | Registered functions |

## Options

| Function | Returns |
|---|---|
| `chernobog_get_option(name)` | Text of the value, or `""` when it is not set or the name is unknown |
| `chernobog_set_option(name, value)` | `1`, or `0` for an unknown name |
| `chernobog_list_options()` | Text: alias, variable, value and meaning of each alias |
| `chernobog_settings()` | `1` when the user applied the dialog. Needs the graphical interface |

[Options](../options/README.md) explains names, values, and when a change takes effect.

## Detection

| Function | Returns |
|---|---|
| `chernobog_detect(ea)` | Object: `ok`, `error`, `ea`, `mask`, `names`, `any`, and one attribute for each flag |
| `chernobog_obf_names(mask)` | Text: names of the flags in a mask, separated by commas |
| `chernobog_detect_flatten(ea)` | Object about the flattening dispatcher, below |
| `chernobog_analyze(ea)` | `1`, or `-1` on failure. Decompiles the function and prints the flags. This is `Ctrl+Shift+A` |

`chernobog_detect` and `chernobog_detect_flatten` generate new microcode at `MMAT_LOCOPT`.
They do not run the passes and leave the decompiler cache alone, so they fit a scan of a
whole database. `chernobog_analyze` decompiles, so the passes run if they are enabled for
the function.

In automatic mode, chernobog explores a function with rax before any microcode is
generated for it, and rax evidence can be written to the database. Turn automatic mode off
for a scan without side effects: `chernobog_set_option("auto", 0)`.

The flags are `flattened`, `bogus_cf`, `string_enc`, `const_enc`, `indirect_br`,
`substitution`, `split_blocks`, `func_wrapper`, `identity_call`, `stack_string`,
`savedregs`, `objc_obfusc`, `global_const`, `ptr_indirect`, `mba_complex`, `chain_ops`,
`opaque_jump`, `const_obfusc`, `indirect_call`, `vm_mba` and `select_chain`.
[Hikari](../../specifications/hikari/README.md) defines what sets each of them.

A flag says that a function has the shape. It does not say that a pass will change it.

| Attributes of `chernobog_detect_flatten` | Meaning |
|---|---|
| `ok`, `error`, `ea`, `detected`, `kind` | Result, and the kind of dispatcher |
| `dispatcher_block`, `switch_block`, `loop_entry_block`, `loop_end_block` | Block numbers at `MMAT_LOCOPT`, `-1` when there is none |
| `case_count`, `dispatcher_block_count`, `state_count` | Size of the dispatcher |
| `returning_target_count`, `direct_return_target_count`, `return_frontier_count` | Case targets from which the dispatcher is reached again, how many of them do so within one block, and the number of blocks through which they enter it. Only for a recurrent switch |
| `confidence_score` | Sum of the matched signs |

## Transformation

All of these write. Passes can patch instructions, add references and comments, and change
the microcode and the ctree.

| Function | Returns |
|---|---|
| `chernobog_deobfuscate(ea)` | `1`. This is `Ctrl+Shift+D` without a window |
| `chernobog_deobfuscate_text(ea)` | The pseudocode after a new run of all passes |
| `chernobog_deep_deobfuscate(ea)` | `1` on success. Gives semantic MBA analysis 30 seconds |
| `chernobog_deep_deobfuscate_text(ea)` | The pseudocode of the same |
| `chernobog_decompile(ea)` | The pseudocode of a new decompilation. The passes run only when the function is requested or automatic mode is on |
| `chernobog_deobfuscate_range(start, end)` | Object: `ok`, `start`, `end`, `considered`, `processed`, `cancelled`. Takes every function that starts in `[start, end)` |
| `chernobog_deobfuscate_all()` | The same for the whole database |

The last two stop when the user cancels in IDA.

The functions that return text do one step more than `ida_hexrays.decompile()`: they
replace calls of small pure functions by their value, as a pseudocode window does after it
opens. See [calls in expressions](../../specifications/mba/synthesis.md#calls). So the text
of `chernobog_decompile(ea)` can differ from what the Hex-Rays API returns for the same
function.

## Requests and caches

Without automatic mode, the passes run only for requested functions.

| Function | Returns |
|---|---|
| `chernobog_request(ea)` | `1`. The next decompilation of the function, by anyone, runs the passes |
| `chernobog_enabled_for(ea)` | `1` when the passes would run for the function |
| `chernobog_pending(ea)` | `1` when the function is enabled and the passes at `MMAT_LOCOPT` have not finished for it |
| `chernobog_clear_function(ea)` | `1`. Forgets what chernobog keeps about the function, also its rax evidence |
| `chernobog_clear_all()` | `1`. The same for the whole database |
| `chernobog_clear_cache()` | `1`. Clears the cache of the decompiler |

Clearing state does not undo changes of the database.
