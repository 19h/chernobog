[← Documentation home](../../README.md)

# Actions

Menu entries, keys and plugin arguments. Action names work in `process_ui_action()` and in
the shortcut editor of IDA.

## Pseudocode

The context menu of a pseudocode window, for the function in the window.

| Entry | Key | Action name | Does |
|---|---|---|---|
| Deobfuscate (Chernobog) | `Ctrl+Shift+D` | `chernobog:deobfuscate` | Requests the function and decompiles it again with all passes |
| Analyze obfuscation (Chernobog) | `Ctrl+Shift+A` | `chernobog:analyze` | Decompiles the function and prints which obfuscations it seems to have. The passes run only if they are enabled for the function |
| Deep deobfuscation (Chernobog) | | `chernobog:deep_deobfuscate` | The same as *Deobfuscate*, with 30 seconds for semantic MBA analysis |
| Runtime settings... (Chernobog) | | `chernobog:settings` | Opens the [settings](options/README.md#runtime-settings) |
| Explore current function with rax | `Ctrl+Shift+E` | `chernobog:rax_explore` | Starts [emulation](../specifications/emulation/README.md) of the function |
| Show current-function rax evidence | | `chernobog:rax_show` | Opens the [evidence workspace](../guides/evidence-workspace.md). Without its Python file, prints the last evidence |
| Cancel current-function rax exploration | | `chernobog:rax_cancel` | Stops at the next instruction |

A request lasts until the database is closed or its state is cleared. The rax entries
exist only when rax is enabled at the time chernobog attaches to Hex-Rays.

## Evidence

*View > Open subviews*. These windows come from `chernobog_evidence.py`. The
[evidence workspace](../guides/evidence-workspace.md) explains them.

| Entry | Action name | Shows |
|---|---|---|
| Chernobog evidence | `chernobog:evidence_view` | Everything known about the current function |
| Chernobog native region facts | `chernobog:native_region_facts` | Facts about code that belongs to no function, from the selected instruction |
| Chernobog candidate byte region | `chernobog:native_candidate_region` | The same for bytes that are defined as data, decoded as code |
| Chernobog shadow call use | `chernobog:shadow_call_use` | An argument of a call in code from a captured memory file |
| Chernobog temporal VM capture | `chernobog:temporal_vm_trace` | Visits and transitions of a [VM region](../specifications/vm/README.md) |

## Recordings

The *Chernobog* menu in the menu bar, from `chernobog_trace_view.py`. The
[guide to recordings](../guides/recordings/README.md) explains the windows.

| Entry | Action name |
|---|---|
| Execution Traces | `chernobog:traces` |
| Execution Timeline | `chernobog:timeline` |
| Execution Registers | `chernobog:registers` |
| Execution Memory | `chernobog:memory` |
| Observed Values | `chernobog:values` |
| Execution Calls | `chernobog:calls` |
| Runtime Strings | `chernobog:strings` |
| Changed Code | `chernobog:code` |
| Execution Coverage | `chernobog:coverage` |
| Compare Recordings | `chernobog:compare` |
| [Z3 Pseudocode](../guides/z3-pseudocode.md), also without a recording | `chernobog:symbolic` |
| Show or hide coverage colors | `chernobog:coverage_colors` |
| [Follow the cursor](../guides/recordings/timeline.md#follow-the-cursor), on or off | `chernobog:follow_cursor` |
| Notes in the pseudocode > None | `chernobog:notes_off` |
| … > How often lines ran | `chernobog:notes_minimal` |
| … > Results and values | `chernobog:notes_standard` |
| … > Everything, with places and events | `chernobog:notes_detailed` |
| … > The past of the current event | `chernobog:notes_historical` |

The context menu of the disassembly and of the pseudocode has a *Chernobog* submenu for the
code under the cursor:

| Entry | Action name |
|---|---|
| Show recorded executions | `chernobog:timeline_here` |
| Show observed values | `chernobog:values_here` |
| Show recorded destinations | `chernobog:targets_here` |
| Show recorded registers | `chernobog:registers_here` |
| Show recorded memory | `chernobog:memory_here` |
| Show recorded callers | `chernobog:callers_here` |
| Show runtime strings | `chernobog:strings_here` |
| Show recorded code versions | `chernobog:code_here` |
| Compare recordings | `chernobog:compare_here` |
| [Show Z3 pseudocode](../guides/z3-pseudocode.md), also without a recording | `chernobog:symbolic_here` |
| Go to the first execution | `chernobog:first_here` |
| Go to the last execution | `chernobog:last_here` |
| Bookmark the current event… | `chernobog:bookmark` |
| Copy the observation as JSON | `chernobog:copy_here` |

### Keys in the timeline

| Key | Goes to |
|---|---|
| `Up`, `Down`, `Page Up`, `Page Down`, `Home`, `End` | Another event |
| `O`, `Shift+O` | Next or previous execution of the same instruction |
| `C`, `Shift+C` | Next or previous call |
| `V`, `Shift+V` | Next or previous change of a value. The first time, it asks for the register or memory |
| `R` | The return of this call, or the call of this return |
| `G` | The field for an address or event |
| `B` | The bookmark of the event |
| `Enter` | The disassembly |
| `F5` | The pseudocode |
| `Esc`, `Ctrl+Enter` | Back and forward |
| `Ctrl+C` | Copies the current row |

In the coverage window, `Enter` opens the disassembly and `F5` the pseudocode.

## Plugin entry

*Edit > Plugins > Chernobog*, `Ctrl+Shift+H`, attaches chernobog to Hex-Rays if that has not
happened yet and prints an overview. From a script,
`ida_loader.load_and_run_plugin("chernobog", argument)` accepts:

| Argument | Variable | Does |
|---:|---|---|
| `0` | | The overview |
| `0x524158` (`RAX`) | `CHERNOBOG_RAX_BATCH_EA` | Explores the function at this address with rax and prints the evidence |
| `0x434646` (`CFF`) | `CHERNOBOG_CFF_BATCH_EA` | Looks for a flattening dispatcher and prints what was found. Changes nothing |

These two arguments exist for text mode, where IDA registers no actions. The
[IDC functions](idc/README.md) offer the same and more.
