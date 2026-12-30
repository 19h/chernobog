[← Specifications](../README.md)

# Emulation

chernobog can execute the function that you are looking at, on a copy of the program,
with the rax emulator. What the runs do is kept as evidence: branches taken, targets
reached, memory read and written, strings that existed for a moment.

An execution shows what happened for a few inputs. It does not show what always
happens. So a run never rewrites microcode and never changes a byte of the database.
It can do four things:

| Use | Chapter |
|---|---|
| Show a recovered string in the pseudocode | [Strings](strings.md) |
| Add references, types and comments to the database | [Evidence](evidence.md#what-is-written-to-the-database) |
| Stop a rewrite that a run contradicts | [Evidence](evidence.md#checks-against-the-solver) |
| Answer questions in the evidence workspace and through IDC | [Evidence](evidence.md) |

| Chapter | Subject |
|---|---|
| [Execution model](execution-model.md) | What is copied, how a run starts, what is modeled, what stops it |
| [Evidence](evidence.md) | What is recorded, what it is worth, how long it is valid, what is written to the database |
| [Strings](strings.md) | Strings recovered from runs, and the static rotate/XOR transform |

Capture of VM regions uses the same emulator with other rules. See
[VM capture](../vm/capture.md).

## Example

A loop decodes a message into a global buffer and prints it. The key is a writable
global, so static analysis does not fold it.

| Emulation | Store in the loop | Last line |
|---|---|---|
| Off | `message[v2] = v1 ^ coded[v2];` | `return puts(s: message);` |
| On | `*(&message + v2) = v1 ^ coded[v2];` | `return puts(s: "connection refused");` |

With emulation:

```c
int report_error()
{
  …
  v0 = (unsigned int)coded_size;
  if ( coded_size != 0 )
  {
    v1 = text_key;
    v2 = 0;
    do
    {
      *(&message + v2) = v1 ^ coded[v2];
      ++v2;
    }
    while ( v0 != v2 );
  }
  return puts(s: "connection refused");
}
```

The literal is display only. The bytes at `message` in the database are still zero.
The other difference, `*(&message + v2)` instead of `message[v2]`, is a side effect:
the runs added a data reference to every byte of the buffer. See
[what is written to the database](evidence.md#what-is-written-to-the-database).

## When it runs

One function is explored at a time. Callees are not explored, and the database is
never swept.

| Trigger | Function |
|---|---|
| A decompilation, in auto mode | The function that Hex-Rays builds. The runs finish before microcode is generated |
| Pseudocode that comes from the cache, in auto mode | The displayed function, once per database session, when its pseudocode is opened or switched to |
| *Deobfuscate* | The current function |
| `Ctrl+Shift+E`, `chernobog:rax_explore` | The current function |
| `chernobog_rax_explore(ea)` | The function at `ea` |
| Plugin argument `0x524158` in batch mode | The function at `CHERNOBOG_RAX_BATCH_EA` |

`CHERNOBOG_AUTO` turns on auto mode. `CHERNOBOG_DISABLE=1` stops the automatic runs.
The IDC functions still explore and answer then, but nothing is shown in the
pseudocode or written to the database.

Exact evidence that is still valid is reused. A decompilation waits for the runs. If
they add something to the database, chernobog asks Hex-Rays to start the function
again, so that the new references are used.

The wait is limited. Its limit in milliseconds is the number of inputs times
`CHERNOBOG_RAX_TIMEOUT_MS + 100`, plus 5000, and at most 120000. In the GUI the wait
box can cancel it.

## What it needs

rax is part of the plugin. It is built from the submodule `vendor/rax` and linked
statically. There is nothing to install and no library to find.

It is unavailable in two cases only:

- `CHERNOBOG_RAX_DISABLE` is exactly `1`. The variable is read at the first use. A
  later change has no effect until IDA is restarted.
- The C API of the linked library is not major version 1, or its minor version is
  below 3.

`chernobog_status()` reports `rax_available`, `rax_unavailable_reason` and
`rax_revision`.

`CHERNOBOG_RAX_ENABLED=0` turns off exploration without making rax unavailable.
[rax options](../../reference/options/rax.md) lists the other switches and budgets.

### Building it

`CMakeLists.txt` pins one revision in `CHERNOBOG_RAX_GIT_REVISION`. Configuration fails
when the submodule is missing, is at another revision, or has modified or untracked
files. The build runs Cargo with `--locked --release` for one of these targets:

| System | Architectures |
|---|---|
| macOS | arm64, x86-64; one per build |
| Linux | aarch64, x86-64 |
| Windows (MSVC) | x86-64, arm64 |

## Without rax

Everything else in chernobog works as before. Deobfuscation continues without
evidence. `chernobog_rax_explore` returns `unavailable` or `disabled`, and the
Output window gives the reason for `unavailable`.

These things are missing then: strings that need a run, the references and comments
that runs add, and the check of solver results against runs. The static rotate/XOR
transform in [Strings](strings.md#static-transforms) does not need rax.

An exploration that fails or is cancelled is reported, and the pipeline continues.
It leaves no evidence for the display or the solver check.

## Source and tests

| Part | Place |
|---|---|
| Session, triggers and report | `src/hybrid/session.cpp`: `ensure_explored`, `explore`, `report` |
| Callbacks | `src/plugin/deobf_plugin.cpp`: `ensure_automatic_rax`, `ensure_cached_rax_fallback` |
| Binding and version check | `src/hybrid/rax_loader.cpp`: `bind_linked_api`, `rax_load` |
| Options | `src/hybrid/hybrid_config.cpp` |
| Pin and build | `CMakeLists.txt` |

Tests: `chernobog.rax_hybrid`, `chernobog.evidence`, `chernobog.program_model`,
`chernobog.static_analysis`, `chernobog.rotating_strings`. Probes for IDA:
`tests/ida_rax_smoke.py`, `tests/ida_rax_deobf_smoke.py`,
`tests/ida_rax_gui_lifecycle_smoke.py`. Without `--enable-rax`,
`tests/run_ida_smoke.py` turns emulation off.
