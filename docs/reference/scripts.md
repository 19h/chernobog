[← Documentation home](../../README.md) · [Scripting guide](../guides/scripting.md)

# Scripts

Scripts in this repository that use the plugin or stand beside it. For scripts of your
own, see the [scripting guide](../guides/scripting.md).

| Script | Runs in | Purpose |
|---|---|---|
| `idc/chernobog_report.idc` | IDA, `idat` | Find obfuscated functions in a database, and deobfuscate some of them |
| `python/chernobog_evidence.py` | IDA with a graphical interface | The [evidence workspace](../guides/evidence-workspace.md) |
| `python/chernobog_trace_view.py`, `python/chernobog_trace/` | IDA with a graphical interface | The [windows for recordings](../guides/recordings/README.md). The package also has the [Python interface](python.md), which needs no graphical interface |
| `python/chernobog_temporal_strings.py` | IDA with a graphical interface | Strings that native runs read |
| `python/chernobog_stream_repair.py` | Python outside of IDA | Repair overlapping code in a copy of a database |
| `tools/decode_strings.py` | Python outside of IDA | Decode strings in a C file from the decompiler |

`make install` installs the evidence workspace and the windows for recordings. Run the
others from the repository.

## chernobog_report.idc

```bash
idat -A -c -S"idc/chernobog_report.idc" target
```

It calls `chernobog_detect` for every function, sorts out those with a flag, and
deobfuscates the first of them. Variables choose how much it does:

| Variable | Effect |
|---|---|
| `CHERNOBOG_REPORT_MAX` | Number of functions to deobfuscate, 10 if it is not set |
| `CHERNOBOG_REPORT_RAX` | `1`: explore each of them with rax first |
| `CHERNOBOG_REPORT_TEXT` | `1`: print the pseudocode |

## chernobog_temporal_strings.py

`show(ea, bindings, input_request=None, prefix=False)` opens a window with the result of
[`chernobog_vm_temporal_strings`](idc/vm.md#strings), or with `prefix=True` that of
`chernobog_vm_temporal_prefix_strings`. The arguments have the format of
[the inputs](idc/vm.md#inputs) as Python objects.

## chernobog_stream_repair.py

Compilers do not overlap instructions, but obfuscators do: a branch that is always taken
jumps into the middle of what IDA shows as the next instruction. The script changes the
items in a copy of a database so that they show the instructions that run. The rules are
in [control flow repair](../specifications/x86/control-flow-repair.md).

```bash
python3 -I python/chernobog_stream_repair.py source.i64 --root 0x401200 \
    --ida "$(command -v idat)" --plugin PLUGIN                          # preview
python3 -I python/chernobog_stream_repair.py source.i64 --root 0x401200 \
    --ida "$(command -v idat)" --plugin PLUGIN --output repaired.i64    # new database
```

- `source.i64` must be closed. It is never changed, and an existing output is never
  replaced.
- `--root` is the entry of an AMD64 function. `PLUGIN` is the built plugin.
- The result is JSON with bytes of the program. Treat it like the database.
- Exit status 2 means that nothing was written, also when there was nothing to repair.

`chernobog_native_stream_preview(function_ea)` shows the same analysis inside IDA.

## decode_strings.py

```bash
python3 tools/decode_strings.py dump.c -o strings.txt
```

It reads a C file that the decompiler has written, and looks for encrypted Hikari strings
with their keys and for strings with AES or PBKDF2. It works on the text only and proves
nothing. The plugin decodes strings [by its own rules](../specifications/hikari/data.md).
