[← Documentation home](../../README.md) · [IDC functions](../reference/idc/README.md)

# Scripting

How to drive chernobog from IDC, IDAPython and `idat`. The functions are listed in the
[IDC reference](../reference/idc/README.md); this page shows how to combine them.

## IDC

The functions are ordinary IDC functions:

```c
#include <idc.idc>

static main()
{
    auto ea, found;

    auto_wait();
    for (ea = get_next_func(0); ea != BADADDR; ea = get_next_func(ea))
    {
        found = chernobog_detect(ea);
        if (found.any)
            msg("%a %s: %s\n", ea, get_func_name(ea), found.names);
    }
}
```

`idc/chernobog_report.idc` is a [larger example](../reference/scripts.md#chernobog_reportidc).

## IDAPython

For [recordings](#recordings) there is a Python package. All other functions are called
through the IDC interpreter. This helper turns the result into a Python value, and an object
into a dictionary:

```python
import json

import ida_expr
import ida_idaapi


def decode(value):
    if value.vtype == ida_expr.VT_STR:
        return value.c_str()
    if value.vtype == ida_expr.VT_INT64:
        return value.i64
    if value.vtype != ida_expr.VT_OBJ:
        return value.num
    result = {}
    name = ida_expr.first_idcv_attr(value)
    while name:
        item = ida_expr.idc_value_t()
        ida_expr.get_idcv_attr(item, value, name)
        result[name] = decode(item)
        name = ida_expr.next_idcv_attr(value, name)
    return result


def chernobog(name, *arguments):
    text = ", ".join(
        json.dumps(a, ensure_ascii=False) if isinstance(a, str) else hex(a) for a in arguments
    )
    result = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, f"chernobog_{name}({text})")
    if error:
        raise RuntimeError(error)
    return decode(result)
```

`idc.eval_idc()` is not enough. It raises `NotImplementedError` when the result is an
object, and it returns the text `IDC_FAILURE: ...` where the helper raises an exception.

The next three examples use the helper.

### Find and deobfuscate

```python
import ida_auto
import idautils

ida_auto.auto_wait()
chernobog("activate")

candidates = []
for ea in idautils.Functions():
    found = chernobog("detect", ea)
    if found["any"]:
        candidates.append(ea)
        print(f"{ea:x} {found['names']}")

for ea in candidates:
    text = chernobog("deobfuscate_text", ea)
    print(text or f"{ea:x}: decompilation failed")
```

Detection builds microcode for each function and changes nothing. It can miss an obfuscated
function, and it can name one that no pass can change.
`chernobog("deobfuscate_all")` takes every function instead.

### Emulate

```python
def strings_of(ea):
    code = chernobog("rax_explore", ea)
    if code > 1:  # neither fresh nor explored
        print(chernobog("rax_result_name", code))
        return
    for index in range(chernobog("rax_string_count", ea)):
        item = chernobog("rax_string", ea, index)
        print(f"{item['address']:x} {item['value']!r}: {item['observations']} runs")
```

The call returns when the runs are done. chernobog keeps the evidence of one function at a
time, so read it before you explore the next one. A string or a target from a run is an
[observation](../documentation-policy.md#claims): another input can lead to another one.

### Compare settings

```python
def with_option(name, value, ea):
    before = chernobog("get_option", name)
    chernobog("set_option", name, value)
    try:
        return chernobog("deobfuscate_text", ea)
    finally:
        chernobog("set_option", name, before)


for ea in candidates:
    if with_option("mba_smt", 0, ea) != with_option("mba_smt", 1, ea):
        print(f"{ea:x}: semantic MBA analysis changes this function")
```

An option applies to all later calls in the process. A few are read only once, for example
`CHERNOBOG_VM`; the [options pages](../reference/options/README.md) say so.

### Recordings

```python
from chernobog_trace import TraceSession

recording = TraceSession.current().attach("run.rxt")
for function in recording.coverage().functions():
    print(hex(function.address), function.covered, "of", function.size, "bytes ran")
```

The [reference](../reference/python.md) has all objects of the package, and how to show
progress and cancel. A question fails when chernobog does not know where the program is in the
recording; see [recording functions](../reference/idc/recordings.md#conventions).

The [guides about recordings](recordings/README.md) ask short questions with `trace`. This is
a function of the same package. It calls the IDC function `chernobog_trace_NAME` with options
as keywords, and gives its answer as a dictionary:

```python
from chernobog_trace import ask as trace

trace("events", 0, address=here(), limit=10)["rows"]
```

`0` is the active recording.

## Without a window

```sh
idat -A -c -Lchernobog.log -S"script.py" target
```

- `-c` makes a new database. Leave it out to continue with an existing one.
- `script.py` calls `ida_auto.auto_wait()` first and `ida_pro.qexit(0)` last. Before the
  analysis is complete, the database has almost no functions.
- The environment sets the options: `CHERNOBOG_HIKARI_CFG=1 idat ...`.
- Text mode has no actions. The [plugin arguments](../reference/actions.md) and all IDC
  functions work.

## What a call costs

| Calls | Cost | Changes the database |
|---|---|---|
| `status`, `get_option`, `rule_*`, `*_state` | None | No |
| `detect`, `detect_flatten` | Microcode of one function | No |
| `decompile` | One decompilation | Only if the function is requested or automatic mode is on |
| `deobfuscate_text`, `deobfuscate` | One or two decompilations, and up to 1 s for semantic MBA analysis | Can |
| `deep_deobfuscate_text` | The same with 30 s | Can |
| `rax_explore` | Number of runs × time of a run at most, with the defaults a few seconds | Can, see [rax options](../reference/options/rax.md#what-is-written-to-the-database) |
| `deobfuscate_range`, `deobfuscate_all` | The above for each function | Can |
| `native_analysis`, `hikari_cfg`, `native_opaque` | One pass over the program | Yes |

[Proofs and mutation](../architecture/proofs-and-mutation.md) lists what is written and how
to undo it.
