[← Documentation home](../../README.md) · [Options](../reference/options/README.md) · [Limits](../reference/limits.md)

# Troubleshooting

From a symptom to its reason. Begin with the line of the Output window that says which
binary is loaded:

```text
[chernobog] build=<revision> dirty=<0|1> source=<fingerprint> sdk=940 rax=<revision> dbctx=<id>
```

`chernobog_version()` returns the same. IDA keeps a plugin file that it has loaded, so
restart IDA after every update.

## The plugin does not start

| Output window | Reason | Do |
|---|---|---|
| No line with `[chernobog]` | IDA did not load the file | Check the directory and the name: [installation](../getting-started/installation.md). Start IDA from a terminal and look for a message about a missing library or version |
| `Waiting for Hex-Rays decompiler...` | The decompiler is not loaded yet | Nothing. Chernobog tries again for some time |
| `Hex-Rays activation retry window expired` | There is no decompiler for this processor, or it came late | Call `chernobog_activate()`. Without a decompiler, only the analysis of the listing works |
| `Plugin ready in disabled control mode (CHERNOBOG_DISABLE=1)` | The variable is set in the environment of IDA | Start IDA without it |
| `Plugin ready (1 components initialized)` | It works | |

`chernobog_status()` tells the same to a script.

## A function does not change

Go through these questions in order:

1. **Did the passes run?** `chernobog_enabled_for(ea)` must be `1`. `F5` and
   `ida_hexrays.decompile()` run them only for a function that was requested, or with
   `CHERNOBOG_AUTO=1`. `Ctrl+Shift+D` requests it.
2. **Is the pseudocode new?** The decompiler shows its cached result after you change an
   option in a script. Call `chernobog_clear_cache()`.
3. **Did a pass see the pattern?** Switch on *Verbose logging* and look for the names of
   passes and rules. The [index of specifications](../specifications/README.md) leads from
   the pattern to its chapter, and each chapter says when the pattern is left alone.
4. **Is the pass on?** Those that assume something are off by default:
   [choosing options](choosing-options.md).
5. **Did the time run out?** `exhausted` in `chernobog_mba_smt_stats(ea)` is not zero. Try
   *Deep deobfuscation*.
6. **Is the function complete?** A pass sees what Hex-Rays sees. If the graph lacks blocks,
   look at the listing first: [below](#the-listing-is-wrong).

| Part | Tells why nothing happened |
|---|---|
| MBA | [MBA](../specifications/mba/README.md#nothing-happened), [matching](../specifications/mba/matching.md#why-no-rule-applied) |
| Flattening | `chernobog_detect_flatten(ea)`, [flattening](../specifications/hikari/flattening.md) |
| Native conditions and values | [Dataflow](../specifications/x86/dataflow.md#finding-out-why-nothing-happened) |
| Strings | [Strings](../specifications/emulation/strings.md) |

## The result is wrong

Look first at the [known wrong results](../reference/limits.md#known-wrong-results). Then
find out which part is responsible. Use a copy of the database, or a new one, because what
native analysis wrote stays:

| Try | If the result is right then |
|---|---|
| `CHERNOBOG_DISABLE=1`, new database | Chernobog is responsible, go on. Otherwise it is IDA |
| `CHERNOBOG_WRITABLE_CONST=0`, and all other options with an assumption off | The assumption does not hold for this program |
| `CHERNOBOG_MBA_SMT=0` | Semantic analysis of expressions, calls or loops |
| `CHERNOBOG_IDA_EARLY_HEXRAYS=0`, before IDA starts | A pass on early microcode |
| `CHERNOBOG_IDA_ANALYSIS=0`, new database | Native analysis. Its [switches](../reference/options/native.md) narrow it down |
| `CHERNOBOG_RAX_ENABLED=0` | Text or annotations from runs |

Verbose messages name the pass and the address. A wrong result without an assumption is a
bug: please report it with the function, the options and the line `build=...`.

## The listing is wrong

Native analysis can end a function, connect it with other code, or define instructions.
`chernobog_native_evidence(ea)` lists the proofs behind it with their addresses.

If an x86 function ends directly behind the branch of a loop, or shows `JUMPOUT` or
`while ( 1 )` in an ordinary program, this is a
[known wrong result](../specifications/x86/control-flow-repair.md#known-conditions), and no
proof is left that points to it. Open the file again with `CHERNOBOG_IDA_KNOWN_FLAGS=0`.

| Symptom | Look at |
|---|---|
| Code behind a conditional jump is missing | `CHERNOBOG_IDA_KNOWN_FLAGS=0`, and [flags](../specifications/x86/flags.md) |
| Calls to the next instruction are shown as jumps | [Position-independent code](../specifications/x86/get-pc.md) |
| Code behind a call is missing or new | [Repair of control flow](../specifications/x86/control-flow-repair.md) |
| Bytes in the listing differ from the file | [Reversible patches](../architecture/proofs-and-mutation.md). *Edit > Patch program > Patched bytes* lists them |

To start over, create the database again with `CHERNOBOG_IDA_ANALYSIS=0`, or with the one
switch that matters.

## The emulation has no result

| Message or result | Reason |
|---|---|
| `Disabled by CHERNOBOG_RAX_ENABLED=0` | The option |
| `Unavailable: …` | The processor or format is not supported. The text says which |
| `Snapshot failed for …` | The program is larger than `CHERNOBOG_RAX_MAX_IMAGE_BYTES`, or cannot be copied. The text says which |
| `Discarded completed evidence: function or consumed context bytes changed` | You or the analysis changed the function during the run. Start it again |
| `Last evidence belongs to …` | The window shows another function. Press `Ctrl+Shift+E` |
| Every run ended before the interesting code | More runs or instructions: [rax options](../reference/options/rax.md). Or the code needs an input that no run has: [execution model](../specifications/emulation/execution-model.md) |

## IDA is slow

| When | Reason | Do |
|---|---|---|
| Each new function takes seconds | Automatic mode explores it first | `CHERNOBOG_RAX_ENABLED=0`, or fewer and shorter [runs](../reference/options/rax.md) |
| One function takes long in *Deep deobfuscation* | It may use 30 seconds for MBA alone | Use the normal command |
| The first analysis of a large program | Native analysis | Lower `CHERNOBOG_IDA_FLAG_SCAN_DEPTH`, or switch off [parts](../reference/options/native.md) |
| All the time, with many messages | `CHERNOBOG_VERBOSE=1` or `CHERNOBOG_DEBUG=1` | Remove them |

## Recordings

| Symptom | See |
|---|---|
| `ambiguous` or `unmapped` instead of a result | [Attaching a recording](recordings/attaching.md) |
| No registers, memory or values | The recorder did not store them. `chernobog-trace inspect FILE` lists what a [file](../reference/chernobog-trace.md) has |
| The windows are missing | The Python files are not installed: [installation](../getting-started/installation.md) |
| `chernobog_trace_*` does not exist | The binary is release 6.5.0 or older |
