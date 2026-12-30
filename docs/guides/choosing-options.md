[← Documentation home](../../README.md) · [Options](../reference/options/README.md) · [Troubleshooting](troubleshooting.md)

# Choosing options

Which options to switch on for a sample that the defaults do not solve, and what each of
them takes for granted. The [reference](../reference/options/README.md) has all options and
their values.

## Start with the defaults

By default chernobog analyzes the listing, and deobfuscates a function when you press
`Ctrl+Shift+D`. These passes need no assumption about the program beyond those in their
specification. Look at one function with them before you add options, because every
additional option makes it harder to tell which one mattered.

## By symptom

| In the pseudocode or listing | Option | Assumes |
|---|---|---|
| Constants such as `dword_100171D48 ^ 0x2DC63C20`, where the variable is in writable data | [`CHERNOBOG_WRITABLE_CONST=1`](../reference/options/deobfuscation.md#constants-and-memory), then `2` | Nothing changes the variable at run time |
| AArch64: functions of a few instructions that end in `BR X8` with a target from a table | [`CHERNOBOG_HIKARI_CFG=1`](../reference/options/deobfuscation.md#native-rewrites), then `2` | The tables keep their initial contents |
| AArch64: conditional branches on opaque values that split functions | [`CHERNOBOG_NATIVE_OPAQUE=1`](../reference/options/deobfuscation.md#native-rewrites) | See [predicates](../specifications/hikari/predicates.md) |
| A flattened loop remains, and the state variable is on the stack next to an object whose address is passed to a call | [`CHERNOBOG_STACK_ALIAS_OBJECTS=1`](../reference/options/deobfuscation.md#constants-and-memory) | The callee stays inside its object |
| Stores to variables that nothing reads | [`CHERNOBOG_DEAD_GLOBAL_STORES=1`](../reference/options/deobfuscation.md#constants-and-memory) | Nothing reads them through a pointer or from outside |
| Long arithmetic remains | *Deep deobfuscation* first: it only takes more time. Then `CHERNOBOG_MBA_AFFINE=1`, or `CHERNOBOG_MBA_BACKEND=legacy` | Nothing. Each replacement is proved |
| Handlers of a virtual machine full of MBA | [`CHERNOBOG_VM=1`](../reference/options/deobfuscation.md#vm-family-handlers) | See [MBA](../specifications/mba/README.md#vm-family-mba) |
| Hex-Rays refuses a function because of its size | [`CHERNOBOG_MAX_FUNCSIZE_KB`](../reference/options/deobfuscation.md#when-chernobog-runs) | Nothing. It can take long |

The options with an assumption are off because chernobog cannot check it. If it is wrong,
the pseudocode is wrong. To test an assumption, look at the references of the variable, or
at an [execution recording](recordings/README.md) of the program.

## Dispatch between functions

The AArch64 sample `samples/hikari-console-max-stable.uu` consists mostly of functions like
this one. IDA finds 13 instructions and no target:

```asm
100003038  CMP    W10, W26
10000303C  CSET   W8, LT
100003040  STR    W8, [X19,#0x394]
100003044  LDR    X9, [X19,#0x398]
100003048  LDR    X8, [X9,W8,UXTW#3]
10000304C  ADRP   X9, #dword_100171D48@PAGE
100003050  LDR    W9, [X9,#dword_100171D48@PAGEOFF]
100003054  MOV    W11, #0x2DC63C20
10000305C  EOR    W9, W9, W11
100003060  NEG    W9, W9
100003064  ADD    X8, X8, W9,SXTW
100003068  BR     X8
```

With `CHERNOBOG_HIKARI_CFG=1` the bytes stay, and the branch has its two targets as
references and a comment:

```text
[chernobog] Hikari CFG recovery: 104/107 dispatchers, 0 compact patches, 105 reachable functions

100003068  BR     X8 ; sub_10000306C sub_1000032F4
                     ; DEOBF: Hikari two-way LT: false=10000306C, true=1000032F4; …
```

The pseudocode does not change yet. With `CHERNOBOG_HIKARI_CFG=2` direct branches replace
the computation, and it becomes readable:

```c
*(_DWORD *)(v1 + 916) = v0 < v2;
if ( v0 < v2 )
  return sub_1000032F4();
else
  return sub_10000306C();
```

Start with `1`. Mode `2` patches bytes in the database; it does so where mode `1` found the
targets. [Dispatch between functions](../specifications/hikari/cross-function-dispatch.md)
says when a dispatcher is accepted, and
[proofs and mutation](../architecture/proofs-and-mutation.md) how to undo the patches.

## Automatic mode

`CHERNOBOG_AUTO=1` deobfuscates every function that Hex-Rays decompiles, and
[explores](../specifications/emulation/README.md) it with rax before that.

| Situation | Use |
|---|---|
| One function of interest in a large program | On request |
| Most functions are obfuscated, and you follow calls from one to the next | Automatic |
| Types of callees matter for the caller | Automatic, because Hex-Rays also decompiles callees |
| A script over the whole database | On request, with [`chernobog_deobfuscate_text`](scripting.md) |

Exploration takes up to the number of runs times the time of a run for each new function,
which is 4 and 1 second by default. To keep the deobfuscation and skip the emulation, set
`CHERNOBOG_RAX_ENABLED=0`. Then no evidence and no annotations from runs exist.

## Keep the database unchanged

| Goal | Setting |
|---|---|
| No change from runs of rax | `CHERNOBOG_RAX_APPLY_ANALYSIS=0` |
| No functions that are [cut off behind a loop](../reference/limits.md#known-wrong-results) | `CHERNOBOG_IDA_KNOWN_FLAGS=0`, before the file is loaded. Conditions that known flags decide are then not marked |
| No references and comments from native analysis | `CHERNOBOG_IDA_ANALYSIS=0`, before the file is loaded. This covers both rows above |
| Nothing at all, to compare with plain IDA | `CHERNOBOG_DISABLE=1`, before the file is loaded, and `CHERNOBOG_HIKARI_CFG` not set. ARM64 pointer authentication keeps its names |

A database that was analyzed with chernobog keeps what was written, so compare with a new
one.

## Set them

For a try, use *Runtime settings...* in the context menu of the pseudocode, or
`chernobog_set_option()`. For a sample that needs several options, start IDA from a script:

```sh
export CHERNOBOG_AUTO=1
export CHERNOBOG_WRITABLE_CONST=2
export CHERNOBOG_HIKARI_CFG=2
ida sample.i64
```

The two AArch64 rewrites run after auto-analysis. If you set them later, call
`chernobog_hikari_cfg()` or `chernobog_native_opaque()`.
