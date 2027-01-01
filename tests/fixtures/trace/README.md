[← Tests](../../../docs/development/testing.md) · [Recordings guide](../../../docs/guides/recordings/README.md)

# Recordings for tests

Small execution recordings, and the programs that some of them are from. The tests of the
trace library, of `chernobog-trace` and of the windows use them, and so do the examples in
the guides. None of them has the environment of a real program.

[`tests/trace_corpus.py`](../../trace_corpus.py) makes all of them again and compares:

```sh
python3 tests/trace_corpus.py --rax DIRECTORY --build build-trace [--rax-source DIRECTORY]
```

`DIRECTORY` has `rax-user`, and `build-trace` is a
[build of the trace library](../../../docs/getting-started/building.md#chernobog-trace-alone).
It needs `clang` and `lld`. A version that makes other programs from the same sources is an
error, because then nothing can be compared.

## Programs that were recorded

The head of each source has the commands. A new recording has another process number and is
otherwise the same. The file is therefore not equal, but
[`chernobog-trace compare`](../../../docs/guides/recordings/compare.md) finds no difference.

| Recording | Source | Has |
|---|---|---|
| `pair-a.rxt`, `pair-b.rxt` | `pair.c` | One program with different arguments: other loops, branches, results, texts |
| `pair-part.rxt` | `pair.c` | Like `pair-b.rxt`, but without the functions `_start`, `add`, `measure` and `run` |
| `heap.rxt` | `heap.c` | Allocations of every kind, also in a forked process |
| `unpack.rxt` | `unpack.c` | Code that the program made, changed and ran again |

`pair-claims.json` has [conclusions](../../../docs/guides/recordings/consistency.md) about
`pair`, right and wrong ones.

## Recordings that tests write

| Recording | Written by | Has |
|---|---|---|
| `calls.rxt` | `chernobog_trace_call_report_tests --write FILE` | Calls, and one whose end was not recorded |
| `strings.rxt`, `strings-other.rxt` | `chernobog_trace_text_report_tests --write DIRECTORY` | Texts that two runs built and read |

## Recordings that every reader must understand

`vectors.txt` and the recordings below are the conformance tests of the
[format](https://github.com/HexRaysSA/rax/blob/master/docs/specifications/rxt/README.md#conformance),
and equal to the files in the source of rax. `vectors.txt` lists what a reader has to find
in them, also after they were cut off or damaged.

| Recording | Architecture | Has |
|---|---|---|
| `x86_64.rxt`, `aarch64.rxt`, `aarch32.rxt`, `riscv64.rxt` | as named | Registers and memory of random code |
| `rules-x86.rxt`, `rules-arm.rxt`, `rules-plain.rxt` | x86-64, AArch64, RV64 | Every rule that computes a value from others |
| `groups.rxt`, `fast.rxt` | RV64, AArch64 | Values that repeat together; the fastest compression |
| `memory.rxt`, `contents.rxt`, `paged.rxt` | x86-64, RV64 | Memory that others change, contents at the start, page tables |
| `checkpoints.rxt` | RV64 | All memory, repeated during the run |
| `contexts.rxt` | Cortex-M | Several CPUs, without registers |
| `programs.rxt` | x86-64 | A library at two addresses, a thread, a fork, a signal, a program that runs another one |
| `machine.rxt` | AArch64 | Address spaces, a second CPU, a reset |
| `partial.rxt` | x86-64 | Unknown registers, and accesses without their contents |
