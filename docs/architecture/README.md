[← Documentation home](../../README.md)

# Architecture

How a function gets from bytes to clean pseudocode, and which part of chernobog works
where. Read this page before the [specifications](../specifications/README.md).

| Page | Content |
|---|---|
| [Pipeline](pipeline.md) | Every pass in its order, with its hook and maturity |
| [Proofs and mutation](proofs-and-mutation.md) | What counts as a reason for a change, what is changed, and how to undo it |
| [Source map](source-map.md) | The directories of `src/` |

## Data flow

```text
   bytes in the database
        │
        ▼
 1 native analysis ──────────► cross-references, items, functions, comments
        │                      (after auto-analysis, and while IDA decodes)
        ▼
 2 flowchart ◄──── rax runs ─► observations, optional metadata
        │
        ▼
 3 microcode generation        proved targets, conditions and constants
        │
        ▼
 4 optimizer                   handlers at MMAT_LOCOPT, MMAT_CALLS, MMAT_GLBOPT1 and 2
        │                      ► patches of string data, comments
        ▼
 5 ctree                       constants, switches, calls, strings
        │
        ▼
   pseudocode
```

1. **Native analysis** works on the instructions of x86 before any microcode exists. It
   proves targets of `RET` and indirect jumps, outcomes of branches and stack effects, and
   tells IDA about them. The listing, the graph and Hex-Rays then see the same edges.
2. **rax** runs the function when Hex-Rays begins to decompile it: in automatic mode, or
   when you ask for it. Its results are *observations*. They can show a string or refute a
   claim, but cannot prove one.
3. **Early passes** correct the flowchart and the generated microcode, so that the
   optimizer of Hex-Rays starts from the right control flow.
4. **Handlers** remove obfuscation from the microcode: flattening, opaque predicates,
   indirect calls, substituted expressions, encrypted strings.
5. **Ctree passes** clean up what is only visible in the finished tree.

Steps 1 and 3 always run. Step 4 and most of step 5 run only for functions that you
request, or for all functions in [automatic mode](../reference/options/deobfuscation.md#when-chernobog-runs).

## Handlers

A handler has two parts. `detect` looks for a shape and changes nothing. `run` proves the
conditions of its specification again for each place, and changes only the places where
they hold. A detected shape therefore often stays: the
[limits](../reference/limits.md) or a missing proof prevent the change.

Changes are made in the microcode or the ctree of one decompilation. The next
decompilation starts again from the database. Handlers that also change the database do
this once for each function, and later decompilations find the result there.

## State

Everything that chernobog knows belongs to one open database, and is dropped when the
database is closed.

| State | Lives until |
|---|---|
| Native proofs | The bytes, items or functions they depend on change |
| Evidence of rax | Another function is explored, or the function or its data change |
| Requested and finished functions | `chernobog_clear_function`, `chernobog_clear_all`, or closing |
| Solver transcripts | The function is decompiled again |
| Attached recordings | Detached. Stored outside of the database |

Some things belong to the process: options, the rule catalog and its counters.

In the database, chernobog stores one thing for itself: which cross-references and
comments of native analysis it owns. This is no proof. After the database is opened again,
chernobog removes them and [proves them anew](../specifications/x86/proof-ownership.md).

## Threads

IDA and Hex-Rays are only used from the main thread. rax works on a copy of the image in
one worker, and the main thread waits for it with a dialog that can be cancelled. Loading
of recordings and WARBIRD jobs run in the background, also on copies.
