[← Tests](../../../docs/development/testing.md)

# Programs with functions of known meaning

Small programs for checks of formulas that describe a whole function. The comment above each
function says what it calculates, and the head of each file has the command that builds it.

| Source | Functions |
|---|---|
| `obfuscated.c` | `mixed`: a condition that is always true, a path for one value out of 2^32, one for two values, and a setting in memory. `digest`: a loop over a buffer. `flat`: a flattened `if` |
| `limits.c` | `large`: more code than Hex-Rays accepts. `deep`: a larger frame than it accepts |

[`tests/symbolic_corpus.py`](../../symbolic_corpus.py) builds and records `obfuscated.c`:

```sh
python3 tests/symbolic_corpus.py --rax DIRECTORY --tool chernobog-trace --output DIRECTORY
```

It also lists the functions that the recorded programs called, those of the C library
included. Their number depends on the version of the library.

`pair/` has the [steps](../../../docs/specifications/symbolic/steps.md) of the functions of
[`pair.c`](../trace/pair.c), as `tests/ida_symbolic_code.py` writes them. The program has the
SHA-256 of the recordings `pair-a.rxt`, `pair-b.rxt` and `pair-part.rxt`.
`chernobog.symbolic_translation` compares the steps of each instruction with the first two.
`chernobog.symbolic_functions` follows every recorded call from its start to its end, also
in `pair-part.rxt`, which lacks some of the functions.

`mistakes.json` has small changes of `src/symbolic`, and the tests that have to fail with
them. [`tests/symbolic_mistakes.py`](../../symbolic_mistakes.py) tries each one.
