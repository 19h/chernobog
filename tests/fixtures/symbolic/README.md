[← Tests](../../../docs/development/testing.md)

# Programs with functions of known meaning

Small programs for checks of formulas that describe a whole function. The comment above each
function says what it calculates, and the head of each file has the command that builds it.

| Source | Functions |
|---|---|
| `obfuscated.c` | `mixed`: a condition that is always true, a path for one value out of 2^32, one for two values, and a setting in memory. `digest`: a loop over a buffer. `flat`: a flattened `if` |

[`tests/symbolic_corpus.py`](../../symbolic_corpus.py) builds and records them:

```sh
python3 tests/symbolic_corpus.py --rax DIRECTORY --tool chernobog-trace --output DIRECTORY
```

It also lists the functions that the recorded programs called, those of the C library
included. Their number depends on the version of the library.
