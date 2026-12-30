[← MBA](README.md) · [Synthesis](synthesis.md)

# CoBRA and Legacy

[Synthesis](synthesis.md) needs a generator that proposes a cheaper expression. There
are two: CoBRA, a library that is built into chernobog and is the default, and Legacy, a
search of chernobog itself. Neither can change anything. A proposal is a guess until the
two proofs of the synthesis have accepted it.

## Selection

| `CHERNOBOG_MBA_BACKEND` | Generator | `diagnostic` in the statistics |
|---|---|---|
| Not set, empty or `auto` | CoBRA | `none` |
| `cobra` | CoBRA | `none` |
| `legacy` | Legacy | `none` |
| Any other text | CoBRA | `invalid_backend` |

A build with `-DCHERNOBOG_WITH_COBRA=OFF` always uses Legacy. There, `cobra` reports
`cobra_unavailable`.

The generator is chosen once for each decompilation. There is no fallback from one to
the other: when CoBRA finds nothing or runs out of time, Legacy does not try the same
expression.

## What both do first

A set of fixed identities runs with either generator. Each use of them is proved.

| Identity | Example |
|---|---|
| Terms that cancel completely, with `~w = -1 - w` | `(z \| ~x) + x + 1 - (x & z)` is `0` |
| Sum of a masked difference | `(x \| c) - x + (x & d)` is `(x & (c ^ d)) ^ c` |
| Complemented sum | `(a \| b) + ~a + 1` is `~a & b` |
| Common factors | `2*x + 2*y` is `2 * (x + y)` |
| Masks that observe nothing | A mask over bits that are already zero |
| Quotient with one or two possible values | A constant, or a comparison |
| Comparison that depends on a few bits | A test of these bits |

## CoBRA

### Input

An expression goes to CoBRA when all of these hold:

- It contains `and`, `or`, `xor` or `bnot` at the width of the result. The width is 8 to
  64 bits in steps of 8.
- It costs at least 2.
- It has at most 512 operations, also after shared parts are written out, and 64 levels.
- It has at most 8 different inputs in Normal and 12 in Deep.
- It reads no memory.
- At least 10 ms are left for it.

| Operation | Passed to CoBRA as |
|---|---|
| Constant, `add`, `mul`, `and`, `or`, `xor`, `bnot`, `neg` | The same operation |
| `sub` | Sum with a negation |
| `shl` by a constant | Multiplication by a power of two |
| `shr` by a constant | Logical shift |
| `xdu` | One input, and a mask that says that the upper bits are zero |
| `xds`, `low`, `high`, `sar`, `udiv`, comparison, shift by a variable | One opaque input. Its operands are simplified on their own |

Arithmetic never moves across an extension or a truncation.

An operand of a bitwise operation can itself be a sum or a product, as in
`(x + y) ^ (2*x*y)`. If the expression has no constant mask, such words become inputs
too. The proposal is then proved for arbitrary words first, and again with the real
ones.

### Output

CoBRA evaluates the expression for inputs of 0 and 1, computes a shorter form, and
compares both on sample values (`spot_check`). Chernobog accepts the form only if CoBRA
calls it simplified and the comparison passed. Every variable in it must be one of the
inputs, and the cost with the real operands must be lower. That comparison is a filter
and not a proof.

### Limits

| | Normal | Deep |
|---|---:|---:|
| Inputs | 8 | 12 |
| Working memory | 64 MiB | 256 MiB |

CoBRA gets at most half of the time of an expression, and at least 5 ms stay for the
proofs. Time, memory and cancellation are checked inside the library. If a limit is
reached, or the library reports an error, the expression stays.

The memory limit counts the containers and expressions of the library. It is not a
limit for the process.

## Legacy

Legacy tries, in this order:

1. A fixed form for selections by a constant mask, such as `(x & m) | (~x & ~m)`.
2. A linear combination of `x`, `y`, `x & y` and so on, over at most four inputs. The
   coefficients come from sample values, and eight more samples reject a wrong one.
3. A bitwise expression from the truth table of at most four inputs, with at most 65536
   attempts.
4. `c0`, `c1*x + c0` or `c1*x + c2*y + c0`. Counterexamples of the solver correct the
   coefficients in up to 8 rounds.
5. Small expressions in order of size, from the operations `add`, `sub`, `mul`, `and`,
   `or`, `xor`, `bnot`, `neg` and some shifts.

One expression gets at most 4096 proposals.

Legacy also has one exception to the time limit. In pseudocode, the body of a small
function can replace its call. If this replacement passed both proofs in time and the
search for a shorter one ran out of time, it is still installed. Every CoBRA proposal
is refused after the time limit.

## Example

`3*(x ^ y) + 6*(x & y) - 2*x - 2*y`:

| Run | Pseudocode |
|---|---|
| `CHERNOBOG_DISABLE=1` | `return 6 * (a2 & a1) + 3 * (a2 ^ a1) - 2 * a1 - 2 * a2;` |
| Default | `return (unsigned int)(a1 + a2);` |
| `CHERNOBOG_MBA_BACKEND=legacy` | `return (unsigned int)(a1 + a2);` |

`chernobog_mba_smt_stats()` for the default run has `calls = 1`, `candidates = 1`,
`proved = 1`, `emitted_proved = 1`, `input_cost = 7` and `output_cost = 2`.

`(x & y)*(x | y) + (x & ~y)*(~x & y)` equals `x * y` and stays as it is with both
generators, also in Deep. CoBRA makes few proposals here and Legacy thousands. With
both, the solver answered `unknown` for the proposals that remained: it did not finish
the proof of a 32-bit product in the time of one query. The counters `candidates` and
`unknown` of `chernobog_mba_smt_stats()` show this case.

## Statistics

The object `algebraic` in `chernobog_mba_smt_stats(ea)`:

| Field | Meaning |
|---|---|
| `backend`, `diagnostic` | As in [selection](#selection) |
| `calls` | Expressions given to CoBRA. The next five fields count their results |
| `candidates`, `unchanged`, `unsupported`, `exhausted`, `failures` | A proposal, nothing shorter, not admitted, limit reached, error |
| `proved`, `emitted_proved`, `applied` | How far the proposals came |
| `input_cost`, `output_cost`, `raw_leaves` | The last expression: costs and number of inputs |
| `last_status` | `0` proposal, `1` unchanged, `2` unsupported, `3` limit, `4` error |
| `last_reason` | `0` none, `1` too little time left, `2` time, `3` cancelled, `4` memory, `5` callback, `6` shape of the expression, `7` variables of the result, `8` not cheaper, `9` error in CoBRA |

With Legacy these counters stay at zero. Use the fields outside `algebraic`.

## Provenance

The library is the public project [CoBRA](https://github.com/trailofbits/CoBRA), in
`vendor/cobra`. `vendor/cobra.provenance.cmake` names the upstream commit, the SHA-256
of five patches in `patches/cobra/`, and the hash of the resulting source tree. Among
other things, the patches add the limits on time and memory and reduce the build to the
core library.

When the build is configured, `cmake/verify_cobra_provenance.py` applies the patches to
the upstream commit in a temporary index and compares the tree. A difference, an extra
file or a modified checkout stops the build. The field `vendor_tree` in the statistics
is the hash that was built in.

## Source and tests

- Selection: `src/deobf/analysis/mba_cobra_config.cpp` (`selected_backend`,
  `backend_diagnostic`)
- Adapter: `src/deobf/analysis/mba_cobra.cpp`, `mba_cobra_budget.cpp` (`reserve_site`),
  `mba_smt_word_view.cpp`
- Identities and Legacy: `src/deobf/analysis/mba_smt_algebra.cpp`,
  `mba_smt_synthesis.cpp`
- Build: `cmake/Cobra.cmake`, `cmake/verify_cobra_provenance.py`
- CTest: `chernobog.mba_cobra_candidates`, `chernobog.mba_cobra_budget`,
  `chernobog.mba_cobra_faults`, `chernobog.mba_cobra_manifest`,
  `chernobog.mba_cobra_provenance`
- Probe with the SDK: `tests/ida_mba_cobra_sdk_probe.py`
- Records: [validation and the 42 fixtures](../../records/mba/MBA_COBRA_VALIDATION.md),
  [receipt](../../records/mba/MBA_COBRA_PROMOTION.json)
