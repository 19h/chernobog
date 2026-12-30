[← Specifications](../README.md) · [Hikari](../hikari/README.md) · [MBA options](../../reference/options/deobfuscation.md)

# MBA

Mixed Boolean-arithmetic expressions: sums, products and bitwise operations that hide a
short value. This page lists the engines that shorten them, where each one runs, what it
proves, and how to turn it off.

| Chapter | Contents |
|---|---|
| [Rules](rules.md) | The 108 rules of the catalog, and how a rule is certified |
| [Matching](matching.md) | How an expression is compared with the rules, and why none applied |
| [Synthesis](synthesis.md) | Semantic analysis with a solver, in microcode and in pseudocode |
| [CoBRA](cobra.md) | The generator of candidates, and the Legacy generator |
| [Address values](address-values.md) | Arithmetic on addresses, and encoded addresses of data |

Rules for conditions and jumps are in [Hikari predicates](../hikari/predicates.md).

## Engines

| Engine | Works on | Before it changes anything | Switch |
|---|---|---|---|
| Chains | One tree of `xor`, `and`, `or` or `add` | Solver proof of the two expressions | None of its own |
| Catalog | One instruction and its nested operands | The rule is proved at start. The concrete replacement is proved again | None of its own |
| Affine | One instruction, at most 32 bits | Two solver proofs | `CHERNOBOG_MBA_AFFINE=1`, off by default |
| Synthesis in microcode | One expression, or a function up to 64 blocks | Proof of the candidate, then of the emitted instruction | `CHERNOBOG_MBA_SMT=0` turns it off |
| Synthesis in pseudocode | Expressions, calls, memory reads, loops with a constant course | The same two proofs, on the emitted pseudocode | `CHERNOBOG_MBA_SMT=0` |
| VM family | Functions named `prog_bb_<number>` | Most rewrites match a shape and have **no** proof | `CHERNOBOG_VM=1`, off by default |

CoBRA and Legacy are not engines of their own. They propose candidates to the synthesis,
and `CHERNOBOG_MBA_BACKEND` selects one of them.

Chains, the catalog and affine reconstruction run whenever chernobog processes a
function. Only `CHERNOBOG_DISABLE=1` stops them. A single rule cannot be turned off.

## Order

A function is processed when automatic mode is on, or when it is requested through an
action or an IDC function. See [options](../../reference/options/deobfuscation.md).

| Point | What runs for MBA |
|---|---|
| Microcode generation | Packed-byte and byte-index slices of [synthesis](synthesis.md), on x86-64 |
| Every instruction callback of Hex-Rays | VM family, then chains, affine, catalog |
| `MMAT_LOCOPT` | Chains, affine and catalog on nested expressions, if Hikari substitution is detected. Then synthesis |
| `MMAT_CALLS` | VM family. Synthesis only when the function has a loop, and only to prove constants |
| `MMAT_GLBOPT1` | Synthesis, before constants and deflattening |
| `MMAT_GLBOPT2` | VM family, chains, affine, catalog, synthesis |
| Before register allocation | [Encoded addresses](address-values.md) of mutable data, on x86-64 |
| After decompilation | Loops with a constant course, ordered memory reads, then calls and expressions in pseudocode |

The last row runs for pseudocode windows, for *Deobfuscate* and for the IDC functions
that return text. A plain `decompile()` of a script does not include it.

In one visit, chains come before affine reconstruction and the catalog comes last. The
first rule that matches is the only one that is tried. When its proof fails, nothing
happens at that visit.

## Time

All synthesis of one decompilation shares one budget.

| Profile | Budget | Part for pseudocode |
|---|---:|---:|
| Normal: automatic mode, *Deobfuscate*, `chernobog_deobfuscate*` | 1 s | 500 ms |
| Normal with Legacy, for some functions without branches | 1 s | 750 ms |
| Deep: *Deep deobfuscation*, `chernobog_deep_deobfuscate*` | 30 s | 3 s |

At `MMAT_LOCOPT` the microcode part gets at most 250 ms in Normal and 10 s in Deep. The
rest is for later maturities. A slower machine can therefore show a longer expression
than a faster one. Chains and the catalog have their own limit of 250 ms for one proof
and do not use this budget.

## Example

Expressions from seven functions, as `chernobog_deobfuscate_text()` prints them. The
first column is a run with `CHERNOBOG_DISABLE=1`.

| Off | On | Engine |
|---|---|---|
| `2 * (a2 & a1) + (a2 ^ a1)` | `a2 + a1` | Catalog, `Add_HackersDelightRule_3` |
| `(a2 \| a1) - (a2 & a1)` | `a2 ^ a1` | Catalog |
| `7 * (2 * (a1 & 0x5A5A5A5A) + (a1 ^ 0x5A5A5A5Au) - 1515870810) + 3` | `7 * a1 + 3` | Catalog. Hex-Rays then folds the constants |
| `6 * (a2 & a1) + 3 * (a2 ^ a1) - 2 * a1 - 2 * a2` | `a1 + a2` | Synthesis with CoBRA |
| `2 * (*a2 & *a1) + (*a2 ^ *a1)` | `mba_load1 + mba_load0`, after four reads | Synthesis in pseudocode |
| `opaque_predicate_1(-559038737, -889275714)` | `3uLL` | Synthesis in pseudocode, through the call |
| `(a2 & ~a1) * (~a2 & a1) + (a2 \| a1) * (a2 & a1)` | unchanged | The proof of `a1 * a2` does not finish, also with 30 s |

The fourth line stays as it is with `CHERNOBOG_MBA_SMT=0`. The first three do not need
the solver-based synthesis.

## Choosing

| You want | Set |
|---|---|
| The original expressions | `CHERNOBOG_DISABLE=1` |
| Only the catalog and the chains | `CHERNOBOG_MBA_SMT=0` |
| To see whether an expression needs more time | *Deep deobfuscation (Chernobog)* |
| To compare the generators | `CHERNOBOG_MBA_BACKEND=legacy` |
| A linear form of up to four 32-bit values, without synthesis | `CHERNOBOG_MBA_AFFINE=1` |

## Nothing happened

| Look at | It tells |
|---|---|
| `chernobog_mba_smt_stats(ea)` | `exhausted`: the time ran out. `unknown`: the solver gave no answer. `unsupported`: the expression is outside the model. `regions.events` lists the first 32 attempts |
| `chernobog_rule_stats()` | Which rule came closest at an instruction, and what was different. See [matching](matching.md) |
| `chernobog_rule_hits(name)` | How often a rule was applied |

Frequent reasons:

- The value is wider than 8 bytes, floating point, or its operands are not integers.
- The expression reads memory. Chains and the catalog keep each read, so a rule that
  removes or repeats an operand with a read does not apply.
- A parameter has a `volatile` type. Synthesis in microcode then skips the function.
- The function is long. Synthesis in microcode visits only its first 256 instructions,
  and synthesis in pseudocode at most 128 expressions.
- The replacement is not cheaper. Synthesis installs only a lower cost.
- The parts of the expression are in different blocks, or a register is defined
  elsewhere. Each engine sees only what is in its tree.

## Affine reconstruction

Off by default. It writes an expression as `c1*x1 + … + c4*x4 + c0`.

- The result has at most 4 bytes, and the expression has 8 to 256 operations. A constant
  times a sum or difference needs only 3.
- It contains only `mov`, `add`, `sub`, `mul`, `and`, `or`, `xor`, `bnot`, `neg`, `xdu`,
  `xds`, `low` and `high`, over numbers, registers, locals and stack variables. It reads
  no other memory. `shl`, `shr` and `sar` pass the first proof, but the second one does
  not admit them, so an expression with a shift stays as it is.
- It has one to four different variables, all as wide as the result.
- Each coefficient and the constant is at most `0x1000`, or at least `-0x1000`.
- The result has fewer operations.

The coefficients come from evaluating the expression with one variable set to 1 and the
others to 0. That is only a guess. The solver then proves the equality for all inputs
within 500 ms, and the emitted instruction is proved again.

With `CHERNOBOG_MBA_SMT=0`, the fourth line of the example becomes
`3 * a2 + a1 - 2 * a2`: the pass sees the parts, not the whole expression. The default
synthesis gives `a1 + a2`.

## VM-family MBA

Off by default. `CHERNOBOG_VM=1` is read once, at first use. It is independent of the
[VM region analysis](../vm/README.md).

A function is a candidate when its name is `prog_bb_` and a decimal number, and its
microcode text looks like a handler:

- at least one store that advances an instruction pointer and four different bytecode
  reads, and
- one packed store, one jump to another handler, or a second pointer advance.

The analysis finds these by the printed names of operands, such as `rdi.` and `a1.`. It
is a heuristic.

| Rewrite | Condition | Justification |
|---|---|---|
| Chains | As above | Solver proof |
| Constant that is ORed in and masked away | The constant is in `CHERNOBOG_VM_CARRIER_POOL`, a list of 32-bit numbers | Shape and masks, no solver |
| Nested constants, local identities | Constant operands, equal operands | Shape, no solver |
| `((x + C) & ((y - x) + C)) ^ K` | 32 bits | Solver proof, 100 ms |
| Rest with one variable | At most 4 bytes and 8 operations, `CHERNOBOG_VM_Z3=1` | Solver proof, 75 ms |
| `_mm_unpacklo_epi32` of two words | Recognized helper calls | Shape, no solver |
| 64-bit store of two halves into two stores | A packed store to the accumulator | Shape, no solver |

A constant that `_mm_load_si128` reads is taken from the bytes of the database, also
when the segment is writable. If the program changes it, the result is wrong.

The summary of a handler is written to the log (`[chernobog:vm]`) and to the database,
in the netnode `$ chernobog vm mba`. `CHERNOBOG_VM_DUMP_JSON` also writes a file. No
test in the repository contains such a function, so this engine is unverified.

## Source and tests

- Order and budgets: `src/deobf/deobf_main.cpp` (`run_semantic_mba`,
  `chernobog_t::func`), `src/plugin/deobf_plugin.cpp`
- Chains: `src/deobf/analysis/chain_simplify.cpp`
- Catalog and affine: `src/deobf/handlers/mba_simplify.cpp`
- VM family: `src/deobf/handlers/vm_mba.cpp`
- CTest: `chernobog.core`, `chernobog.mba_catalog`, `chernobog.mba_smt`,
  `chernobog.mba_smt_context`, `chernobog.mba_generated`
- Records: [index](../../records/mba/README.md)
