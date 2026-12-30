[← MBA](README.md) · [Rules](rules.md) · [Rule functions](../../reference/idc/rules.md)

# Matching

How chains and the catalog look at an instruction: which part of the microcode becomes
an expression tree, when two operands count as the same value, what the proof of a
rewrite admits, and how to find out why no rule applied.

## The expression

The matcher works on one microcode instruction and the instructions nested in its
operands. It does not follow a register to its definition. If Hex-Rays has not yet
combined two instructions, or keeps them apart, a rule that needs both does not match. A
later maturity can bring them together, and each maturity is tried again.

The outermost instruction must be one of the operations below or a `mov`. A value that
is computed inside a store, a jump, a call argument or the address of a load is not
visited.

The visit goes from the innermost operation outwards. An operation is tried when all of
these hold:

- Its opcode is one of `add`, `sub`, `mul`, `udiv`, `sdiv`, `umod`, `smod`, `and`, `or`,
  `xor`, `shl`, `shr`, `sar`, `bnot`, `neg`, `lnot`, `low`, `high`, `xds`, `xdu`,
  `cfadd`, `ofadd` or a `set…`.
- It is not a floating-point instruction, and its result has 1 to 8 bytes.
- On the way to it, no instruction is a memory barrier, an assertion, persistent, or
  excluded by Hex-Rays from combination or propagation.
- The whole instruction is at most 64 levels deep and has fewer than 256 nested
  instructions. Otherwise the complete instruction is left alone.

The tree for the catalog has its own limits: 64 levels, 1024 visited operands, 4096
characters in one name and 65536 in all names. A larger tree, or one with an operand
that is malformed, matches nothing.

## Matching a rule

Rules are found by the opcode of their outermost operation and tried in the order of
registration. The first match is taken.

- Opcode and number of operands must agree at every level. There is no search for equal
  forms: `x + x` does not match a rule with `2 * x`, and `x - 1` does not match one with
  `x + (-1)`.
- For `add`, `mul`, `and`, `or` and `xor` both orders of the operands are tried. When
  the left side of a rule has matched in one order, its other order is not tried again
  if the right side then fails. The [example](#example) shows the effect.
- A variable of a rule matches any operand, also a nested expression.
- A number in a rule matches the same number at the width of the operand. A named
  constant (`c` in the [tables](rules.md)) first matches any number and is checked
  afterwards.
- A rule can have at most eight different variables and constants.

## The same value

A variable that occurs twice in a rule must match the same value twice. The comparison
is strict, because two operands that print alike can be different values.

| Operand | Must agree |
|---|---|
| All | Kind, size, value number, operand properties |
| Register, global, stack variable, local | Location. For stack variables and locals also the function and the offset |
| Number | Value |
| Address of an operand | The operand, and the sizes that the address stands for |
| Helper name, string | Text |
| Nested instruction | Opcode, properties, all operands, destination. For a load also its address in the program |
| Call and every other kind | Never the same |

The value number is the one Hex-Rays assigns. A register that was written between two
uses has two numbers, and the uses are different. The comparison stops after 64 levels
or 512 operands and then answers "different".

## Example

`Sub_HackersDelightRule_3` is `(x ^ y) - 2 * (~x & y)`. Both functions compute
`a1 - a2`, and they differ only in the order of the `xor`:

| | `order_a` | `order_b` |
|---|---|---|
| `CHERNOBOG_DISABLE=1` | `(a2 ^ a1) - 2 * (a2 & (unsigned int)~a1)` | `(a1 ^ a2) - 2 * (a2 & (unsigned int)~a1)` |
| `CHERNOBOG_MBA_SMT=0` | unchanged | `(unsigned int)(a1 - a2)` |
| Hits of the rule | 0 | 1 |
| Default, `chernobog_deobfuscate_text()` | `-(unsigned int)a2 + (unsigned int)a1` | `(unsigned int)(a1 - a2)` |

In `order_a`, the `xor` binds the two variables the wrong way round. The `~x` on the
right side does not agree with that, and `sub` cannot be swapped. The
[synthesis](synthesis.md) does not depend on the order and finds the value.

## Proof of the rewrite

After a match, the solver proves the original instruction equal to the concrete
replacement. This proof is stricter than the matcher:

| Admitted | Not admitted |
|---|---|
| `mov`, `bnot`, `neg`, `xdu`, `xds`, `low`, `high`, `add`, `sub`, `mul`, `and`, `or`, `xor`, `lnot`, `cfadd`, `ofadd`, `set…`, `ldx` | `shl`, `shr`, `sar`, `udiv`, `sdiv`, `umod`, `smod`, calls |
| Numbers, registers, globals, stack variables, locals, addresses of these | Floating point, structures, undefined values |
| Operands whose size fits the operation | Conversions that are not written as an instruction |

An expression with a shift or a division somewhere inside `x` is matched but not
rewritten. The outcome is `instance_unsupported`. Hex-Rays usually writes a left shift
by a constant as `mul`, and that is admitted.

### Memory reads

Each explicit read (`ldx`) in the expression is an unknown value of its own. Two reads
of the same address are not assumed to be equal. After the rewrite, the reads must be
the same as before:

- the same number of reads, in the same order and on the same branch of the operations,
- each with the same selector, address, width and source address.

So a rule that removes, repeats or moves an operand with a read is refused. An
expression with an explicit read is also refused when it has an operand that is a
global, a stack variable or a local. The
[ordered memory reads](synthesis.md#ordered-memory-reads) of the pseudocode pass handle
such expressions in another way.

## Chains

Before the catalog, a tree of only `xor`, only `and`, only `or` or only `add` is
flattened, and terms that cancel are removed.

| Tree | Cancels |
|---|---|
| `xor` | `x ^ x`. `~x` counts as `x ^ -1`. Constants are combined |
| `and` | `x & x` becomes `x`, `x & ~x` becomes `0`, and `0` absorbs everything |
| `or` | `x \| x` becomes `x`, `x \| ~x` becomes `-1`, and `-1` absorbs everything |
| `add` | `x + (-x)`, only with `neg`. A `sub` in the tree is one term |

The instruction changes only when the result is a constant or one remaining operand. For
`xor`, one operand and one constant are also possible when several constants were
combined. If two different operands remain, nothing changes: `x ^ y ^ x ^ z` stays, also
though `y ^ z` is shorter. The solver proves each result as for a rule.

## Why no rule applied

`chernobog_rule_stats()` has the field `matching_diagnostics` with one outcome for every
visited operation.

| Outcome | Meaning |
|---|---|
| `no_ast` | The tree is too large or malformed |
| `no_indexed_pattern` | No rule begins with this opcode |
| `structural_mismatch` | Rules with this opcode exist. None has this shape |
| `constant_constraint` | A rule matched, but a constant has another value |
| `candidate_constraint` | A rule matched and refused the operands. No current rule does |
| `replacement_unavailable` | The replacement could not be built |
| `instance_unsupported` | The proof does not admit an operation or a memory read |
| `instance_disproved` | The two expressions are not equal |
| `instance_unknown` | The proof ran out of time |
| `catalog_applied` | A rule was applied |

The counters are complete. The first 64 different samples also have the place, and the
rule that came closest:

```json
{
  "outcome": "constant_constraint",
  "entry": 4198400,
  "source": 4198400,
  "maturity": 2,
  "block": 1,
  "opcode": 14,
  "width_bytes": 4,
  "indexed_patterns": 6,
  "structural_matches": 2,
  "candidate_rejections": 0,
  "constant_rejections": 2,
  "reason": "constant_check_failed;numeric=c_minus_1:4:0x2;omitted=0",
  "rule": "Mul_Rule_4",
  "count": 15
}
```

This is `imul eax, edi, 2`. Six rules begin with `mul` (opcode 14), and two have the
shape `x * constant`. `Mul_Rule_4` wants `-1`, and the constant is `2` with 4 bytes. The
other one is `Mul_Rule_3`, which [never applies](rules.md#rules-that-never-apply).

For a structural mismatch, `reason` names the first difference in the closest rule:

```text
match_failed;kind=node_required;p=R;c=R;nodes=6;cut=0
```

`p` and `c` are the paths in the pattern and in the expression, as `L` and `R` from the
root. Here the rule wants an operation in the right operand, and the expression has a
simple value there. `e` and `a` are the expected and the actual number, when there is
one, and `cut=1` says that the paths were shortened.

| `kind` | Difference |
|---|---|
| `node_required`, `opcode`, `arity`, `nested_opcode` | Another operation, or none |
| `numeric_required`, `constant_value`, `number_value` | No number, or another one |
| `value_number` | The same place at two different times |
| `operand_kind`, `operand_width`, `operand_properties` | Another kind or size of operand |
| `register_identity`, `global_address`, `stack_offset`, `local_index`, `local_offset`, `frame_owner` | Another place |
| `load_source`, `address_input_size`, `address_output_size` | Another read, or another extent of an address |
| `comparison_budget`, `binding_capacity` | A limit |

`chernobog_rule_reset_stats()` sets the counters to zero. Reset them, decompile one
function, and read them.

## Recorded inputs

`chernobog_rule_inputs()` returns the trees themselves, with up to 64 instructions
before each of them, for a replay outside IDA. It keeps 64 trees. With
`CHERNOBOG_MBA_INPUT_LIMIT=1024` it keeps 1024. No other value has an effect, and the
variable is read once for the process.

The limit applies to this record only. It does not change what is matched. A tree of
more than 512 operands, 64 levels or 8192 bytes of text is stored with a status that
says so.

## Source and tests

- Traversal: `src/deobf/handlers/mba_simplify.cpp` (`try_simplify_instruction`,
  `try_simplify_node`)
- Trees and comparison: `src/deobf/analysis/ast_builder.cpp`,
  `src/deobf/analysis/ast.cpp`, `src/deobf/analysis/pattern_storage.cpp`
- Proof of an instance: `src/deobf/rules/rule_verifier.cpp` (`verify_instance`)
- Chains: `src/deobf/analysis/chain_simplify.cpp`
- Diagnostics: `src/deobf/analysis/mba_diagnostics.cpp`,
  `src/deobf/analysis/match_capture.cpp`
- CTest: `chernobog.core`, `chernobog.mba_catalog`, `chernobog.mba_diagnostics`,
  `chernobog.mba_match_replay`
- Probes: `tests/ida_mba_collision_probe.py`, `tests/ida_mba_address_probe.py`,
  `tests/ida_mba_shapes_probe.py`
- Records: [value identity](../../records/mba/VMP_AST_VALUE_IDENTITY.md),
  [limits of the tree](../../records/mba/VMP_AST_CONSTRUCTION_BOUNDS.md),
  [memory reads](../../records/mba/VMP_MBA_LOAD_EFFECTS.md),
  [diagnostics](../../records/mba/VMP_MBA_MATCHING_DIAGNOSTICS.md),
  [first mismatch](../../records/mba/VMP_MBA_FAILURE_WITNESSES.md),
  [replay](../../records/mba/VMP_MBA_INPUT_REPLAY.md),
  [all MBA records](../../records/mba/README.md)
