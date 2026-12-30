[← MBA](README.md) · [Matching](matching.md) · [Rule functions](../../reference/idc/rules.md)

# Rules

The catalog of algebraic identities: 108 rules with their exact names, what each one
matches and what it writes, and how a rule is certified before it is used. Rules for
conditions and jumps are not part of this catalog. They are in
[Hikari predicates](../hikari/predicates.md).

## Reading the tables

- `x` and `y` are any two operands, also whole expressions. A variable that occurs twice
  must be the same value both times. [Matching](matching.md) says when two operands are.
- `~` is `m_bnot`, `-x` is `m_neg`, `x - y` is `m_sub`. The other operators are `m_add`,
  `m_mul`, `m_and`, `m_or` and `m_xor`. The tree must have exactly these operations.
- The operands of `+`, `*`, `&`, `|` and `^` can be in either order, at every level.
  Those of `-` cannot.
- Numbers are compared at the width of the operand. `-1` and `-2` in a condition mean
  all bits set, and all bits set except the lowest.
- Widths are 1 to 8 bytes. The result keeps the address and the destination of the
  original instruction.
- A **†** marks a rule that never applies. See [below](#rules-that-never-apply).

`chernobog_rule_name(index)` lists the names, and `chernobog_rule_hits(name)` counts the
applications of one rule.

## Addition

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `Add_HackersDelightRule_1` | `x - (~y + 1)` | `x + y` | |
| `Add_HackersDelightRule_2` | `(x \| y) + (x & y)` | `x + y` | |
| `Add_HackersDelightRule_3` | `(x ^ y) + 2 * (x & y)` | `x + y` | |
| `Add_HackersDelightRule_4` | `2 * (x \| y) - (x ^ y)` | `x + y` | |
| `Add_HackersDelightRule_5` | `2 * (x & y) + (x ^ y)` | `x + y` | |
| `Add_CarryFreeOrRule` | `x + (y & ~x)` | `x \| y` | |
| `Add_OrNotCarryRule` | `((y \| ~x) + x) + 1` | `x & y` | |
| `Add_DisjointAndRule` | `(x & y) + (~x & y)` | `y` | |
| `Add_OllvmRule_1` | `(x & y) + (x \| y)` | `x + y` | |
| `Add_OllvmRule_2` | `~(~x + ~y) + 1` | `(x + y) + 2` | |
| `Add_OllvmRule_3` | `-((~x + ~y) + 2)` | `x + y` | |
| `Add_OllvmRule_4` | `(~(~x \| ~y) + ~(x \| ~y)) + 1` | `y + 1` | |
| `Add_SpecialConstantRule_1` | `(x + y) + c * (x & y)` | `x ^ y` | `c` is `-2` |
| `Add_SpecialConstantRule_2` | `(x ^ y) + c * (~x & y)` | `x - y` | `c` is `-2` |
| `Add_FactorRule_1` | `(~x + ~y) + 2` | `-(x + y)` | |
| `Add_FactorRule_2` | `(x ^ ~y) + 2 * (x \| y)` | `(x + y) - 1` | |
| `AddXor_Rule_1` | `(x + y) - (x ^ y)` | `2 * (x & y)` | |
| `AddXor_Rule_2` | `(x + y) - (x \| y)` | `x & y` | |
| `Add_NegRule_1` | `x - (-y)` | `x + y` | |
| `Add_NegRule_2` | `-((-x) - (-y))` | `x - y` | |
| `Add_NegRule_3` | `-((-x) + (-y))` | `x + y` | |
| `Add_ComplexRule_1` | `(~x & y) + (x \| y)` | `x + 2 * (~x & y)` | |

## And

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `And_HackersDelightRule_1` | `(x + y) - (x \| y)` | `x & y` | |
| `And_HackersDelightRule_2` | `(x \| y) - (x ^ y)` | `x & y` | |
| `And_HackersDelightRule_3` | `~(~x \| ~y)` | `x & y` | |
| `And_HackersDelightRule_4` | `(x ^ ~y) & x` | `x & y` | |
| `And_OllvmRule_1` | `(x \| y) & ~(x ^ y)` | `x & y` | |
| `And_OllvmRule_2` | `~(x ^ y) & (x \| y)` | `x & y` | |
| `And_OllvmRule_3` | `((~x \| y) & (x \| ~y)) & (x \| y)` | `x & y` | |
| `And_FactorRule_1` | `x & (x \| y)` | `x` | |
| `And_FactorRule_2` | `(x \| y) & x` | `x` | |
| `AndBnot_FactorRule_1` | `~x & ~y` | `~(x \| y)` | |
| `AndBnot_FactorRule_2` | `x & ~x` | `0` | |
| `AndBnot_FactorRule_3` | `~x & x` | `0` | |
| `AndBnot_FactorRule_4` | `(x ^ y) & ~y` | `x & ~y` | |
| `AndOr_FactorRule_1` | `(x \| y) & (x \| ~y)` | `x` | |
| `AndXor_FactorRule_1` | `(x & y) & (x \| y)` | `x & y` | |
| `And_Rule_1` | `x & x` | `x` | |
| `And_Rule_2` † | `x & 0` | `0` | |
| `And_Rule_3` | `x & c` | `x` | `c` is `-1` |

## Or

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `Or_HackersDelightRule_1` | `(x & y) + (x ^ y)` | `x \| y` | |
| `Or_HackersDelightRule_2` | `(x + y) - (x & y)` | `x \| y` | |
| `Or_MbaRule_1` | `~(~x & ~y)` | `x \| y` | |
| `Or_MbaRule_2` | `(x ^ y) \| (x & y)` | `x \| y` | |
| `Or_MbaRule_3` | `(x & y) \| (x ^ y)` | `x \| y` | |
| `Or_FactorRule_1` | `x \| (x & y)` | `x` | |
| `Or_FactorRule_2` | `(x & y) \| x` | `x` | |
| `Or_FactorRule_3` | `(x \| y) \| (x & y)` | `x \| y` | |
| `Or_OllvmRule_1` | `((~x & y) \| (x & ~y)) \| (x & y)` | `x \| y` | |
| `OrBnot_FactorRule_1` | `~x \| ~y` | `~(x & y)` | |
| `OrBnot_FactorRule_2` | `x \| ~x` | `-1` | |
| `OrBnot_FactorRule_3` | `~x \| x` | `-1` | |
| `Or_Rule_1` | `x \| x` | `x` | |
| `Or_Rule_2` † | `x \| 0` | `x` | |
| `Or_Rule_3` | `x \| c` | `-1` | `c` is `-1` |

## Exclusive or

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `Xor_HackersDelightRule_1` | `(x \| y) - (x & y)` | `x ^ y` | |
| `Xor_HackersDelightRule_2` | `(x \| y) & (~x \| ~y)` | `x ^ y` | |
| `Xor_HackersDelightRule_3` | `(~x & y) \| (x & ~y)` | `x ^ y` | |
| `Xor_HackersDelightRule_4` | `(x + y) - 2 * (x & y)` | `x ^ y` | |
| `Xor_HackersDelightRule_5` | `2 * (x \| y) - (x + y)` | `x ^ y` | |
| `Xor_MbaRule_1` | `(x \| y) & ~(x & y)` | `x ^ y` | |
| `Xor_MbaRule_2` | `~(x & y) & (x \| y)` | `x ^ y` | |
| `Xor_MbaRule_3` | `~(~x \| ~y) \| ~(x \| y)` | `~(x ^ y)` | |
| `Xor_FactorRule_1` | `(x & ~y) \| (~x & y)` | `x ^ y` | |
| `Xor_FactorRule_2` | `~(x \| y) \| (x & y)` | `~(x ^ y)` | |
| `Xor_FactorRule_3` | `(x & y) \| ~(x \| y)` | `~(x ^ y)` | |
| `Xor_OllvmRule_1` | `(~x \| y) & (x \| ~y)` | `~(x ^ y)` | |
| `Xor_OllvmRule_2` | `(x \| ~y) & (~x \| y)` | `~(x ^ y)` | |
| `Xor_OllvmRule_3` | `~(~x & ~y) & ~(x & y)` | `x ^ y` | |
| `Xor_SpecialConstantRule_1` | `(x + y) + c * (x & y)` | `x ^ y` | `c` is `-2` |
| `Xor_SpecialConstantRule_2` | `(x \| y) + c * (x & y)` | `x ^ y` | `c` is `-1` |
| `Xor_Rule_1` | `~x ^ ~y` | `x ^ y` | |
| `Xor_Rule_2` † | `x ^ 0` | `x` | |
| `Xor_Rule_3` | `x ^ x` | `0` | |

## Subtraction

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `Sub_HackersDelightRule_1` | `(x + ~y) + 1` | `x - y` | |
| `Sub_HackersDelightRule_2` | `~(~x + y)` | `x - y` | |
| `Sub_HackersDelightRule_3` | `(x ^ y) - 2 * (~x & y)` | `x - y` | |
| `Sub_HackersDelightRule_4` | `-(2 * (~x & y)) + (x ^ y)` | `x - y` | |
| `Sub1_FactorRule_1` | `~(~x + 1)` | `x - 1` | |
| `Sub1_FactorRule_2` | `x + c` | `x - 1` | `c` is `-1` |
| `Sub_NegRule_1` | `x + (-y)` | `x - y` | |
| `Sub_NegRule_2` | `(-y) + x` | `x - y` | |
| `Sub_SpecialConstantRule_1` | `(x ^ y) + c * (~x & y)` | `x - y` | `c` is `-2` |
| `Sub_Rule_1` † | `x - 0` | `x` | |
| `Sub_Rule_2` | `x - x` | `0` | |
| `Sub_Rule_3` † | `0 - x` | `-x` | |
| `Sub_AddCancelRule` | `(x + y) - y` | `x` | |

## Not, negation, multiplication and constants

| Rule | Matches | Becomes | Condition |
|---|---|---|---|
| `Bnot_HackersDelightRule_1` | `~~x` | `x` | |
| `Bnot_HackersDelightRule_2` | `-x - 1` | `~x` | |
| `Bnot_FactorRule_1` | `~(x - 1)` | `-x` | |
| `Bnot_FactorRule_2` | `~(x + 1)` | `-x - 2` | |
| `BnotXor_Rule_1` | `~x ^ y` | `~(x ^ y)` | |
| `BnotXor_Rule_2` | `x ^ ~y` | `~(x ^ y)` | |
| `Neg_HackersDelightRule_1` | `-(-x)` | `x` | |
| `Neg_HackersDelightRule_2` | `~x + 1` | `-x` | |
| `NegSub_HackersDelightRule_1` | `-(x - y)` | `y - x` | |
| `NegAdd_HackersDelightRule_1` | `-(x + y)` | `-x - y` | |
| `Neg_Rule_1` † | `-0` | `0` | |
| `Mul_Rule_1` † | `x * 0` | `0` | |
| `Mul_Rule_2` † | `x * 1` | `x` | |
| `Mul_Rule_3` † | `x * 2` | `x + x` | |
| `Mul_Rule_4` | `x * c` | `-x` | `c` is `-1` |
| `Mul_FactorRule_1` | `(-x) * y` | `-(x * y)` | |
| `Mul_FactorRule_2` | `(-x) * (-y)` | `x * y` | |
| `Const_AddZero` † | `x + 0` | `x` | |
| `Const_ZeroAdd` † | `0 + x` | `x` | |
| `Const_OrSelf` | `x \| x` | `x` | |
| `Const_AndSelf` | `x & x` | `x` | |

## Rules that never apply

The eleven rules with † are certified and are found by the matcher, but a check of their
constant fails for every input. The matcher compares the number `0`, `1` or `2` itself
and does not hand it on, and the check then looks for the number that was not handed on.
The attempt appears as `constant_constraint` in `chernobog_rule_stats()`.

The effect is small. The [chains](matching.md#chains) cover `x + 0`, `x | 0`, `x ^ 0`
and `x & 0`, and Hex-Rays prints `x * 1` and `x - 0` as `x` by itself.

## Rules that match the same expression

Because operands can be swapped, some rules match the same trees. The first registered
rule wins, so the hits of the other one stay at zero:

- `Add_HackersDelightRule_2` and `Add_OllvmRule_1`
- `Add_HackersDelightRule_3` and `_5`
- `And_OllvmRule_1` and `_2`, `And_FactorRule_1` and `_2`
- `AndBnot_FactorRule_2` and `_3`, `OrBnot_FactorRule_2` and `_3`
- `Or_MbaRule_2` and `_3`, `Or_FactorRule_1` and `_2`
- `Xor_HackersDelightRule_3` and `Xor_FactorRule_1`
- `Xor_MbaRule_1` and `_2`, `Xor_FactorRule_2` and `_3`, `Xor_OllvmRule_1` and `_2`
- `BnotXor_Rule_1` and `_2`, `Sub_NegRule_1` and `_2`

The following pairs are in different source files. Which one is registered first depends
on the build. Both give the same result.

- `Add_SpecialConstantRule_1` and `Xor_SpecialConstantRule_1`
- `Add_SpecialConstantRule_2` and `Sub_SpecialConstantRule_1`
- `AddXor_Rule_2` and `And_HackersDelightRule_1`
- `And_Rule_1` and `Const_AndSelf`, `Or_Rule_1` and `Const_OrSelf`

## Certification

**At start.** When the plugin loads, the solver compares both sides of every rule at 8,
16, 32 and 64 bits. The variables are free, so an accepted rule holds for every value at
these widths. A constant with a condition has its required value in this query. One
query gets 250 ms, and after a timeout again 2 s and 10 s.

A rule that is not proved is not used. A line in the output window that begins with
`[chernobog] rejected MBA rule` names it. `chernobog_rule_stats()` returns the counts as
`rules`, `verified` and `rejected`.

**At each use.** Certification says nothing about the operands of a real instruction, or
about widths of 3, 5, 6 and 7 bytes. Before a rewrite, the solver proves the original
instruction equal to the concrete replacement, with their widths and operand
identities, within 250 ms. [Matching](matching.md) describes what this proof admits.
Without a proof the instruction stays.

Both steps use the solver Z3. They assume that its answer is right and that chernobog's
model of the microcode operations agrees with Hex-Rays.

## Example

```c
(x ^ y) + 2 * (x & y)
```

| Run | Pseudocode |
|---|---|
| `CHERNOBOG_DISABLE=1` | `return 2 * (a2 & a1) + (a2 ^ a1);` |
| Default | `return (unsigned int)(a2 + a1);` |

`chernobog_rule_hits("Add_HackersDelightRule_3")` is 4 after this decompilation:
Hex-Rays offered the expression at four points, and each was proved
(`instance_verified = 4`).

## Source and tests

- Rules: `src/deobf/rules/rules_add.h`, `rules_and.h`, `rules_or.h`, `rules_xor.h`,
  `rules_sub.h`, `rules_misc.h`. The `.cpp` files next to them register the rules
- Certification: `src/deobf/rules/rule_verifier.cpp` (`verify_instance`),
  `src/deobf/rules/rule_registry.cpp` (`initialize`, `find_match`)
- Checks of constants: `src/deobf/rules/pattern_rule.cpp` (`check_const_value`)
- CTest: `chernobog.mba_catalog` requires that all 108 rules are certified. See
  `tests/CATALOG_HARNESS.md`
- Records:
  [certification at run time](../../records/mba/VMP_MBA_RUNTIME_CERTIFICATION.md),
  [bound constants](../../records/mba/VMP_MBA_CONSTRAINT_BINDINGS.md),
  [canonical forms](../../records/mba/VMP_MBA_CANONICALIZATION.md)
