[← Text of functions](text.md) · [Z3 pseudocode](../../guides/z3-pseudocode.md) · [Formula functions](../../reference/idc/symbolic.md#formulas-for-solvers)

# Formulas for solvers

Chernobog writes what a function does as a file in SMT-LIB 2, which Z3 and other solvers
read. With it, you can ask questions that the [text](text.md) does not answer: which
input leads to a line, whether a check can be passed, or whether something holds in
every round of a loop.

The formulas belong to one text. They have the names of its variables, and each line of
the text stands as a comment in front of what it means.

## Ask for an input

The window *Z3 Pseudocode* has two entries in its context menu:

| Entry | Writes |
|---|---|
| *Save as formulas for solvers…* | The formulas. A solver only reads them, because they ask nothing |
| *Save with the question how to get to this line…* | The same, and whether there is an input with which execution comes to the selected line |

The function `mixed` of `tests/fixtures/symbolic/obfuscated.c` has a path for two values
of its last parameter. This is the end of the file with the question for it:

```text
; Is there an input with which execution comes to this line?
; return 3 * x - 2 * (x & 1) + 2;
(assert way@3.1)
(check-sat)
; Only after "sat".
(get-value (kind.0 y.0 x.0))
```

Z3 finds one of the two values:

```text
$ z3 mixed.smt2
sat
((kind.0 #x5eadbeef)
 (y.0 #x00000000)
 (x.0 #x00000000))
```

## What an answer means

`unsat` is a proof. No input leads to the line, as long as the assumptions hold that the
first comments of the file list. They are those of the
[text](text.md#proof-and-assumptions).

`sat` is not a proof that an input leads there. The formulas allow more than the
function does:

- A called function can return anything, and can leave anything in memory.
- In a [loop](#loops), the last round can begin with values that no earlier round gives.
- An operation that is only known by its name can have any result. Equal operands give
  equal results.
- The assumptions are comments. A solution can have a pointer into the frame although
  the text assumes that there is none.

The [labels](../../guides/z3-pseudocode.md#labels) of the window are stricter. `proved`
needs an input that the function itself takes to the line.

## Names

`v1.2` is one of the values of the variable `v1`. Each assignment gives the variable
another number, and the formulas behind it use that one. `0` is the value at the start.
Names that SMT-LIB does not allow stand between two `|`.

A *place* is a part of the function without a branch. `N` is its number, `K` counts the
ways that leave it, and `S` counts its statements, all from 0.

| Name | Meaning |
|---|---|
| `a1.0` | A parameter |
| `memory.0` | Memory when the function begins, as an array of bytes |
| `stack.0` | The address of the return address |
| `program.0` | How far the program is from its addresses in the database. It is missing when the program cannot move |
| `reached@N` | Whether execution comes to the place |
| `way@N.K` | Whether it takes this way from there |
| `again@N` | Whether the place is in a later round of its loop |
| `next@N.K.v1` | The value with which `v1` begins another round after this way |
| `target@N.S` | The address of the function that a statement calls |
| `argument@N.S.1` | Its first argument. With the name of a register instead of the number, something that the called function could read there, as `...` in the text says |
| `jump@N.K`, `passed@N.K.1` | The same for a way that goes to another function without returning |
| `out@N.K.rbx` | What a register has after the function, when a caller expects that it is kept |
| `returned@end` | Whether the function returns |
| `result@end`, `memory@end` | The result and the memory then. Several results have numbers: `result@end.1` |
| `t@1` | An expression that is long or used several times |

Truth values are of the sort `Bool`, and all others are bit vectors. Functions such as
`load@32` and `store@32` read and write several bytes, with the lowest one first. Some
results differ from those of SMT-LIB, and have a function for that reason: a division by
0 gives 0 in `divide@32`.

## Loops

Everything in a loop belongs to one round, which is the last one. These are the formulas
for the loop of `digest` in the same file, without the comments between them:

```text
(declare-const again@2 Bool)
(define-fun reached@2 () Bool way@1.0)
(declare-const v1.1 (_ BitVec 32))
(assert (or again@2 (= v1.1 #x811c9dc5)))
(declare-const i.1 (_ BitVec 32))
(assert (or again@2 (= i.1 #x00000000)))
(define-fun t@1 () Bool (bvult i.1 size.0))
(define-fun way@2.0 () Bool (and reached@2 t@1))
(define-fun way@2.1 () Bool (and reached@2 (not t@1)))
```

The first round begins with known values. Nothing is said about `v1.1` and `i.1` in a
later round, apart from bits that always have the same value. What a round does is in
the values for the next one:

```text
(define-fun way@3.0 () Bool reached@3)
(define-fun next@3.0.i () (_ BitVec 32) (bvadd i.1 #x00000001))
```

With both, you can prove a fact about all rounds by induction: it holds in the first
round, and when it holds in one round, it holds in the next. These lines at the end of
the file prove that `i` never gets larger than `size`:

```text
(push)
(assert (not (=> (not again@2) (bvule i.1 size.0))))
(check-sat)
(pop)
(push)
(assert way@3.0)
(assert (bvule i.1 size.0))
(assert (not (bvule next@3.0.i size.0)))
(check-sat)
(pop)
```

Both answers are `unsat`. After that, `(assert (bvule i.1 size.0))` only says what is
proved, and Z3 shows with it that `i` is equal to `size` when the function returns.
Without it, Z3 finds a last round that cannot be.

A loop with several entries has `again@N` at each of them. It is then also true when
execution was at another place of the loop after this one.

## Memory and constants

A variable of the text can hold an older state of memory. In the formulas, every change
makes a new `memory.N`, so an address never needs the order of the statements.

Data that nothing changes, such as a table, is a fact about every state of memory:

```text
; Nothing changes this data of the program.
(define-fun has_constants ((m Memory)) Bool (and
    (= (load@8 m #x00000000002001b4) #x74)
    (= (load@8 m #x00000000002001b5) #x65)
    ...
(assert (has_constants memory.0))
```

Only data whose address is in an expression is there, up to 16,384 bytes. A comment at
the beginning names the data that is left out.

[Values of inputs](text.md#values-of-inputs) that you have chosen are part of the
formulas. The first comments list them.

## Limits

- The formulas use the logic `QF_AUFBV`. A solver needs arrays, bit vectors and
  functions without a definition.
- A large function with many states of memory can take a solver longer than you want to
  wait. The answer is then `unknown`, or does not come.
- The formulas do not count rounds. A question about the third round needs a copy of the
  loop for each round.

## Tests

Random functions are executed next to their formulas. At any moment, each symbol gets
the number that it stands for. Z3 then calculates the definitions, and every value,
every way, every condition for a line and every known fact has to be as in the
execution. That includes functions with loops in loops, loops with several entries, a
frame, calls and tables.

Every operation is tested alone at sizes from 1 to 512 bits, against the same numbers as
the [rules for terms](terms.md). The formulas of four functions are stored next to those
functions. [The fixtures](../../../tests/fixtures/symbolic/README.md) describe them.

| | |
|---|---|
| Formulas | `src/symbolic/print/formulas.cpp` |
| Expressions in SMT-LIB | `src/symbolic/print/solver_text.cpp` |
| Tests | `chernobog.symbolic_explore` with `tests/symbolic_formulas.hpp`, `chernobog.symbolic_solver_text`, `chernobog.symbolic_expected` and `chernobog.symbolic_jobs`, and `tests/ida_symbolic_views.py` in IDA |
