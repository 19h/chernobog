[← Formulas of functions](README.md) · [Experiment](FEASIBILITY.md)

# Limitations and what solves them

This is the ledger of the work on formulas that describe a whole function. Each row is a
limitation that the [experiment](FEASIBILITY.md) ran into, or that follows from its method.

A row is **solved** when a test of this repository shows it, and when that test fails without
the solution. Until then it is **open**. The status names the test.

| # | Limitation | Solution | Shown by | Status |
|---|---|---|---|---|
| L1 | A value that was the same in every recorded call was taken as a constant | Everything but read-only memory is an input. Only the user can fix a value, and the result says so | `mixed` keeps `bias`. Formulas hold for recordings that were not used | open |
| L2 | Inputs that leave the recorded paths were not noticed | Every edge of the code stays unless it is proved impossible. Each path tells whether it was recorded, proved, or is unknown | `mixed` has all three paths | open |
| L3 | An instruction without a translation ended the analysis, for 72 of 126 functions | Every operation of the microcode has a rule. One without an exact meaning becomes a named operation with its inputs and effects | A test for every operation and kind of operand. No refusal in the corpus | open |
| L4 | Loops were repeated as often as they ran, up to 64 bytes | Execution is cut at each loop head, and loops stay loops. Facts about them are proved by induction | `digest` in at most 10 lines for every size. Nested loops | open |
| L5 | Calls were always followed | A call is an effect with a target, arguments, a result and changed memory. A small callee can be inserted on request | Functions with calls, recursion, tail calls, and calls that do not return | open |
| L6 | Only x86-64 | Translation from microcode, for x86-64, i386, AArch64, ARM, Thumb and RV64 | The same programs and a corpus for each | open |
| L7 | Values from outside, such as those of `cpuid`, a clock or the system, were assumed | Each execution has a new, named value. Comparisons take the recorded one | `handle_intel` agrees with its recordings | open |
| L8 | An address that depends on an input was fixed to the recorded one | Memory has regions with offsets: the frame, globals, what a pointer refers to. Whether two overlap is proved or stays a condition | Copies with and without overlap, at new addresses | open |
| L9 | The existing translation to Z3 (`z3_solver.cpp`) forgets all memory when one address is unknown | Versions of memory. A read finds the writes that can reach it | Programs with reads and writes, compared with recorded memory | open |
| L10 | Expressions stayed long. Somebody had to select what to simplify | Simplification is a part of the analysis. Conditions are solved for their values | `x + y`, `a - b + 5` and `2 * b + 5` without help | open |
| L11 | Conditions that always hold were still shown | A question has three answers: proved, refuted, unknown. What is proved disappears | `opaque_x * (opaque_x + 1)` is not shown | open |
| L12 | Only one register with the result was compared | Results, memory, and calls in their order are compared | Every recorded call of the corpus | open |
| L13 | Some functions took 11.5 seconds, one gave no answer | Every question has a limit. When the time is over, the rest is shown as unknown | Median, 95 % and most time of the corpus | open |
| L14 | A limit for blocks, paths and depth ended the analysis of the control flow | Structure from dominators, which fits every graph, with `goto` where nothing else does | Random graphs, compared by execution | open |
| L15 | Functions that do not return, or have no input, were refused | Return, tail call, trap and "does not return" are ends like each other | The six functions of the experiment | open |
| L16 | Only programs at fixed addresses | Code comes from the database, values from the recording through its mapping of addresses | Programs and libraries at other addresses than in the database | open |
| L17 | Names and types were lost | Names, arguments, types and fields of the database are used | A renamed variable is shown | open |
| L18 | A wrong translation of an instruction could stay hidden | Each translated instruction is compared with recorded registers and memory, which come from another implementation. Undefined flags are new values and are not compared | The corpus without a contradiction. Inserted mistakes are found | open |
| L19 | Vectors and floating point had no translation | Values of up to 512 bits. Bitwise operations and lanes are exact, others are named | Programs with vectors, and recordings that have them | open |
| L20 | Code that exists only while the program runs is not in the database | x86-64 is translated from the recorded bytes. Otherwise it is shown as unknown | `unpack.c` | open |
| L21 | Virtualized code was not tried | A dispatcher is split by the value that chooses the next code | Protected functions, equal to a specification for every input | open |
| L22 | A recording can lack registers, vectors or memory. x87, MXCSR, ZMM and mask registers are never recorded | A comparison says what it did not check, and why. The formula does not depend on it | The same function with four profiles, and one with x87 | open |
| L23 | Z3 can report a solution that is none after it ran out of memory | A new context with its own limits for each question. Every solution is calculated again. Only "impossible" counts as a proof | A test with too little memory | open |
| L24 | The experiment had one program | Dynamic, position-independent and optimized programs, other architectures, and recordings that were not used | The corpus | open |
| L25 | The experiment was a separate program with its own solver and emulator | One library in the plugin, with the Z3 and rax that it already has | The list of linked libraries does not change | open |

## Measures

| Measure | Limit | Status |
|---|---|---|
| Functions that `obfuscated` calls and that get a result | 127 of 127 | open |
| Larger programs for x86-64, at least 2,000 functions | No refusal, no contradiction with a recorded call | open |
| At least 300 functions for each other architecture | The same | open |
| Functions without anything unknown | At least 90 % | open |
| Time for one function | Median 0.5 s, 95 % below 5 s, a partial result after 30 s | open |
| Time in which IDA does not respond, without that of Hex-Rays | At most 100 ms | open |
| Inserted mistakes, at least 300 | Each one is found, or shown to change nothing | open |

## What stays impossible

No analysis finds a short form of every loop or decides every condition. A solved row
therefore means: no function is refused, nothing is left out without a mark, no statement
contradicts a recording, and everything that stays open is marked and counted.
