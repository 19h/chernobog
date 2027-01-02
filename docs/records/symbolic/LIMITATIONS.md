[← Formulas of functions](README.md) · [Experiment](FEASIBILITY.md)

# Limitations and what solves them

This is the ledger of the work on formulas that describe a whole function. Each row is a
limitation that the [experiment](FEASIBILITY.md) ran into, or that follows from its method.

A row is **solved** when a test of this repository shows it, and when that test fails without
the solution. Until then it is **open**. The status names the test. "Steps" stands for the
[translation of single instructions](TRANSLATION.md), and "terms" for the
[calculation with them](../../specifications/symbolic/terms.md). "Models" stands for
[whole functions](../../specifications/symbolic/models.md), before they are compared with
recordings and shown. The part that is named is solved, and the rest of the row is open.

| # | Limitation | Solution | Shown by | Status |
|---|---|---|---|---|
| L1 | A value that was the same in every recorded call was taken as a constant | Everything but read-only memory is an input. Only the user can fix a value, and the result says so | `mixed` keeps `bias`. Formulas hold for recordings that were not used | solved: `chernobog.symbolic_samples`, `add_setting`, `chernobog.symbolic_expected` and `chernobog.symbolic_fixed` for values from the user |
| L2 | Inputs that leave the recorded paths were not noticed | Every edge of the code stays unless it is proved impossible. Each path tells whether it was recorded, proved, or is unknown | `mixed` has all three paths | solved: `chernobog.symbolic_samples`, `find_secret` and `check`, `chernobog.symbolic_functions` and `chernobog.symbolic_explore`, and the lines of ten programs in IDA, [LABELS](LABELS.md) |
| L3 | An instruction without a translation ended the analysis, for 72 of 126 functions | Every operation of the microcode has a rule. One without an exact meaning becomes a named operation with its inputs and effects | A test for every operation and kind of operand. No refusal in the corpus | steps: `chernobog.symbolic_rules`, `chernobog.symbolic_helpers`, [TRANSLATION](TRANSLATION.md) |
| L4 | Loops were repeated as often as they ran, up to 64 bytes | Execution is cut at each loop head, and loops stay loops. Facts about them are proved by induction | `digest` in at most 10 lines for every size. Nested loops | models: `chernobog.symbolic_explore`, `chernobog.symbolic_samples` |
| L5 | Calls were always followed | A call is an effect with a target, arguments, a result and changed memory. A small callee can be inserted on request | Functions with calls, recursion, tail calls, and calls that do not return | models: `chernobog.symbolic_explore`, `chernobog.symbolic_samples` |
| L6 | Only x86-64 | Translation from microcode, for x86-64, i386, AArch64, ARM, Thumb and RV64 | The same programs and a corpus for each | open |
| L7 | Values from outside, such as those of `cpuid`, a clock or the system, were assumed | Each execution has a new, named value. Comparisons take the recorded one | `handle_intel` agrees with its recordings | solved: `chernobog.symbolic_samples`, `find_model`, `read_clock` and `find_process`, and the 48 recorded calls of `handle_intel` |
| L8 | An address that depends on an input was fixed to the recorded one | Memory has regions with offsets: the frame, globals, what a pointer refers to. Whether two overlap is proved or stays a condition | Copies with and without overlap, at new addresses | terms: `chernobog.symbolic_memory` |
| L9 | The existing translation to Z3 (`z3_solver.cpp`) forgets all memory when one address is unknown | Versions of memory. A read finds the writes that can reach it | Programs with reads and writes, compared with recorded memory | terms: `chernobog.symbolic_memory`, `chernobog.symbolic_terms` |
| L10 | Expressions stayed long. Somebody had to select what to simplify | Simplification is a part of the analysis. Conditions are solved for their values | `x + y`, `a - b + 5` and `2 * b + 5` without help | solved: `chernobog.symbolic_expected`, `mixed` and `flat`, and `chernobog.symbolic_simplify`. The mistake "nobody looks for shorter terms" |
| L11 | Conditions that always hold were still shown | A question has three answers: proved, refuted, unknown. What is proved disappears | `opaque_x * (opaque_x + 1)` is not shown | models: `chernobog.symbolic_explore`, `chernobog.symbolic_samples` |
| L12 | Only one register with the result was compared | Results, memory, and calls in their order are compared | Every recorded call of the corpus | solved: `chernobog.symbolic_functions`, [MODELS](MODELS.md), [LABELS](LABELS.md) |
| L13 | Some functions took 11.5 seconds, one gave no answer | Every question has a limit. When the time is over, the rest is shown as unknown | Median, 95 % and most time of the corpus | solved: `chernobog.symbolic_explore`, `chernobog.symbolic_jobs`, and `tests/ida_symbolic_views.py` in IDA, [VIEWS](VIEWS.md) |
| L14 | A limit for blocks, paths and depth ended the analysis of the control flow | Structure from dominators, which fits every graph, with `goto` where nothing else does | Random graphs, compared by execution | solved: `chernobog.symbolic_print`, `chernobog.symbolic_explore` |
| L15 | Functions that do not return, or have no input, were refused | Return, tail call, trap and "does not return" are ends like each other | The six functions of the experiment | solved: `chernobog.symbolic_samples`, and the six functions, whose models agree with their recorded calls |
| L16 | Only programs at fixed addresses | Code comes from the database, values from the recording through its mapping of addresses | Programs and libraries at other addresses than in the database | solved: `chernobog.symbolic_functions`, `chernobog.symbolic_translation`, and seven programs and two libraries in IDA, [LABELS](LABELS.md) |
| L17 | Names and types were lost | Names, arguments, types and fields of the database are used | A renamed variable is shown | solved: `chernobog.symbolic_expected`, and `tests/ida_symbolic_names.py` in IDA |
| L18 | A wrong translation of an instruction could stay hidden | Each translated instruction is compared with recorded registers and memory, which come from another implementation. Undefined flags are new values and are not compared | The corpus without a contradiction. Inserted mistakes are found | solved for x86-64: `chernobog.symbolic_translation`, `chernobog.symbolic_rules`, [TRANSLATION](TRANSLATION.md), [PROFILES](PROFILES.md) |
| L19 | Vectors and floating point had no translation | Values of up to 512 bits. Bitwise operations and lanes are exact, others are named | Programs with vectors, and recordings that have them | open |
| L20 | Code that exists only while the program runs is not in the database | x86-64 is translated from the recorded bytes. Otherwise it is shown as unknown | `unpack.c` | open |
| L21 | Virtualized code was not tried | A dispatcher is split by the value that chooses the next code | Protected functions, equal to a specification for every input | open |
| L22 | A recording can lack registers, vectors or memory. x87, MXCSR, ZMM and mask registers are never recorded | A comparison says what it did not check, and why. The formula does not depend on it | The same function with four profiles, and one with x87 | solved: `chernobog.symbolic_profiles`, [PROFILES](PROFILES.md) |
| L23 | Z3 can report a solution that is none after it ran out of memory | A new context with its own limits for each question. Every solution is calculated again. Only "impossible" counts as a proof | A test with too little memory, and one that changes the solutions of Z3 | solved: `chernobog.symbolic_terms` |
| L24 | The experiment had one program | Dynamic, position-independent and optimized programs, other architectures, and recordings that were not used | The corpus | open |
| L25 | The experiment was a separate program with its own solver and emulator | One library in the plugin, with the Z3 and rax that it already has | The list of linked libraries does not change | open |

The translation from microcode brought more of them:

| # | Limitation | Solution | Shown by | Status |
|---|---|---|---|---|
| L26 | Hex-Rays leaves out instructions, for example those for the frame, for the stack protector, and for tables of jumps | They are found by their addresses, and translated from the instruction | The recordings: without it, registers differ | solved for x86: `chernobog.symbolic_rules`, [TRANSLATION](TRANSLATION.md) |
| L27 | Hex-Rays refuses functions with more than 64 KB of code or with a large frame | They are read in parts, and what is still refused from its instructions alone | `limits.c`. Every function of a program, read in both ways | solved for x86: [TRANSLATION](TRANSLATION.md) |
| L28 | To generate microcode can change the database: flags of the function, a name where a part begins | The flags are restored. Parts begin where a name is. The pass for calls, which writes types and names, is not used | The probe compares the database and the pseudocode | solved: `tests/ida_symbolic_code.py` |
| L29 | The microcode does not say everything: which half of a register becomes zero, how many bits of CL count, that XMM0 is a part of YMM0 | Rules of the processor in the translation | Rule tests, and recordings with vectors | solved for x86: `chernobog.symbolic_rules` |
| L30 | Mask registers, and the control words of x87 and SSE, have no place in the microcode. Two equal operations therefore have the same result, also when the rounding mode changed in between | More registers for them, and the rounding mode as an operand | Programs that use them | open |
| L31 | MMX and x87 registers share their bytes in the processor, and not in the microcode. An MMX instruction also changes the top of the x87 stack | One place for both | A program that uses both | open |
| L32 | IDA can end a function too early | The steps end there with a jump to the next address. The reader can go on there | A function with a wrong end | open |
| L33 | An instruction without microcode has a rule only when it is a frequent one | x86-64 is translated by rax, as for code that exists only while it runs | Every function without microcode, with as few unknown results as with it | open |
| L34 | Programs with the highest byte first are refused | Loads and stores that turn the bytes around | A program for such a processor | open |
| L35 | The microcode of some x86 instructions gives another result than the processor, such as the carry of `sbb rdx, -1` | They are translated from the instruction. [A list](../../specifications/symbolic/steps.md#where-the-microcode-is-not-exact) names them | A program with about 1,500 forms of instructions, compared with the processor | solved for x86-64: `chernobog.symbolic_rules`, [TRANSLATION](TRANSLATION.md) |
| L36 | The direction of `movs` and the others for strings was a fixed one | It depends on the direction flag, which is an input of the function | Functions that set the flag in another block | solved: `chernobog.symbolic_rules`, [TRANSLATION](TRANSLATION.md) |
| L37 | AES, SHA and the multiplication of polynomials get a new value for each execution, because the microcode does not have all of their operands | Rules that read the operands from the instruction | Two executions with equal operands have equal results | open |

The models of whole functions brought these:

| # | Limitation | Solution | Shown by | Status |
|---|---|---|---|---|
| L38 | Nothing in the code limits the index of some tables, because the compiler left the check out. The jump can then go anywhere | The targets that IDA lists become an assumption. It is shown, and a recording can refute it | The jumps through tables in real programs, without one that can go anywhere | open |
| L39 | A store with an index, or a call that gets an address of the frame, can change every variable of the frame behind it | Where a variable ends in the database becomes an assumption, also shown | Functions in one loop that keep its number in the frame get their order back | open |
| L40 | Windows writes some pointers into read-only memory when a program starts, such as the one that checks the targets of calls. The database has another value | The places that the header of the program names are no constants | A program with such a pointer | open |
| L41 | A static program, and the loader itself, write into `.data.rel.ro` before it becomes read-only. Its bytes in the database were taken as constants | They are constants only when another program, the loader, fills them before the first instruction runs | `__libc_start_main` of a static program, whose model contradicted its recording | solved: comparison of the corpus |
| L42 | A system call with a number that depends on an input seemed to change nothing, and one that sets the start of FS or GS had no effect | `syscall` is translated from the instruction. It changes memory, RAX, RCX and R11, and sets FS and GS exactly as `arch_prctl` does | Programs that call the system in each way | solved for x86-64: `chernobog.symbolic_rules` |
| L43 | The comparison of single instructions left out system calls, so that L42 stayed hidden | They are compared like other instructions | The mistake "what the kernel changes is not compared" | solved: `chernobog.symbolic_translation` |
| L44 | A program that cannot move compares its own addresses with numbers. The questions took them for unknown ones | The steps say that the program has a fixed place, and the questions use it | `deregister_tm_clones`, `frame_dummy` and `__do_global_dtors_aux` of the corpus have no unknown way | solved: `chernobog.symbolic_terms` |
| L45 | Only some calls of a function that is called very often can be followed, so a way could seem to be missing, and a wrong proof could stay hidden | The addresses of all executed instructions are compared | A way that was recorded and is called impossible is noticed | solved: `chernobog.symbolic_functions` |
| L46 | A model has one thread. What others change in memory meanwhile does not occur in it, such as the second round of a loop that repeats an exchange | Such places become a visible assumption, which a recording can refute | A program with two threads that disturb each other | open |
| L47 | Code that several functions share counts for each of them, also when another one executed it | Only executions inside of the calls of the function count there | Two functions with a common end | open |
| L48 | The database can know fewer arguments than a function has. An address in another register was then lost, and the function seemed to leave the variable there alone | A call finds addresses of the frame in all registers that the architecture has for arguments | `PyLong_FromString`, [MODELS](MODELS.md#assumptions-that-do-not-hold). The mistake "nobody reads argument registers that the database does not know" | solved: `chernobog.symbolic_explore` |
| L49 | Everything after a call is calculated with the registers that the called function should keep for its caller. Nothing says so, and `__libc_start_main` calls a function that changes the start of FS | The text lists the registers on which something depends as an assumption, which a recording can refute | Each assumption that the labels refute is one of those that the text has, also for `__libc_start_main`. Random functions do the same when called functions change all other registers | solved: `chernobog.symbolic_explore`, `chernobog.symbolic_functions`, `tests/ida_symbolic_labels.py` |
| L50 | Numbers of x87 had 16 bytes in memory instead of 10, `fnstenv` stored one byte, and the status word did not change with comparisons, `fninit` and others | These instructions get what the microcode lacks. Where nobody knows a result, it is unknown | 117 forms of x87 instructions, compared as single instructions and as functions, and the mistakes about them | solved: `chernobog.symbolic_rules`, [PROFILES](PROFILES.md) |
| L51 | A function can return a number in ST(0) although the database has another type for its result. The text then does not say so | Chernobog follows the depth of the x87 stack, which tells whether ST(0) has a number at the end | `half` of `x87.c` shows its result without a type from the database | open |
| L52 | Hex-Rays can have an instruction twice, inside of a block and alone in another one that nothing reaches. Recorded executions seemed to contradict the code | An instruction inside of a block counts only there | `_start` of `x87.c`, and functions where a test repeats an instruction | solved: `chernobog.symbolic_functions`, `chernobog.symbolic_profiles` |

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
