[← Specifications](../README.md) · [MBA](../mba/README.md) · [Deobfuscation options](../../reference/options/deobfuscation.md)

# Hikari

The transformations of Hikari and similar compilers that work on OLLVM ideas: changed
control flow, computed targets, and hidden strings and constants. This page lists the
chapters, how chernobog detects each form, and what each detection flag means. The
passes look at the form of the code. They do not ask which program made it.

## Chapters

| You see | Chapter | Default |
|---|---|---|
| A loop around comparisons of one variable with large numbers | [Flattening](flattening.md), then [dispatcher paths](select-chains.md) | On |
| A loop around a `switch` that decodes its value first | [Recurrent switch](cross-function-dispatch.md) | On |
| Many short AArch64 functions that end in `BR` | [Dispatch between functions](cross-function-dispatch.md) | Off |
| `if ( x * (x + 1) % 2 )`, code that is never reached, blocks cut into pieces | [Opaque predicates](predicates.md) | On, AArch64 instructions off |
| More than a thousand conditional moves, or `too complex function` | [Select chains](select-chains.md) | On |
| `jmp rax`, `BR X9`, `call [table+rcx*8]` | [Indirect branches and calls](indirect-control.md) | On |
| XOR over bytes, characters stored one by one, numbers read from memory | [Strings, constants and globals](data.md) | On, writable memory off |
| Functions that only call another function, arguments from tables, hidden Objective-C calls | [Calls](calls.md) | On |

Expressions such as `(a ^ b) + 2 * (a & b)` belong to [MBA](../mba/README.md). Strings
that only exist at run time belong to [emulation](../emulation/README.md).

"On" means that the pass runs for each function that chernobog deobfuscates: in
automatic mode, or after an action or IDC function asked for it. The defaults and the
names of the switches are in the [options](../../reference/options/deobfuscation.md).
The control-flow passes that are on have no switch of their own. `CHERNOBOG_DISABLE=1`
turns off all passes, with [one exception](cross-function-dispatch.md#limits).

## How detection works

Detection reads the microcode of one function at `MMAT_LOCOPT`, after
[stack aliases](flattening.md#states-behind-a-pointer) were resolved. Each flag has a
test of its own. Most tests search for a shape. They prove nothing and change nothing.

| A flag means | A flag does not mean |
|---|---|
| The function has a place that looks like the form | The function is obfuscated. Ordinary code sets `global_const`, `indirect_br` and `substitution` too |
| The pass for this form will run | The pass will change something. It has stricter conditions |

A missing flag has more weight: at `MMAT_LOCOPT`, the pass of this flag does not run.
Some passes run without a flag, for example dispatcher paths, and some look again at a
later maturity. The order and the flags that control it are in the
[pipeline](../../architecture/pipeline.md).

Three ways to see the flags:

| Call | Result |
|---|---|
| `chernobog_detect(ea)` | The flags, from new microcode. No pass runs. Good for a scan of a whole database |
| `chernobog_analyze(ea)`, `Ctrl+Shift+A` | Decompiles the function and prints the flags |
| The Output window | Each run of the passes prints them |

The function `flattened` of the example in [select chains](select-chains.md) prints:

```text
[chernobog] Obfuscation candidates: 0x21
[chernobog] - Control flow flattening detected
[chernobog] - Instruction substitution/MBA candidate
```

The number is the sum of the bits below. The function is flattened, but it contains no
substituted instructions. The second flag is an example of a wrong candidate.

## The flags

The names are those of `chernobog_detect(ea)`.

| Bit | Name | Set when | Chapter |
|---:|---|---|---|
| `0x1` | `flattened` | At least 4 blocks, and one of three dispatcher shapes. `chernobog_detect_flatten(ea)` gives details | [Flattening](flattening.md) |
| `0x2` | `bogus_cf` | The outcome of a conditional jump is known. This is the test of the pass itself, with the solver | [Predicates](predicates.md) |
| `0x4` | `string_enc` | Static initializers that write encrypted data, or a reference to an encrypted object | [Data](data.md) |
| `0x8` | `const_enc` | An XOR of a number and a global of at most 8 bytes in memory without write permission | [Data](data.md) |
| `0x10` | `indirect_br` | A block ends in a computed jump. Each ordinary jump table sets it | [Indirect control](indirect-control.md) |
| `0x20` | `substitution` | At least one MBA operation with another one as its operand | [MBA](../mba/README.md) |
| `0x40` | `split_blocks` | More than 30% very short blocks that end in `goto`, and a chain of 4 of them | [Predicates](predicates.md) |
| `0x80` | `func_wrapper` | A call to a function that only forwards to another one, by its name or its code | [Calls](calls.md) |
| `0x100` | `identity_call` | A call to a function that returns its argument, directly before an indirect jump or call | [Calls](calls.md) |
| `0x200` | `stack_string` | At least 4 stores of single bytes to neighbouring stack addresses in one block | [Data](data.md) |
| `0x400` | `savedregs` | At least 5 uses of the area of saved registers, and a call through one of them | [Calls](calls.md) |
| `0x800` | `objc_obfusc` | A call of `objc_msgSend`. Each Objective-C call sets it | [Calls](calls.md) |
| `0x1000` | `global_const` | A read of a global that counts as constant | [Data](data.md) |
| `0x2000` | `ptr_indirect` | A global with a name such as `off_…`, `qword_…`, `classRef_…` or `selRef_…`, or in a section for Objective-C references, that points to something known | [Data](data.md) |
| `0x4000` | `mba_complex` | Never | – |
| `0x8000` | `chain_ops` | Never | – |
| `0x10000` | `opaque_jump` | Never | – |
| `0x20000` | `const_obfusc` | Never | – |
| `0x40000` | `indirect_call` | A call through a register or a computed expression, in the first 32768 instructions | [Indirect control](indirect-control.md) |
| `0x80000` | `vm_mba` | `CHERNOBOG_VM=1`, a function name `prog_bb_<number>`, and reads of a bytecode pointer | [MBA](../mba/README.md) |
| `0x100000` | `select_chain` | At least 1024 conditional moves of the exact form | [Select chains](select-chains.md) |

The four flags that are never set are declared in the source, but no code raises them.
The [MBA](../mba/README.md) passes still handle chains of operations and complex
expressions, and the [predicate](predicates.md) passes handle opaque jumps.

## How far to trust the result

| Changes | Rest on |
|---|---|
| Dispatcher paths, recurrent switch, conditions, indirect targets | A proof for the graph and the bytes that Hex-Rays sees at that moment |
| Edges of the pass for [state constants](flattening.md#state-constants) | A proof of the state, and an **unchecked** assumption about the dispatcher. The pseudocode is wrong when the dispatcher tests with `jne` |
| Dispatch between functions | One solution that fits a table and a key. The sequence is matched by shape |
| Strings, constants | The bytes in the database and the permissions of the segments |

Each chapter has its own section on this. What is written to the database, and how to
undo it, is in [proofs and mutation](../../architecture/proofs-and-mutation.md).

## Nothing happened

1. Did the passes run? Look for `Obfuscation candidates` in the Output window. Without
   the line, the function was not requested, or its pseudocode came from the cache. See
   [troubleshooting](../../guides/troubleshooting.md).
2. Is the flag set? If not, compare the function with the condition in the table.
3. If it is, open the chapter. Its admission table has the conditions of the pass, and
   most passes print a reason.

## Source and tests

| Part | Source |
|---|---|
| Flags | `obf_type_t` in `src/deobf/deobf_types.h` |
| Detection, order of the passes | `detect_obfuscations`, `run_deobfuscation_passes` in `src/deobf/deobf_main.cpp` |
| Names of the flags in IDC | `src/plugin/idc_api.cpp` |

- IDA: `tests/ida_idc_smoke.py` calls the detection functions.
  `tests/ida_cff_detector_smoke.py` tests the detection of flattening.
- Unverified: most other flags have no test of their own.
- Records: [samples](../../records/samples/README.md)
