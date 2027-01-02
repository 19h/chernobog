[← Specifications](../README.md) · [Steps of a function](steps.md) · [Terms](terms.md) · [Models of functions](models.md) · [Formulas for solvers](formulas.md) · [Records](../../records/symbolic/README.md)

# Text of functions

What a function does, as text that is close to C. It is made from a [model](models.md) and has
the same meaning for every input. Each expression has one meaning only, so a program can read
the text and execute it. This part uses neither IDA nor recordings.

## Form

This is all of `flat` in `tests/fixtures/symbolic/obfuscated.c`, compiled without
optimization. The source has a loop around a `switch`, and sums that are hidden behind other
operations:

```text
u32 flat(u32 a, u32 b)
{
    if (b < a) {
        return a - b + 5;
    }
    return 2 * b + 5;
}
```

And this is `digest`, for every `size`:

```text
// Assumed: data does not point into the frame.
u32 digest(u8 *data, u32 size)
{
    u32 v1, i;
    v1 = 0x811c9dc5;
    for (i = 0; i < size; i = i + 1) {
        v1 = 0x1000193 * (v1 ^ data[i]);
    }
    return v1;
}
```

`tests/fixtures/symbolic/obfuscated.txt` has all three functions of this file, and
`tests/fixtures/symbolic/samples/` those of `samples.c` with and without optimization.

### Values

Every value is a number with a fixed count of bits and without a sign. Results that do not fit
lose their highest bits.

| Text | Meaning |
|---|---|
| `bool`, `u8`, `u32`, `u128` | 1, 8, 32 and 128 bits. Every size up to `u512` can occur, such as `u2` |
| `u32(x)` | `x` with 32 bits: the lowest ones, or zeros above it |
| `s64(x)` | `x` with 64 bits, filled with its highest bit |
| `7`, `0x811c9dc5` | A number. It has the size of what is around it |
| `u8[x]` | The byte in memory at the address `x`. Larger values have their lowest byte first |
| `&local_20`, `&stack_8`, `&return_address` | Places in the frame: 0x20 bytes below the address to which the function returns, 8 bytes above it, and that place itself |
| `&m_4010` | The address 0x4010 of the database |

When the operands of an operation have different sizes, the shorter ones get zeros above them.
So `a1 + i` has 64 bits when `a1` has 64 and `i` has 32.

### Names and types

Names, arguments and types come from the database, when the caller of this part gives them.
Without them, parameters are `a1`, `a2` and so on, or have the name of their register, and
addresses are `m_4010` or `f_4010`. Each name stands for one thing: another one with the same
name gets a number, as in `count_2`.

A parameter that the caller leaves on the stack is a place in the frame. Its name stands for
what this place has now, which a store or a called function can change.

| Text | Meaning |
|---|---|
| `setting` | The value at an address with a name, in the size of its type |
| `data[i]`, `*data` | An element behind a pointer |
| `list->count`, `table[i].next` | A field |
| `&list->next`, `&values[j + 1]` | The address of one |
| `u32 *data` | A pointer to numbers of 32 bits. Other variables are numbers only |
| `u64(data) + 3` | A sum counts bytes, never elements. A pointer to something larger than a byte is a number first |

These are other ways to write an address, and say nothing else. A wrong type in the database
makes the text odd, but never wrong: where it does not fit, there is an address such as
`u16[u64(data) + 3]`.

A variable of the decompiler that somebody has named gives its name to the variable that is at
the same place: in the frame, or in the same register and written by the same instruction. One
that gets its values on several ways has an instruction for each of them. When no instruction
is the same, the name is not in the text.

### Operations

They have the order of C. Brackets are also there where few people know that order.

| Text | Meaning |
|---|---|
| `+`, `-`, `*`, `&`, `\|`, `^`, `~`, `<<` | As in C for numbers without a sign |
| `/`, `%`, `<`, `<=`, `>`, `>=`, `>>` | The same |
| `/s`, `%s`, `<s`, `<=s`, `>s`, `>=s`, `>>s` | For numbers with a sign. `>>s` repeats the highest bit |
| `==`, `!=`, `!`, `&&`, `\|\|`, `c ? a : b` | As in C. Only what decides is calculated |
| `join(a, b)` | The bits of `a` above those of `b` |
| `clz(x)`, `ctz(x)`, `popcount(x)` | Zeros at the top, zeros at the bottom, and ones |
| `parity(x)` | Whether the lowest 8 bits have an even number of ones |
| `name<64>(x)` | An operation of which only the name is known. Equal operands give the same result of 64 bits |

A shift by the size of the value or more gives 0, or the highest bit everywhere for `>>s`. A
division by zero has no result.

A number that is much shorter with an operator in front of it is written like that:
`x & ~7`, `n - 8 * j`, `-8 - x`. A number that is only there when a bit is set is a product or
a mask: `3 * x - 2 * (x & 1)`.

### Statements

| Text | Meaning |
|---|---|
| `v1 = x;` | A variable gets a value |
| `v1, v2 = v2, v1;` | All of them at once |
| `u32[x] = y;` | A store |
| `v1 = f(x, y);` | A call. Only results that something uses are there. With several of them, each one is in its own register |
| `v1 = (*x)(y);` | The same with a calculated target |
| `v1 = f(x, y, ...);` | The database does not know how many [arguments](#possible-arguments) there are |
| `f(x, rsi: &local_30);` | The database knows no argument in RSI, but the function finds an [address of the frame](models.md#loops) there. What an earlier call has left in a register is not listed |
| `v1 = sys_getpid();` | A call of the system, with the number that it returns |
| `v1 = __rdtsc();` | What an instruction gets from elsewhere, such as a counter of the processor |
| `older = memory;`, `older.u8[x]` | All of memory as it is now, and a value from there later |
| `return x;` | The way back to the caller |
| `return f(x, ...);` | A jump to another function, with the registers for its arguments. That function returns to the caller |
| `out rbx = x;` | A register that the caller expects unchanged, but is not |
| `stop;` | The function does not go on |
| `if`, `while`, `do`, `for`, `break`, `continue`, `goto` | As in C |
| `// Assumed: ...` | What has to hold for the text, [in words](#proof-and-assumptions) |
| `// Fixed ...: ...` | [Values](#values-of-inputs) that somebody has given to inputs |

A `for` counts the rounds of its loop from 0. Its variable has the same meaning everywhere in
the loop.

A variable can have no value on some ways. Then nothing depends on it there, and it can be any
number.

### Possible arguments

When the database has no type for a function, it can have an argument in every register for
arguments. The text has them in their order, up to the last one that this function has given a
value. `...` stands for the others: they have what the caller or an earlier call has left
there. `add_squares` calls `square(a, b, ...)`, although `square` has one parameter, because
`b` is in the second register at that time. A parameter of this function counts as given.

A parameter with fewer bits than its register is written by its name. This says nothing about
the bits above it. When something uses the whole register, that one has a name of its own.

### Values of inputs

Somebody can give inputs a value, and see what the function does then. Nothing else gives an
input a value: one that was the same in every recorded call is still an input. This is
`mixed` of `tests/fixtures/symbolic/obfuscated.c` with two of them:

```text
// Fixed at the start: kind = 1.
// Fixed all the time: bias = 0.
// Assumed: an address of the program does not point into the frame.
u32 mixed(u32 x, u32 y, u32 kind)
{
    return y ^ x;
}
```

| Comment | Value |
|---|---|
| `// Fixed at the start: ...` | A register, a place on the stack that belongs to the caller, or data of the program has it when the function begins. Afterwards, it can change as always: in a store, a loop, or a called function |
| `// Fixed all the time: ...` | Data of the program has it for as long as the function runs. Nobody checks whether a called function or a store through a pointer changes it |

The comment has the name of a parameter when the value is for the whole parameter. Without a
prototype, nobody knows how large it is. Then the name also stands for a part of its register,
unless the text still uses another part. In all other cases, the comment has the register with
the bytes, as in `rsi[0,4] = 3`, or the place in memory.

A store of the function to an address of the program that can have a byte of such data is a
contradiction. There is no text then, but the address of the instruction. Three more values
are refused: one for the stack pointer, one for data that never changes, and a second one
for the same place.

[Recorded calls](models.md#comparison-with-recorded-calls) with other values do not count
for labels, and nothing is compared with them.

## What is left out

| Left out | Reason |
|---|---|
| Stores to the frame that the function does not load again | Nobody can notice them, unless another function has an address below them. A load through a pointer that can meet the store in any round of a loop keeps it |
| Registers that are saved in the frame, and loaded from there at the end | They are the same for the caller |
| Conditions after which everything is the same | Nothing depends on them. A condition stays when a loop ends with it and nothing limits the number of rounds |
| Results of calls that nothing uses | The call itself stays |
| Variables from which a loop only calculates their own next value | Nothing else uses them |
| Registers of x87 and MMX at the end | No caller expects anything there, except for a number in ST(0). That one is left out, too, when the database has another type for the result |

The numbers of stores and of conditions that are left out are counted.

## From the model to the text

1. **What counts.** Stores that others can see, calls, results, and the conditions that decide
   about them. Everything else is there only when one of these needs it.
2. **Shorter terms.** A search looks for [sums and ranges](#sums-and-ranges) that the rules for
   terms do not find.
3. **Variables.** A term is written where it is used. It becomes a variable when it is used
   several times and is long, when it has another value on each way to a node, or when memory
   has changed since. So the text grows with the number of different terms, and not with the
   number of ways in which they use each other. A choice between ways that execution has made
   already is a variable that gets its value on each way.
   [What was in memory](#values-from-memory) earlier is found in the same way.
4. **Fewer statements.** Conditions that lead to the same place become one. Copies of a variable
   disappear, variables lose bits that nothing uses, and a value that is used once moves to its
   use, when nothing between them changes it.
5. **Structure.** What belongs into an `if` or a loop follows from the order in which execution
   has to pass the nodes. That works for every function. Where neither `break` nor `continue`
   fits, there is a `goto`.

### Values from memory

A load belongs to one state of memory. The text uses the first of these that is possible:

| Written as | When |
|---|---|
| `u64[x]` | Memory still has the value |
| `v1`, or a part of it such as `v1 & 0x800` | The function has loaded it before, alone or as a part of a larger value |
| `v1 = u64[x];` on one way, and `v1 = 0;` on another one | Memory has had the state on only some of the ways, or `x` has a value on only some of them. On the others, nothing depends on the load |
| `v1 = u64[x];` at an earlier place | The function loads from there in any case |
| `older.u64[x]` | Memory has had the state on all ways. This is a copy of it from the place where the state began |
| A choice for each byte, such as `x == y ? z : older.u8[x]` | Nothing else is possible. This happens where `x` has no value on any way, and the state is not there |

Variables can get their value over several places where ways meet, one after the other, and on
the ways into a loop.

A store that a later one covers is no part of a state. A state without it can be one that memory
has never had. Its place is the later store. **Proved** by the order of the rules: a load comes
to such a state only when everything that was stored since is somewhere else. So memory has the
same value at that place, or nothing depends on the load.

### Sums and ranges

The rules for terms make each operation as short as they can. A sum that is spread over several
operations on bits needs a search, and so does a condition whose calculation hides one
comparison. This is `mixed` from the same file, without its first lines:

| Source | Text |
|---|---|
| `((kind ^ 0x5a) - 0x5a + 2 * (~kind & 0x5a)) == 3` | `kind == 0xffffff97` |
| `(x ^ y) + 2 * (x & y)` | `y + x` |
| `(x \| 1) + (x & ~1u) + (x & 1) * 2 + (x \| 0) - (x & 1) + 1 - 1 + (~x & 1)` | `3 * x - 2 * (x & 1) + 2` |

| Search | How it finds a result |
|---|---|
| Sum, quick | Each operation of a value with a fixed number becomes a sum: `x \| 1` is `x + 1 - (x & 1)`. Then the factors of equal parts are added |
| Sum, thorough | The search of Chernobog for [microcode](../mba/README.md), with 8 parts at most, when the quick one finds nothing |
| Range | For a condition about one value: an example for which it holds and one for which it does not, by trying numbers or from Z3. Between both, halves lead to the two places where the condition changes |

A search only guesses. **Proved:** Z3 shows for each result that it is equal for all values of
its parts. Without that proof, or when it is not shorter, the term stays as it is. So does one
for which a limit is reached: 400,000 steps of Z3 for a proof, 400 ms for a thorough search, 200
of these searches for a function, and four in a row without a result. Only the time of a search
depends on the speed of the computer. It can change how long a text is, but not what it means.

## Views

A view is the text with the model behind it, for somebody who waits. It has a limit of 20
seconds if nothing else is asked for. The model gets half of it, and the text the rest. There
is always another quarter of the limit to make the text shorter.

| View | Contents | Comment in front of the text |
|---|---|---|
| `complete` | Everything | None |
| `partial` | The model or the text was [not complete](models.md#when-the-time-is-over) when the time was over | `// Not complete: the time was over. Some of this can be impossible or shorter.` |
| `quick` | There was no model or no text by then. This one is from a quick model, where memory is written as it is, without a search for shorter forms | `// Only a quick look: the time was over. Nobody has checked what is impossible.` |

Every view has the same meaning as the function. A quick one takes as long as it needs, because
there would be nothing to show without it. Work that somebody has cancelled gives no view.

With enough time, each run gives the same view, apart from the searches for shorter sums that
reach their time.

## Labels of lines

[Recordings](models.md#comparison-with-recorded-calls) can tell for each line whether execution
was ever there. They change nothing in the text. A line knows one of these:

| Lines | Part of the model |
|---|---|
| The first line of the function | The start, to which execution comes once for each call, also when the function begins with a loop |
| Statements, `do {`, `while (true) {` and `stop;` | The block that is executed each time when the line is |
| Conditions, `else`, and the first line of other loops | The ways into the lines below it. Each time when execution goes there, it takes exactly one of them |
| A variable that gets a value on a way, `return`, `break`, `continue` and `goto` | The ways on which that happens, in the same sense |
| Brackets, declarations and comments | Nothing. They have no label |

A line with several ways was recorded as often as all of them together, and the first time of one
of them is its first time. Otherwise it has the best [label](models.md#labels) of its ways. The
count is exact when it is so for each way. A loop inside of one instruction, such as `rep movsq`,
has no exact count, because the recording has the instruction once.

In a loop that a `goto` enters behind its first line, the count of this line also has those
entries.

The text leaves out conditions that decide nothing, and loops that change nothing. Execution
also takes the ways in there. A line that other ways lead to has only their label, and what such
a loop calculates has the label of the way out of it.

The labels come in three steps, each better than the one before: from the
[addresses](models.md#recorded-ways) of all executed instructions, from the calls that are
followed, and from the search for [inputs](models.md#inputs-that-take-a-way) for everything that
no recording has. Before the last one, `unknown` only means that nobody has looked. A recording
that does not fit has a problem, and the others are used.

## Where values come from

A variable of the text is no register. It can take the place of several registers, and
one register can have several variables, one after the other. Each line that sets a
variable therefore knows the instructions that have calculated this value, and where it
is after them:

| Value | Place |
|---|---|
| Of an expression, or on a way | The register that the instruction has written, when the instruction is over |
| The result of a call | The register with the result, when the call has returned |
| In the frame | What the instruction stores |
| Of a parameter | Its register, when the function starts |

A variable with fewer bits than the register has the lowest ones. A register is cut to as
many bytes as the variable has. A store is shown as a whole.

There is no place in these cases:

- The instruction writes the register again before it is over. Nobody can see the value
  then.
- Several ways meet between the instruction and the line.
- The store has only a part of the value, or another one has changed a part of it.
- The text has the distance to an address in the frame, while the register has the
  address.
- No instruction writes the value alone, because it is a part of a longer calculation.
- The variable counts the rounds of a loop.

A loop that was [split](models.md) has several copies of an instruction, and all of them
have its address. A recording then has the values of all copies together.

## Proof and assumptions

**Assumed:** the same as for the [model](models.md#assumptions). The text has no assumptions of
its own. Comments in front of it have them in words, one line for each kind:

| Comment | Assumption |
|---|---|
| `// Assumed: data does not point into the frame.` | **outside.** The pointer is named after the place where it comes from: a parameter, `the result of malloc`, `a register after f`, `a pointer from memory`, `an address of the program`, or `a calculated number` |
| `// Assumed: f changes the frame only where it has an address of it.` | **kept**, for a call. For a store through a pointer, it is the same as **outside** |
| `// Assumed: a calculated address in the frame stays there, at 0x401230.` | **inside**, with the blocks for which it was used |
| `// Assumed: called functions keep rbp and rbx.` | **registers**, with all of them that the text needs after a call. The stack pointer is never there, although every text with a call needs it |

A line names six things at most, and the number of the others. Only registers are always listed
in full.

**Tested:** the text is read again and executed next to the function with the same inputs.
Every store that others can see, every call with its target, arguments and the memory that it
finds, every result and the way out are compared. So are possible arguments: those that are not
in the text need to have what the caller or an earlier call has left. Random names and types
are given to half of the texts, and the meaning has to stay the same. That covers the random
functions that test the models, with nested loops, loops with several entries, a frame, pointers
that meet, calls and tables of jumps. A variable that is used without a value gets a random one,
and the results have to be the same. An eighth of the texts has no variables that get a value on
each way, and another one no copies of memory from before a store. So the other forms of a value
from memory are tested, too.

The same runs count how often each line is executed. That has to be as often as the model
executes the block of the line, or takes its ways. What a line gives to a variable has to
be [where the text says](#where-values-come-from): in the register after the instruction,
in the result of the call, or in what was stored. For this, the random functions have
several instructions in each block. Labels are tested with two recordings of a
program whose functions, arguments and counts are known, and in IDA with other programs: the
functions for [recordings](../../reference/idc/recordings.md) count the same calls and
instructions, and the first event of every line has to be in the function.

The structure is tested alone with random graphs. Execution has to pass the same nodes in the
same order. Expressions are tested alone with random terms of all operations.
[The numbers](../../records/symbolic/TEXTS.md) are a record, with the texts of whole programs.
[Another one](../../records/symbolic/VIEWS.md) has the time for views.

Shorter terms are tested with sums that were hidden by known equations. At least nine of ten
have to become as short as before. Random conditions about a value of 8 bits are calculated for
each of its values, and each one that is a range has to become one. Guesses that are wrong for
one value of 2<sup>32</sup> have to fail in the proof.

The texts of 48 functions with a known source are stored. Each new one has to be equal to it,
and a variable with another name changes nothing but this name. Eleven more have values for
some inputs. A thousand random functions get random values for registers, the stack and data.
Every execution with these values has to be the same as that of the model, the text and the
inputs that are found for its ways.

## Limits

- A long expression that is used several times becomes a variable before the conditions behind
  which it is used. The text can therefore load from an address although the function does not
  do that there. The value has no effect then.
- Functions in which many pointers can meet have long conditions about them. Single lines can
  have thousands of characters then.
- Variables that point to something have its type only when they get it from a parameter, a
  field or an address with a type.

## Source and tests

| | |
|---|---|
| Structure | `src/symbolic/print/structure.cpp` |
| What counts, and variables | `src/symbolic/print/outline.cpp` |
| Sums and ranges | `src/symbolic/simplify/` |
| Fewer statements | `src/symbolic/print/tidy.cpp` |
| Text | `src/symbolic/print/writer.cpp`, `src/symbolic/print/expression.cpp` |
| Names and types, and the fields at an address | `src/symbolic/print/names.cpp`, `src/symbolic/print/paths.cpp` |
| Assumptions in words | `src/symbolic/print/assumed.cpp` |
| Lines for an address, for words and for a variable | `src/symbolic/print/find.cpp` |
| What variables are in the program | `src/symbolic/print/variables.cpp` |
| Views | `src/symbolic/print/view.cpp` |
| Views in the background | `src/symbolic/work/view_job.cpp`, and `src/symbolic/ida/views.cpp` in IDA |
| Labels of lines | `src/symbolic/work/label_job.cpp`, `src/symbolic/recordings/results.cpp`, `src/symbolic/recordings/view_labels.cpp` |
| Tests | `chernobog.symbolic_print`, `chernobog.symbolic_simplify`, `chernobog.symbolic_explore`, `chernobog.symbolic_expected`, with the reader in `tests/symbolic_text.hpp`. `chernobog.symbolic_jobs`, `chernobog.symbolic_functions` and `chernobog.symbolic_fixed`, and `tests/ida_symbolic_views.py` and `tests/ida_symbolic_labels.py` in IDA |
