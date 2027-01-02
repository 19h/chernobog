[← Specifications](../README.md) · [IDC function](../../reference/idc/symbolic.md) · [Records](../../records/symbolic/README.md)

# Steps of a function

What every machine instruction of a function does, as steps with one exact meaning each.
The steps are the base for formulas of whole functions. They can be stored as text, executed
with numbers, and compared with recordings, all without IDA.

The translation only reads. The database, the microcode and the pseudocode stay as they
are, except for one note: Hex-Rays marks a function that returns a floating-point value
(`AFL_RETFP`) whenever it generates its microcode, also without Chernobog.

## Form

This is `lea eax, [rdi+rsi]` in the function `add` of `tests/fixtures/trace/pair.c`:

```text
at 2011d0 3
%0 read 64 64
%1 write %0 160
%2 read 64 56
%3 add 64 %2 %0
%4 write %3 160
%5 extract 32 %3 0
%6 write %5 8
%7 zero-extend 64 %5
%8 write %7 8
```

`at` has the address and the size of the instruction. The other lines are its steps. The
first number of a step that has a result is the number of its bits. `%0` is the result of
step 0. A register is a place in one file of bytes: here RSI is at byte 64, RDI at 56, and
RAX at 8. The head of the text lists them.

| Steps | Meaning |
|---|---|
| `number`, `address` | A number, and an address of the database. The program can be somewhere else while it runs |
| `read`, `write` | Of a register |
| `load`, `store` | Of memory, with the lowest byte first |
| `add`, `and`, `shift-left`, `equal`, `choose` and other calculations | Numbers of 1 to 512 bits. A shift is not cut off: a distance of all bits or more leaves nothing but the sign |
| `undefined` | Any number, because the processor does not say which |
| `named` | A calculation of which only the name is known. Equal operands give the same result |
| `outside` | The same, but each execution can give another result, such as that of `cpuid` |
| `call` | A function, the system, or an instruction with an effect that has no model. It names the target, the arguments, the results, and the registers and memory that can change |

A block ends with `go`, `branch`, `table`, `computed` or `stop`. `computed` is a jump to a
calculated address, and the return of a function. Its targets are those that IDA knows.
Execution begins in the first block, and nothing leads back to it.

A target follows `to`. After somebody has [proved](models.md#ways-that-are-impossible) that
execution never goes there, it follows `never`, and `complete` after `computed` says that
there are no other targets.

### Memory that never changes

The text also has the read-only memory that the steps refer to, such as a table of numbers or
the addresses for a `switch`:

| Line | Meaning |
|---|---|
| `constant 4a6bf8 1c0000005c000000` | An address and the bytes from there on |
| `pointer 4b1300 408e21` | At the first address, the program has the second one. While it runs, that is the address where the code is then |

A place counts as read-only in two cases:

- Its segment can be read, and not written.
- It belongs to a section `.data.rel.ro` of an ELF program, in the part that the program
  header `PT_GNU_RELRO` protects. Only the loader writes there, before the program starts.
  This needs a loader: the program names one, or other libraries that it needs. A static
  program fills this part itself, for example with the number that protects its pointers.

The memory goes from the address in the step to the next place with a name, a reference or
code, and has at most 64 KB. For a `switch` that IDA has found, it is the whole table.

## Translation

The source is Hex-Rays microcode at `MMAT_GENERATED`, which has the most detail. The passes of
chernobog do not run for it.

- Each of the 73 micro operations and each kind of operand has a rule. Floating point, and
  helper functions without a model, become `named` or `call`.
- Helper functions such as `__ROL4__`, `_mm_add_epi8` or `_InterlockedExchangeAdd` get
  their exact meaning when there is a model.
- Hex-Rays leaves out instructions that people do not want to see: those that make and
  remove the frame, restore registers before a jump, save registers for variable arguments,
  check the stack protector, or load a table for a jump. On x86, chernobog translates them
  from the instruction itself. An instruction without a rule becomes a `call` that names it.
- Hex-Rays can have an XMM register and the YMM register around it at two places. They are one
  place here.
- 32-bit writes clear the upper half of a register in 64-bit code. VEX instructions clear the
  rest of a vector register. The microcode does not always say so.
- A shift by CL uses 5 or 6 bits of it, and changes no flag when they are zero.
- Instructions for strings, such as `movs`, go up or down as the direction flag says. The
  microcode has one of the two.
- What a call uses and changes comes from the type of the function in the database. Without a
  type, its result is unknown, and the word `more` lists the registers in which it can have
  arguments. A function with any number of arguments has those registers there that come
  behind the known ones.
- A system call can change all memory that it can reach, and on x86-64 also RCX and R11. When
  its number is not known, the number and all registers for arguments are its arguments. On
  Linux, `arch_prctl` sets the start of FS or GS: `choose` tells for which number, request and
  result.

A number of an instruction becomes an `address` when the instruction refers to memory
relative to itself, when the loader can change it, or when the program has a fixed address
and the number is mapped. The word `fixed` in the head of a function says that the program
always runs at the addresses of the database.

### Where the microcode is not exact

For some x86 instructions, the first microcode does not have the exact result of the
processor. Chernobog translates these from the instruction itself. This is what the microcode
of IDA 9.3 shows for them at `MMAT_GENERATED`:

| Instructions | In the microcode |
|---|---|
| `adc`, `sbb` | The second operand and the old carry are added first. The carry of that sum is lost, for example for `sbb rdx, -1` |
| `lock and`, `lock xadd` and others with `lock` | No flags, or those of another value |
| `cmovcc`, `bts`, `btr`, `btc`, `bsf`, `bsr` with 32 bits | It does not tell what becomes of the upper half when nothing is moved or found, or not at all |
| `cdq` | EAX is written, too, which would clear the upper half of RAX |
| `bt`, `bts`, `btr`, `btc` with memory and a register | A load from the address alone, although the bit can be somewhere else |
| `sar` by CL with 8 and 16 bits | The carry of a shift without sign, when the distance is larger than the operand |
| `shld` and `shrd` by CL, `sarx`, `shlx`, `shrx` | The distance is not cut to 5 or 6 bits |
| `mulx` | RCX changes before it is read |
| `andn` | A parity, which the processor leaves undefined |
| `ptest`, `pcmpistri` and the three like it | Not all of the flags |
| `scas` | The flags of the comparison the other way round |
| `pop` to memory, and `popf`, after a `push` | One move that leaves out the stack pointer |
| A jump to the next instruction | No jump |
| `syscall` with a number that the code does not set | An operation without operands, as if nothing changed |
| `syscall` for `arch_prctl` on Linux | A call that does not tell that FS or GS gets another start, with the arguments in other registers than the kernel reads |
| `cmpxchg`, `rcl`, `rcr`, `adcx`, `adox`, `pdep`, `pext`, `xlat`, `blsi`, `blsr`, `blsmsk`, `bzhi` | An operation that only says that something changes |
| x87 with a number of 80 bits in memory | A load or store of 16 bytes instead of 10 |
| `fnstenv`, `fnsave` | A store of one byte. The instructions store 28 and 108 bytes, or 14 and 94 with a prefix |
| `fcom`, `fucomi`, `ftst`, `fcmovcc` and others that compare or move by a condition | Of the status word, at most C0, C2 and C3 change |
| `fninit`, `fnclex`, `fxam`, `fldcw`, `fldenv`, `frstor` | The status word does not change |
| `fincstp`, `fdecstp`, `fxtract`, `fldenv`, `frstor` | No register changes, or only one |

The result of `crc32`, `pdep` and `pext` is `named`. So are the results and flags of
`pcmpistri` and the others for strings in vectors.

### The status word of x87

The steps know the status word after `fninit`, `fnclex`, `fldenv` and `frstor`, and C0, C2
and C3 after a comparison. The rest is unknown after every other x87 instruction. Bits 7 and
15 follow from the exceptions and the control word that is loaded: the processor does not load
them. After `fincstp`, `fdecstp`, `fxtract`, `fldenv` and `frstor`, no register of x87 is
known, because Hex-Rays decides which register is ST(0) without them.

A called function can change all registers of x87 and MMX. Those that the function does not
use itself are not listed.

### Functions that Hex-Rays refuses

Hex-Rays does not generate microcode for a function with more than `MAX_FUNCSIZE` of code,
which is 64 KB unless the user changes it, or with a frame that is too large. Chernobog then
does this:

1. It reads the function in parts of at most 48 KB. A part begins where the database has a
   name already, because Hex-Rays gives one to the place where it starts.
2. A part that is refused becomes two smaller ones, down to one or a few blocks.
3. The rest is translated from the instructions alone. That works on x86, for moves,
   additions, comparisons, jumps, calls and the others with a rule. An instruction without
   one becomes a `call` that names it, and the registers that it changes are unknown
   afterwards.

Other reasons, for example a processor without a decompiler, are an error.

## Proof and assumptions

**Tested:** every operation, kind of operand and x86 rule against plain calculations with
random numbers. The steps of real programs against
[recordings](../../guides/recordings/README.md), one executed instruction after the other:
the registers and memory that the steps calculate must be the recorded ones. The recorder
decodes the instructions with other code than Hex-Rays. A
[generated program](../../development/testing.md#every-kind-of-instruction) executes about
1,600 forms of instructions that real programs seldom use, and its recording was compared with
the processor. The numbers are in two records, one
[for all instructions](../../records/symbolic/TRANSLATION.md) and one
[for x87](../../records/symbolic/PROFILES.md).

**Assumed:** x86 segments other than FS and GS begin at address zero. The code and the
read-only memory do not change while the program runs. A program that makes them writable and
changes them is not described.

## Limits

- x86-64, i386, AArch64, ARM and RV64, with the lowest byte first. Only x86-64 has been
  compared with recordings.
- Mask registers, and the control words of x87 and SSE, have no place in the steps. An
  instruction that uses one gets a `named` result. Two equal operations have the same result,
  also when the rounding mode changed in between.
- On Windows, a `syscall` lacks the arguments that are on the stack.
- MMX and x87 registers are apart, as in Hex-Rays, although they share their bytes in the
  processor. An MMX instruction also changes the status word there, and not in the steps.
- No recording has the registers of x87. What the steps say about them is compared only where
  it gets into other registers or memory.
- When IDA ends a function too early, the steps end there with a jump.

## Source and tests

| | |
|---|---|
| Steps, their text and their execution | `src/symbolic/code/` |
| Translation | `src/symbolic/ida/` |
| Comparison with recordings | `src/symbolic/recordings/translation_check.cpp` |
| Tests | `chernobog.symbolic_code`, `chernobog.symbolic_helpers`, `chernobog.symbolic_rules`, `chernobog.symbolic_translation` |
| Probe | `tests/ida_symbolic_code.py`, then `chernobog_symbolic_check` ([how](../../development/testing.md#steps-of-functions-against-recordings)) |
| Records | [Formulas of functions](../../records/symbolic/README.md) |
