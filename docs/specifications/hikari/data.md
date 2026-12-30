[← Hikari](README.md) · [Address values](../mba/address-values.md) · [Strings from emulation](../emulation/strings.md)

# Strings, constants and globals

How chernobog reads encrypted strings and constants from the bytes in the database, and
which of the results it writes there. Strings that emulation observed are in
[another chapter](../emulation/strings.md).

All of this runs for functions that chernobog deobfuscates (`CHERNOBOG_AUTO=1`, or an
action or IDC function that asks for it).

| Form | Database | Pseudocode | Rests on |
|---|---|---|---|
| [XOR initializer](#xor-initializers) | **Patches the destination**, comments | Plain text, in the first decompilation only | The source still has its first bytes |
| [Named encrypted object](#named-encrypted-objects) | Comments | – | The name of the object |
| [Stack string](#stack-strings) | Comments | – | The stored characters |
| [Copied literal, AES call, `CFSTR`](#text-in-the-ctree) | Comments | `CFSTR` arguments become text | The arguments of the call |
| [Rotate and XOR loop](#rotate-and-xor-loops) | – | A note behind the line | Proof of the loop |
| [Constants](#constants) | – | The number | The segment is read-only |
| [Writable constants](#writable-constants), opt-in | – | The number | Nothing writes indirectly |
| [Write-only stores](#write-only-stores), opt-in | – | The store is gone | Nothing reads indirectly |
| [Pointers](#pointers) | Comments, **renames** | New names | The current bytes |

Comments of this chapter replace the comment that is at the same address, also one of
yours. Only the `CFSTR` comment keeps it.

## XOR initializers

### Form

```text
destination[i] = source[i] ^ key[i]     ; also NOT, or a plain copy
```

An unrolled sequence, with one key for each byte or word. Hikari writes its strings this
way.

### Admission

- The stores follow each other in one block. Each writes 1 to 8 bytes, all the same
  number. Source and destination both advance by that number.
- The keys are immediates.
- There are at least two stores. At least two of them, and at least half, change the
  value.
- Source and destination do not overlap and are not code. The destination is writable.
- The result is text: UTF-8, or UTF-16 and UTF-32 for stores of 2 and 4 bytes. It has no
  control characters except tab, line feed and carriage return.
- The text ends with zero. Without a stored zero, it needs zero bytes behind the
  destination and two characters, or four changed stores and four characters.

### Effect

- The bytes at the destination are **patched** with the text. The patch mechanism of IDA
  keeps the original bytes.
- The destination and the first store get the comment
  `Recovered static XOR string: "…"`.
- In the microcode, the stores write the text.

The microcode changes only in the first decompilation after a function is enabled. When
you decompile it again, the XOR expressions are back. The patch and the comments stay.
`chernobog_deobfuscate(ea)` and `chernobog_clear_function(ea)` start again.

### Example

```c
// CHERNOBOG_DISABLE=1
  dec = enc ^ 0x35;
  byte_404055 = byte_404029 ^ 0x71;
  byte_404056 = byte_40402A ^ 0x12;
  …
  byte_40405D = byte_404031 ^ 0x68;
// deobfuscated, first decompilation
  strcpy(&dec, "key: open");
```

```text
404054  6b   db 6Bh; Recovered static XOR string: "key: open"
404055  65   db 65h
404056  79   db 79h
…
40405d  00   db 0
```

The program had no value at `404054`. After the patch, the database shows what the
initializer writes there.

### Proof and assumptions

- **Computed:** the text, from the bytes and the immediates.
- **Assumed:** the source has its first bytes when the code runs. It can be in writable
  memory, and chernobog does not look for code that writes to it.

With `CHERNOBOG_WRITABLE_CONST=1`, the source can be folded as a
[constant](#writable-constants) before this pass. The text is then in every
decompilation, but the database gets no patch and no comment.

## Named encrypted objects

An object with the name `EncryptedString`, or `EncryptedString_` and a suffix, that the
function refers to. The keys come from the XOR instructions on its bytes.

- The keys cover the object from its first byte without a gap. Two keys for one byte, or
  a key over 255, stop it.
- The object has at most 1024 bytes. The result is printable ASCII with a final zero.

The object gets the comment `Decrypted: "…"`, and so does the `DecryptSpace…` object
that belongs to it. Nothing is patched. This form is matched by name.

## Stack strings

### Form

Characters that are stored one by one into a local buffer.

### Admission

| Representation | Conditions |
|---|---|
| Microcode | Stores of one byte to rising offsets, in one block. The value is an immediate, or `NOT` or XOR of immediates. At least three printable characters and a zero |
| Ctree | `v[i] = c` in code without branches and loops, from index 0 without a gap, at most 4096 characters. At least three printable characters and a zero |

### Effect

Comments: `Stack string: "…"` and `DEOBF: Stack string "…"` at the first store, and
`Contains string: "…"` for the function when the text has eight characters or more. The
code does not change.

Hex-Rays often joins such stores itself, into `strcpy(v2, "password=4")`. The comment is
then `DEOBF: strcpy reveals "password=4" -> v2`. The added value is the listing:

```text
401217  mov  [rsp+18h+var_18], 70h ; 'p'; DEOBF: strcpy reveals "password=4" -> v2
```

## Text in the ctree

| Form | Conditions | Effect |
|---|---|---|
| `strcpy`, `strncpy`, `strlcpy` with a literal | For `strncpy` the size is larger than the text | Comment `DEOBF: strcpy reveals "…" -> name` |
| `memcpy`, `memmove`, `qmemcpy`, `bcopy` with a literal | The size is the length of the text and its zero | Comment `DEOBF: memcpy reveals "…" -> name` |
| `CCCrypt`, decrypting AES | Key, IV and input at fixed addresses, a key of 16, 24 or 32 bytes, at most 16 MiB of input | Comment with the key. With the text only when the plugin runs on macOS |
| Reference to a `CFString` | The text of its characters is known from the forms above, or is already printable | The reference becomes a literal, with the comment `DEOBF: Decrypted CFSTR = "…"` |

A global destination of a copy gets the comment `Decrypted: "…"`. When two sources give
different text for one address, neither is used.

The function is found by its name. Leading `_`, `imp_` and `j_` are ignored, and the
`_chk` variants count. The name `.strcpy` that IDA gives to a PLT entry of an ELF file
does not match, so the calls there get no comment.

A `CFString` is recognized by its segment, by a name with `cfstr_`, `CFString` or
`stru_`, or by its layout in `__data`.

## Rotate and XOR loops

### Form

```text
plain[i] = cipher[i] ^ (rol32(key, i) + i)
```

### Admission

- x86 or x86-64 code. The function contains only this: at most 64 simple statements, one
  loop with at most 32, and the return.
- The counter starts at 0, advances by 1 and is compared with a constant. The loop
  covers at most 8192 bytes, in units of 1 or 2 bytes.
- The rotation is a `rol` or `ror` instruction with a constant key.
- The source is readable and not writable. The destination is writable.
- The result is UTF-8 or UTF-16 text with a final zero.

### Effect

The line of the store gets a note in the pseudocode. It is not a comment in the
database, and is checked again for every print:

```text
// rot32-xor[8-bit units, key=0x…, units=N]: UTF-8 candidate "…"
```

### Proof and limits

- **Proved:** the expression has this value for every index of the loop, by symbolic
  evaluation.
- The rotation must be the helper `__ROL4__` or `__ROR4__` in the ctree. Since IDA 9.5,
  the decompiler uses names of GCC and Clang builtins for programs that were not built
  with MSVC. A rotation under such a name gives no match. Look at the name in your
  pseudocode when the note is missing.
- There is no example, because no match could be reproduced for this chapter.

## Constants

### Form

A read of a global variable, alone, inside an expression, or as an operand of XOR with
an immediate.

### Admission

- 1 to 8 bytes, loaded, not code.
- The segment is not writable. A segment without permission information counts as not
  writable here.
- The value does not look like a pointer. From 4 bytes on, it must not be an address in
  a segment. For 8 bytes, values in the usual address ranges of Linux and macOS
  processes are left alone too. XOR with an immediate does not have this condition.

### Effect

The microcode gets the number. The database does not change.

### Example

Since IDA 9.4, Hex-Rays reads some constants from read-only memory on x64 by itself. It
leaves those of this example:

```c
// CHERNOBOG_DISABLE=1
  return ((unsigned __int16)half_word ^ 0x4300) + (signed_byte ^ 0x1234u) * a1;
// deobfuscated
  return (unsigned int)(-4663 * a1 + 33);
```

A last pass in the ctree folds `variable ^ number` under the same conditions. It also
removes assignments to local variables that nothing reads, when the right side has no
effect and you have not named or typed the variable.

## Writable constants

`CHERNOBOG_WRITABLE_CONST` extends constants to writable memory. It is off.

| Value | Admits |
|---|---|
| `1` | An aligned scalar of 1, 2, 4 or 8 bytes. The code reads it, no data reference writes to it or takes its address, and it has no loader fixup |
| `2` | Also when its address is taken, and as part of an object of up to 4096 bytes without a write to any part |

```c
// default
  return (writable_key ^ 0x1BADB0FFu) + a1;
// CHERNOBOG_WRITABLE_CONST=1
  return (unsigned int)(a1 + 253);
```

This **assumes** that nothing writes through a pointer, from another module or in the
loader. Value `2` also closes [jump tables](indirect-control.md#closing-the-default).

**Known wrong result with `2`.** A read through a pointer variable can become the bytes
of the variable. `*p`, for a pointer `p` that nothing writes, was folded to `56`. That
is the low byte of the address `0x404038` in `p`, and not the byte that it points to.

## Write-only stores

`CHERNOBOG_DEAD_GLOBAL_STORES=1` removes stores to a global variable that nothing reads.
It is off.

- The variable is an aligned scalar of 1, 2, 4 or 8 bytes in a writable segment that is
  not executable, and has a value in the file. Variables in `.bss` are kept.
- It has a name that IDA made, not one from the user or from symbols, and no fixup.
- Every data reference to it is a write, or an instruction that only computes its
  address.
- The store is a plain move of a finished value. A store that also computes, for example
  `x = 7 * a1`, can stay.

```c
// default
  dword_404020 = a1;
  return (unsigned int)(a1 + 1);
// CHERNOBOG_DEAD_GLOBAL_STORES=1
  return (unsigned int)(a1 + 1);
```

This **assumes** that the database shows every read. A read through a pointer, from
another module or from a debugger is not seen.

## Pointers

A variable named `off_`, `qword_`, `stru_`, `classRef_` or `selRef_` that points to
something with a name of its own.

```text
; CHERNOBOG_DISABLE=1
401294  mov     rax, off_404030
; deobfuscated
401294  mov     rax, ptr_consume; -> consume
```

- The variable gets a comment: `-> name`, `-> … (class …)`, or the text of a `CFString`.
- `off_`, `qword_` and `stru_` are **renamed** to `ptr_`, `classRef_` or `cfstr_` with
  the name of the target.
- It runs in the first decompilation of a function.
- **Assumed:** the bytes in the database are the pointer that the program uses. Writable
  variables are renamed too. `ptr_consume` can point to something else at run time.

## Source and tests

| Part | Source, in `src/deobf/handlers/` |
|---|---|
| XOR initializers, named objects | `string_decrypt.cpp`, with the text checks in `src/common/string_recovery.h` |
| Stack strings | `stack_string.cpp` |
| Text in the ctree | `ctree_string_decrypt.cpp` |
| Rotate and XOR loops | `rotating_string_ctree.cpp`, proof in `src/common/rotating_string_transform.h` |
| Constants, write-only stores | `global_const.cpp`, `const_decrypt.cpp`, `ctree_const_fold.cpp` |
| Pointers | `ptr_resolve.cpp` |

- CTest: `chernobog.core` tests the keys and the text checks
  (`test_hikari_string_recovery`). `chernobog.rotating_strings` tests the proof of the
  loop.
- IDA probe: `tests/ida_string_transform_probe.py` for the rotate and XOR loops.
- Unverified: the `CCCrypt` and `CFSTR` forms, named objects, and the dead assignments
  of the ctree. No test covers them.
- Record: [Rotating strings](../../records/strings/VMP_ROTATING_STRINGS.md)
