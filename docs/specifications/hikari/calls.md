[← Hikari](README.md) · [Indirect branches and calls](indirect-control.md) · [Strings, constants and globals](data.md)

# Calls

What chernobog changes at a call whose target is known: small forwarding functions,
arguments that hide a constant, and what is left of a resolved call in the pseudocode.
How a target is found is in [indirect branches and calls](indirect-control.md).

All of this runs for functions that chernobog deobfuscates (`CHERNOBOG_AUTO=1`, or an
action or IDC function that asks for it). The function that counts is the caller.

| Form | Code | Effect | Option |
|---|---|---|---|
| [Forwarding functions](#forwarding-functions) | x86-64 | The body replaces the call | `CHERNOBOG_INLINE_FORWARDERS`, on |
| [Constant table arguments](#constant-table-arguments) | Any | The argument becomes a number | – |
| [Unused resolver arguments](#unused-resolver-arguments) | x86-64 | The argument becomes zero | – |
| [Wrappers, Objective-C, frame slots](#comments-at-calls) | Any | A comment, or nothing | – |
| [Resolved calls in the ctree](#clean-up-in-the-ctree) | Any | Simpler pseudocode | – |

No instruction byte changes.

## Forwarding functions

### Form

A function that only passes a call on. These are all the bodies that are accepted:

| Body | Condition on `N` | PE files |
|---|---|---|
| `push rax` / `call` / `pop scratch` / `ret` | – | Not accepted |
| `sub rsp, N` / `call` / `add rsp, N` / `ret` | `N` mod 16 is 8, 8 to 256 | 40 to 256 |
| `push rbp` / `mov rbp, rsp` / `call` / `pop rbp` / `ret` | – | Not accepted |
| `push rbp` / `mov rbp, rsp` / `sub rsp, N` / `call` / `add rsp, N` / `pop rbp` / `ret` | `N` mod 16 is 0, up to 256 | 32 to 256 |

`scratch` is `rcx`, `rsi`, `rdi` or `r8` to `r11`. `pop rax` is refused: it replaces the
return value of the call by the old value of `rax`.

### Admission

- The function has at most 64 bytes, at most 8 instructions, and no tail chunks.
- The call is a near call, direct or through memory. `ret` has no operand.
- The type of the function has no calling convention with registers chosen by the user.
- The caller has at most 4096 blocks. One caller gets at most 128 bodies.

Any other instruction stops it, also `endbr64` at the start. A forwarder that calls
another forwarder is followed. The same call is not expanded twice.

### Effect

The SDK inlines the body while the microcode of the caller is generated. A call through
a pointer stays a read of that pointer. The forwarder itself stays in the database, with
its name and its references.

### Example

```asm
4011d0  push    rax
4011d1  call    forward_target
4011d6  pop     rcx
4011d7  retn
```

`CHERNOBOG_INLINE_FORWARDERS=0`:

```c
  v3 = direct_wrapper(a1, a2: 7);
  v4 = v3 ^ indirect_wrapper(a1, a2: 11);
  v5 = v4 + aligned_wrapper(a1, a2: 13);
  v2 = v5 ^ framed_wrapper(a1, a2: 17);
  return chain_wrapper(a1, a2: 19) + v2;
```

Default:

```c
  v3 = forward_target(a1, a2: 7);
  v4 = v3 ^ target_slot(a1, a2: 11);
  v5 = v4 + forward_target(a1, a2: 13);
  v2 = v5 ^ forward_target(a1, a2: 17);
  return forward_target(a1, a2: 19) + v2;
```

`target_slot` is a variable with a function pointer. A wrapper that adds 1 to the
result, and one that ends in `pop rax`, stay as they are.

### Proof and assumptions

- **Matched exactly:** the decoded instructions of the complete function.
- **Assumed:** the usual calling convention. The scratch register holds nothing that the
  caller needs.

When Hex-Rays inlines a function that IDA marked as an outlined part, chernobog also
keeps the registers that the function saves and restores. See
[finite dispatch](../x86/finite-dispatch.md).

## Constant table arguments

### Form

```text
f(second[first[x] ^ key] ^ x)
```

An argument that reads tables with an unknown index, and has one value for every index.

### Admission

- The argument has one value for all inputs, under the rules for
  [target values](indirect-control.md#target-values), and it reads at least one table.
- The tables are in memory that is readable and not writable.
- The argument contains no call, no barrier, no floating point, and nothing with a side
  effect.

### Effect

The argument becomes the number. The call, its types and its convention stay.

### Example

```c
// CHERNOBOG_DISABLE=1
__int64 __fastcall table_argument(unsigned __int8 a1)
{
  return (unsigned int)consume(a1: a1 ^ (unsigned int)(unsigned __int8)second[(unsigned __int8)first[a1] ^ 0xABLL]) + 1;
}
// deobfuscated
__int64 table_argument()
{
  return (unsigned int)consume(a1: 97) + 1;
}
```

The parameter is gone too, because nothing uses it any more. With `first` in writable
memory, both forms are the same.

### Proof and limits

- **Proved**, by enumeration: the value, for every input.
- **Assumed:** the read-only tables keep the bytes that the database has.
- One pass looks at 4096 instructions and 32 arguments, for at most 20 ms. Functions
  with more than 512 blocks are left alone. Over a limit the argument stays.
- In functions with an indirect transfer, other expressions that read a table are folded
  in the same way and with the same limits.
- An expression that computes the address of writable data is covered by
  [address values](../mba/address-values.md).

## Unused resolver arguments

A resolver that is called many times, with arguments that it never reads. The arguments
only carry the arithmetic that the obfuscator put in front of the call.

### Admission

- One function calls the same resolver at least 8 times.
- The resolver is not a library function and has no type from the user. Hex-Rays can
  guess a type for it, without variable arguments.
- Its first block has 12 to 64 instructions and ends in `jmp register`. The target is
  `A[i] - B[i]`, from two tables with fixed addresses.
- The tables give 4 to 255 targets within 64 KiB of code. Each target is a straight
  block that ends in a return, in a jump through the same tables, or in a jump through a
  table of plain addresses directly in front of them.
- The first argument register is read. In at least 8 calls, and in three quarters of
  them, another argument register is not read before it is overwritten.

### Effect

The argument that is not read becomes zero. It keeps its place, so that the arguments
behind it do not move. The arithmetic in front of the call can then disappear. There is
no comment, only a line in the log that starts with `[resolver_args]`.

### Proof and assumptions

- **Proved:** the register is not read on any path through the blocks above. A call to
  an unknown function counts as a read.
- **Assumed:** the tables keep their bytes. They can be in writable memory. chernobog
  does not check the permissions here.
- **Unverified:** no test covers this form, and it was not run for this chapter.

## Comments at calls

These forms never change the code. They write a comment at the call, and replace a
comment that is there.

| Form | Conditions | Comment |
|---|---|---|
| Wrapper of `objc_msgSend…`, `dlsym` or `dlopen` | At most 128 bytes and 32 instructions, without branches, one direct call and one return at the end | `ObjC: [Class selector]`, `Dynamic lookup via dlsym: name` |
| `objc_msgSend` and its variants | The selector is a string in the database, or a pointer to one | `DEOBF: +[Class selector]`, `DEOBF: -[? selector]`, with `(super)` or `(stret)` |
| Call through a frame slot | At least 5 references to the frame, and the stored pointer can be followed | `DEOBF: Indirect call to name (0x…)`, `DEOBF: ObjC call - [obj selector]` |
| Identity function | `y = identity(p)`, directly followed by an indirect jump or call through `y` | None. Only the log |

The first two read the arguments of the call. They run at `MMAT_LOCOPT`, where Hex-Rays
has normally not collected them yet. Without them there is no comment. In the runs for
this chapter, a call of `objc_msgSend` with a constant selector was found and got no
comment:

```text
[objc_resolve] Found 1 objc_msgSend calls
[objc_resolve] Resolved 0 ObjC method calls
```

The name of the wrapped function must match after `_`, `imp_` and `j_` are removed. The
name `.dlsym` of a PLT entry in an ELF file does not match.

## Clean-up in the ctree

| Before | After | Conditions |
|---|---|---|
| `((type)function)(…)` | `function(…)` | The target is the start of a function or an external symbol. The call keeps the type of the cast. A call through a variable stays |
| `__helper(1, 2);` for pointer authentication | Removed | The statement is only this call, every argument is a constant, and it has no label |
| `switch ( 5 )` | The body of `case 5`, or of `default` | The selector is a number, a cast number, or the address of a variable. The case ends in `break` or is the last one |

The second row removes a check, not its result: the value of the helper was not used.
See [pointer authentication](../arm64/pointer-authentication.md).

These run on the final ctree, after everything else. The microcode does not change. A
`switch` whose case runs into the next one, or without a case for the number and without
a `default`, stays.

## Source and tests

| Part | Source |
|---|---|
| Forwarding functions | `inline_forwarders` in `src/ida_analysis/forwarder_inline.cpp` |
| Saved registers of inlined functions | `preserve_inlined_abi` in `src/ida_analysis/inline_abi.cpp` |
| Table arguments | `fold_finite_call_arguments`, `fold_finite_table_expressions` in `src/deobf/analysis/finite_targets.cpp` |
| Resolver arguments | `src/deobf/handlers/resolver_call_args.cpp` |
| Comments | `hikari_wrapper.cpp`, `objc_resolve.cpp`, `savedregs.cpp`, `identity_call.cpp` in `src/deobf/handlers/` |
| Ctree | `ctree_direct_call.cpp`, `ctree_helper_elide.cpp`, `ctree_switch_fold.cpp` in `src/deobf/handlers/` |

- `tests/test_forwarder_inline.py` with `tests/ida_forwarder_probe.py`: compiles the
  pseudocode of the callers and compares it with the original program.
- `tests/test_finite_table_arguments.py` with
  `tests/ida_finite_table_arguments_probe.py`: the same for table arguments, for all 256
  values of the index.
- CTest: `chernobog.finite_domain` tests the enumeration without IDA.
- Unverified: the comments at calls and the clean-up in the ctree. No test covers them.
- Records: [Table arguments](../../records/samples/TABLE_ARGUMENTS.md),
  [Native forwarders](../../records/native-x86/NATIVE_FORWARDERS.md)
