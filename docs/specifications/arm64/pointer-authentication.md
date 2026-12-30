[← Specifications](../README.md) · [Indirect control flow](../hikari/indirect-control.md) · [Calls](../hikari/calls.md)

# Pointer authentication on ARM64

The instructions of `FEAT_PAuth`, as used by arm64e code. chernobog shows them as
functions with a clear name, so that a signed pointer does not look like an ordinary
number. Where the target of an authenticated branch can be proved, the branch becomes a
direct call or jump. chernobog does not calculate signatures and does not know any keys.

## Instructions

### Form

| Instructions | Shown as |
|---|---|
| `PACIA`, `PACIB`, `PACDA`, `PACDB` and the forms with `Z` | `__arm64e_pacia(value, modifier)`, `…pacib`, `…pacda`, `…pacdb` |
| `AUTIA`, `AUTIB`, `AUTDA`, `AUTDB` and the forms with `Z` | `__arm64e_autia(value, modifier)`, `…autib`, `…autda`, `…autdb` |
| `PACIA1716`, `PACIB1716`, `AUTIA1716`, `AUTIB1716` | The same, with `X17` as value and `X16` as modifier |
| `XPACI`, `XPACD` | `__arm64e_xpaci(value)`, `__arm64e_xpacd(value)` |
| `PACGA` | `__arm64e_pacga(value, modifier)` |
| `LDRAA`, `LDRAB` | `__arm64e_load64(__arm64e_autda(base, 0) + offset)`, or `…autdb` |
| `BRAA`, `BRAB`, `BLRAA`, `BLRAB` and the forms with `Z` | A jump or call to `__arm64e_auth_branch_ia(value, modifier)`, or `…ib` |

A form with `Z` has the modifier `0`.

These stay with Hex-Rays: `PACIASP`, `PACIAZ`, `AUTIASP`, `XPACLRI` and the other
instructions that work on the link register, `RETAA`, `RETAB`, and `BTI`. They belong to
the frame of a function and say nothing about its values.

### Admission

A 64-bit ARM database, and an instruction of four bytes with one of the encodings above.
`LDRAA` and `LDRAB` with writeback to the register that they load are not translated,
because the architecture does not define the result.

No option turns this off. `CHERNOBOG_DISABLE=1` does not either.

### Effect

- The functions are not marked as free of side effects, and Hex-Rays does not move other
  memory accesses across them. Authentication can fail, so the operation stays visible.
- They read and write no memory and change no registers. `__arm64e_load64` is the
  exception: it reads.
- An authenticated load authenticates, adds the offset, reads, and then writes the base
  back, if the instruction has writeback. The read stays when its result is not used.
- For a branch, only the target is replaced. The link register, arguments and the return
  value come from Hex-Rays.
- The instruction bytes do not change.

```asm
pacia   x0, x1
ret
```

```c
unsigned __int64 __fastcall sign_only(unsigned __int64 a1, unsigned __int64 a2)
{
  return __arm64e_pacia(a1, a2);
}
```

## Proved targets

### Form

An authenticated pointer whose origin is visible in the same function, or that is read
from a table.

### Admission

The [finite evaluator](../hikari/indirect-control.md) looks through signatures under
these conditions:

| Sequence | Condition |
|---|---|
| Sign, then authenticate | Same key and same modifier |
| Sign, then `XPACI` or `XPACD` | An instruction key with `XPACI`, a data key with `XPACD` |
| Combined branch or load, no signature visible | The value is a known address in the database |

- Signing and use are in one function and at most 256 bytes apart. Between them are no
  calls, jumps, exceptions or unknown system instructions, because these could change a
  key.
- The value before signing is an address in a readable or executable segment, or an
  external symbol. Other numbers are refused, because signing replaces their upper bits.
- `AUT*` or `XPAC*` on a value with unknown signature gives no target. The result of
  `PACGA` never does.

### Effect

The branch gets a direct target. The operation that authenticates stays as a separate
statement in front of it. If nothing else than the authentication guards the target, the
comment in the listing ends with `(authentication retained)`.

After the last optimization, two things are cleaned up in the pseudocode:

- A call of one of these functions is removed if all its arguments are constants and its
  result is not used. `__arm64e_load64` always stays.
- A call through a cast of a known function is shown as an ordinary call.

### Example

```asm
adrl    x8, callee
mov     x17, #0x1234
pacia   x8, x17
blraa   x8, x17
```

With `CHERNOBOG_DISABLE=1`:

```c
return ((__int64 (*)(void))__arm64e_auth_branch_ia(
    __arm64e_pacia((unsigned __int64)callee, 0x1234u), 0x1234u))();
```

By default:

```c
__arm64e_auth_branch_ia(__arm64e_pacia((unsigned __int64)callee, 0x1234u), 0x1234u);
return callee();
```

More cases from the same file:

| Code | `CHERNOBOG_DISABLE=1` | Default |
|---|---|---|
| `blraaz` with a pointer from a read-only table | `((__int64 (*)(void))__arm64e_auth_branch_ia((unsigned __int64)callee, 0))()` | `callee()` |
| `pacia`, then `blrab` (other key) | `((__int64 (*)(void))__arm64e_auth_branch_ib(__arm64e_pacia(…), 0x1234u))()` | The same, because the keys differ |

## Identity functions

A call of a function that returns its argument can be removed; see
[calls](../hikari/calls.md). On arm64e, such a function can protect its return address.
It is still recognized if:

- it has at most 40 bytes and 10 instructions;
- the link register is signed and then authenticated with the same key and modifier,
  signed and then stripped, or signed and returned with the matching `RETAA` or `RETAB`;
- a landing pad accepts calls. `BTI J` does not, and rejects the function.

## Proof and assumptions

- **Proved:** the encoding of each instruction, and that signing and authentication use
  the same key and modifier.
- **Assumed:** the authentication succeeds. The direct call shows where execution
  continues if it does. The statement in front of it reminds you that it can fail.
- **Assumed:** the keys do not change between signing and use, and the tables have the
  contents that are loaded in the database.
- **Not modelled:** signatures, keys, the configuration of the processor, the width of
  an address, and what happens after a failure.

## Limits

- A signed pointer that comes from an argument, a writable variable or another function
  is not resolved.
- A comparison with a signed pointer is not simplified.
- The names begin with `__arm64e_` also for code of other platforms that use the same
  instructions.

## Source and tests

| Part | Place |
|---|---|
| Decoder | `src/common/arm64e.h`: `decode`, `helper` |
| Microcode | `src/ida_analysis/arm64e_hexrays.cpp`: `matches_arm64e_primitive`, `emit_arm64e_primitive` |
| Target proofs | `src/deobf/analysis/finite_targets.cpp`: `stable_key_interval`, `evaluate_finite_targets` |
| Identity functions | `src/deobf/analysis/arch_utils.cpp`: `analyze_identity_function` |
| Cleanup of the pseudocode | `src/deobf/handlers/ctree_helper_elide.cpp`, `src/deobf/handlers/ctree_direct_call.cpp` |

Tests: `chernobog.arm64e` for the decoder. The IDA probe
`tests/ida_arm64e_primitives_probe.py` also checks wrong keys, changed modifiers, a call
between signing and use, and the order of writeback. Its fixture comes from
`tests/build_arm64e_primitives_fixture.py`, which needs the tools of Xcode. It also
needs the module that is built from `tests/ida_arm64e_sdk_bridge.cpp`.

References:

- [LLVM: pointer authentication, AArch64 support](https://llvm.org/docs/PointerAuth.html#aarch64-support)
- [Clang: pointer authentication and the arm64e ABI](https://clang.llvm.org/docs/PointerAuthentication.html)
- [Arm: procedure call standard AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)
- [Arm: specification of `LDRAA` and `LDRAB`](https://documentation-service.arm.com/static/67e40f3398aa3c3b6eea6a85)
