[← MBA](README.md) · [Synthesis](synthesis.md) · [Finite dispatch](../x86/finite-dispatch.md)

# Address values

Two cases in which an address is part of the arithmetic: an expression that uses the
address of a variable as a number, and an address of data that is computed through
tables.

## Addresses as numbers

### Form

Code can take the address of a local variable as a key: it mixes the address with
constants, and the called function computes the same key from its pointer argument. In
the pseudocode, the address of a stack variable appears inside a bitwise expression.

### Admission

An address is one unknown number for [chains, the catalog](matching.md) and
[synthesis in microcode](synthesis.md#expressions-in-microcode). It has the width of a
pointer. Admitted are addresses of globals, stack variables and locals, at most 64
different ones in one expression.

Two addresses are the same number only when all of this agrees: the object with its
function, offset or index, the type and size of the object, the value number, and the
sizes that the address operand stands for. Otherwise they are unrelated.

Nothing else is assumed:

- not where the stack is, and not that the low bits are zero,
- not that `&a` and `&b` differ, and not by how much, also inside one stack frame.

### Effect

The expression around the address becomes shorter. The address operand itself is kept
as it was, so the pseudocode still names the same variable. Calls, their arguments and
their types do not change, only the value of an argument.

One identity helps in particular, for any constants `c` and `d`:

```text
(x | c) - x + (x & d)  =  (x & (c ^ d)) ^ c
```

If `c ^ d` has all bits set, the right side is `x ^ c`. In other cases the mask stays.

### Example

```c
return (unsigned int)verify_key(                                          // off
                       a1: v2,
                       a2: -81313953
                     * (((((unsigned int)&savedregs - 8) & 0xB315F90B)
                       + (((unsigned int)&savedregs - 8) | 0x4CEA06F4)
                       - ((unsigned int)&savedregs
                        - 8))
                      ^ 0x8D1E609E)
                     + 7)
     + a1;
```

```c
// on
return (unsigned int)verify_key(a1: v2, a2: 81313953 * (((unsigned int)&savedregs - 8) ^ 0x3E0B9995) + 81313960) + a1;
```

With `0xB315F908` instead of `0xB315F90B`, the two constants no longer cover every bit,
and the lowest two bits of the address do not cancel:

```c
a2: -81313953 * (((unsigned int)&savedregs - 8) & 0xFFFFFFFC ^ 0xC1F4666A) + 7
```

The address of this variable is a multiple of 4, so the mask has no effect at run time.
Chernobog does not use that.

If the expression subtracts the address of another variable, as in
`(a & c1) + (a | c2) - b`, the terms do not cancel, and the two addresses remain.

### Proof and assumptions

- **Proved:** equality for every value of the address, for the candidate and for the
  emitted instruction, as for any other [synthesis](synthesis.md#proof).
- **Assumed:** Hex-Rays gives the same address operand to the same object.

### Limits

- Only the microcode part of the synthesis does this. An expression with `&variable` is
  not analyzed in [pseudocode](synthesis.md#expressions-and-calls-in-pseudocode).
- Such expressions can use up the 500 ms that microcode has in Normal. `exhausted` in
  the statistics is then not zero, and *Deep deobfuscation* gives more time.
- All other limits are those of the [synthesis](synthesis.md).

## Encoded addresses of mutable data

### Form

A load whose address is computed through read-only tables, and has the same value for
every input. The data at the address can change, but its place cannot.

```c
*(int *)((char *)&observed_value
         + data_offsets[(unsigned __int8)a1 ^ second[first[(unsigned __int8)a1] ^ 0xAB]]
         - 16)
```

### Admission

- x86-64, and a function of at most 512 blocks.
- The load is an `ldx` with the segment `ds` and a computed address. It is not a
  floating-point instruction, a memory barrier, an assertion or persistent.
- The address has no side effects and at most 256 combinations of input values.
- Every combination gives the same address, and at least one read-only table was used.
  A table in writable memory defeats the proof.
- The target lies completely in one segment that is readable and **writable**. Data that
  cannot change is handled as a [constant](../hikari/data.md).

`FS` and `GS` are not admitted, because their base is not known.

### Effect

The load becomes a direct read of the global variable, with the same width, destination
and properties. It stays a read: the bytes in the database are not used as its value.

This runs before register allocation, on every processed function. It has no option of
its own. After a change, Hex-Rays repeats the allocation.

### Example

| Run | `table_data_read` |
|---|---|
| Off | The expression above, plus `a1` |
| On | `return (unsigned int)(a1 + observed_value);` |

In the same file, `mutable_argument` reads one of its tables from writable memory. It is
the same with and without chernobog.

### Proof and assumptions

- **Proved:** the address, by evaluating the expression for every combination of inputs.
- **Assumed:** a segment without write permission keeps the content that the database
  shows. The next decompilation reads the tables again.

### Limits

One pass over a function visits 4096 instructions, tries 32 loads and starts no new
attempt after 20 ms. When a limit is reached, the remaining loads stay as they are.

## Source and tests

- Addresses in expressions: `src/deobf/handlers/mba_smt_microcode.hpp`
  (`AddressIdentity`), `src/deobf/rules/rule_verifier.cpp`,
  `src/deobf/analysis/mba_smt_algebra.cpp` (`masked_difference_sum`)
- Encoded addresses: `src/deobf/analysis/finite_targets.cpp`
  (`fold_finite_load_addresses`), called from `src/plugin/deobf_plugin.cpp`
- CTest: `chernobog.mba_smt` for the identity at 8 to 64 bits
- Tests with IDA: `tests/test_mba_address_expressions.py`,
  `tests/test_finite_table_arguments.py`
- Probes: `tests/ida_mba_address_expressions_probe.py`,
  `tests/ida_mba_observed_address_probe.py`,
  `tests/ida_finite_table_arguments_probe.py`
- Records: [address-keyed recovery](../../records/mba/ADDRESS_KEYED_RECOVERY.md),
  [address extents](../../records/mba/VMP_MBA_ADDRESS_EXTENTS.md),
  [extents from the SDK](../../records/mba/VMP_MBA_LIVE_ADDRESS.md)
