[← MBA records](README.md)

# Address-keyed expression recovery: validation

This record says how the recovery of address-keyed expressions and of encoded data
addresses was checked. The current contract is in
[address values](../../specifications/mba/address-values.md).

The word identity `(x | c) - x + (x & d) = (x & (c ^ d)) ^ c` modulo `2^w` was tested
for 8-, 16-, 32-, and 64-bit words with complete and partial masks under both synthesis
backends.

`tests/test_mba_address_expressions.py` compares the source reference, the native AMD64
fixture, and compiled reconstructed expressions for 256 inputs. The fixture checks
address-derived keys, masked sums, and distinct addresses in one frame. Reconstruction
preserves the frame aliases printed by IDA: two expressions such as `&savedregs - 8` and
an object at `rbp-8` must refer to the same storage. The exported pseudocode and
statistics are retained alongside the reconstruction.

The table-argument fixture (`tests/test_finite_table_arguments.py`) also changes a
mutable target before each input and checks that its recovered read remains a variable
load. Mutable table entries and two stateful input calls remain negative controls.
