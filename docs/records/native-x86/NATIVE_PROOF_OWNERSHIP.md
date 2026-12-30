[← Native x86 records](README.md)

# Native proof ownership checkpoint

This is a dated record of the first version of the ownership receipts: eleven IDA runs
with one plugin file. The current contract is in
[proof ownership](../../specifications/x86/proof-ownership.md). The receipts have been
extended since then: this record describes schema version 1, with at most 615 bytes for
a receipt.

It covers part of VMP review requirements 1b and 2b and does not establish completion of
the [full implementation ledger](../VMP_IMPLEMENTATION.md).

## Verified checkpoint

Final plugin SHA-256:
`07e78b299efac8730bae95a770456e73717a4cb34cec5109e7af220566b4c658`.
The [evidence manifest](NATIVE_PROOF_OWNERSHIP_EVIDENCE.json) records source, input,
script, plugin, IDA executable, configuration, structured-report, and redacted-log
hashes. All eleven final IDA runs used this exact plugin artifact, passed their
assertions, retained artifact integrity, and had no detected internal-error diagnostic.

| Final check | Observed result |
|---|---|
| In-session flag ownership | 11 assertions pass, including retention of one user-added copy of an identical comment line |
| In-session stack ownership | 10 assertions pass, including preservation of an independent listener's extra edge created during the plugin callback |
| Reopened Jcc/SETcc/CMOV facts | 16 assertions pass |
| Jcc undo/redo plus reopened value facts | 23 assertions pass; no undo bad-event diagnostic |
| Reopened immutable-pointer transfer | 6 assertions pass |
| Ordinary and explicit-netnode rebases | 21 assertions pass in each process |
| Reopen each rebased checkpoint | 16 assertions pass in each process |
| Native regression fixtures | 33 flag cases and 12 stack cases pass |
| Final CTest suite | 12/12 pass in 8.11 s, including the bounded receipt codec and 12 runner tests |

These are repeated controls across eleven processes, not 185 independent semantic
proofs. No latency or corpus-coverage estimate is inferred from them.

The portable core test covered exact round-trip values, integer byte order, every
truncation of a representative receipt, trailing data, unknown schema, oversized edge
counts, invalid user bits, maximum-size records, oversized comments, and embedded line
terminators/NULs.

## Runs that do not count

The earlier undo run in `build/vmp-ownership-flags-undo-4` is invalid despite its PASS
marker because its log contains IDA's `Bad event detected during undo` diagnostic. In
that version, references or comments were deleted from inside the `ev_ending_undo`
notification. The reviewed build defers recovery, and the final undo run has no such
diagnostic. The smoke runner treats this diagnostic and internal-error diagnostics as
failures independently of PASS markers.

An earlier full CTest run had three Z3 assertion failures; its isolated rerun retained
one failure. The host was then heavily loaded, but the Boolean proof helper did not
expose the failure reason, so timeout attribution remains an inference. The final full
run passed with the original 100 ms / 1,000 ms proof deadlines unchanged. Both failed
logs remain identified in the evidence manifest; they are not counted as successful
verification.

## Reproduction

Reproduction uses the existing smoke runner with local executable and plugin
configuration in `CHERNOBOG_IDAT` and `CHERNOBOG_PLUGIN`:

```sh
python3 tests/run_ida_smoke.py build/vmp-lifecycle-flags tests/ida_native_ownership_smoke.py --ida "$CHERNOBOG_IDAT" --plugin "$CHERNOBOG_PLUGIN" --output-dir build/ownership-write --set CHERNOBOG_TEST_OWNERSHIP_STAGE=write
python3 tests/run_ida_smoke.py build/ownership-write/ownership.i64 tests/ida_native_ownership_smoke.py --ida "$CHERNOBOG_IDAT" --plugin "$CHERNOBOG_PLUGIN" --output-dir build/ownership-read --set CHERNOBOG_TEST_OWNERSHIP_STAGE=read --allow-database
```

Use stages `rebase`, `rebase_nodes`, and `undo` with the saved checkpoint in separate
output directories. The rebase stages save `ownership_rebased.i64`; open those
checkpoints with stages `read_rebased` and `read_moved_nodes`. For the stack probe, use
the stack fixture, the stack script, and its `stack_ownership.i64` checkpoint. Build the
fixture executables from the assembly sources using the commands in
[VMP_NATIVE.md](../../../tests/VMP_NATIVE.md). Output directories must be new or empty;
the runner retains input, script, plugin, executable, and configuration hashes with each
result.

## Assumptions and remaining scope

| ID | Assumption and dependent result | Stress test / falsification probe |
|---|---|---|
| P1 | The active IDA kernel preserves receipt records with the corresponding database snapshot. Save/reopen and undo ownership depend on this. | Separate-process reload, undo/redo, malformed/truncated codec controls, and final log audit. Power-loss recovery and arbitrary database corruption are not established. |
| P2 | User-edge reassertions occur while the ownership callback is active. Ownership transfer depends on observing the event. | Reassert an owned edge before saving, reopen, invalidate its proof, and require the user edge to survive. Reassertions while the plugin is absent cannot be attributed from identical edge bytes alone. |
| P3 | Address mapping and move callbacks match the tested SDK behavior. Relocation support depends on this. | Test both ordinary and explicit-netnode rebasing, save each result, and reopen it. Moves made while the plugin is absent and all individual segment-move variants remain unverified. |
| P4 | The supported local proof dependencies capture the claim being published. Proof soundness depends on this. | Byte, permission, alternate-entry, pointer-write-reference, and partial-register controls. Cross-block proofs and the complete function-tail lifecycle remain separate work. |

Universal lifecycle coverage, plugin-absent edits, migration of databases without
receipts, power-loss recovery, and the complete VMP objective were not established.
