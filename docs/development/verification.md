[← Contributing](../../CONTRIBUTING.md) · [Testing](testing.md) · [Records](../records/README.md)

# Verification

What has been compared with an independent source, and what has not. The tests check one
part at a time. None of them shows that chernobog restores a whole protected program.

## At run time

Some changes are proved for the function at hand, each time they are made:

| Change | Check |
|---|---|
| MBA replacement | Z3 proves the candidate and the emitted code equal to the original, at their width. Exceptions: the shape rules of the [VM family](../specifications/mba/README.md#vm-family-mba) |
| Encoded recurrent switch | Z3 proves the next case of every returning path, before the dispatcher is removed |
| Finite targets and table arguments | Every admitted input is evaluated |
| Native x86 conclusions | Calculated from the decoded bytes, and revoked when one of them changes |

These proofs assume that the model of an instruction agrees with the processor and with
Hex-Rays. The next table is about that.

Other changes match a shape and are not proved as a whole. The most important one is
[flattening by state constants](../specifications/hikari/flattening.md#state-constants):
the state is proved, the dispatcher is not. [Limits](../reference/limits.md#known-wrong-results)
lists the cases that are known to be wrong.

## Compared with something independent

| Subject | Compared with | Scope | Evidence |
|---|---|---|---|
| x86 results and flags | The processor that runs the test | Arithmetic, shifts, bit operations, `XADD`, `BSWAP`, `CMOVcc`, `SETcc`. Only on x86-64 hosts | `chernobog.x86_abstract` |
| x86 transfers in IDA | Fixtures that are executed | One fixture for each group of instructions | [Native x86 records](../records/native-x86/README.md) |
| 32-bit stack stubs | QEMU | All 84 variants with 64 combinations of flags | [STACK_STUBS](../records/native-x86/STACK_STUBS.md) |
| MBA catalog | Z3 | All 108 rules at 8, 16, 32 and 64 bits | `chernobog.mba_catalog` |
| MBA synthesis | Compiled pseudocode against integer arithmetic | Fixtures with many inputs, both generators, both time budgets, six platforms | [MBA_COBRA_VALIDATION](../records/mba/MBA_COBRA_VALIDATION.md) |
| Address-keyed expressions | Compiled pseudocode against the native program | 256 inputs of one fixture | [ADDRESS_KEYED_RECOVERY](../records/mba/ADDRESS_KEYED_RECOVERY.md) |
| Table arguments | The same | All 256 inputs of one fixture | [TABLE_ARGUMENTS](../records/samples/TABLE_ARGUMENTS.md) |
| Inlined forwarders | The same | 16 cases of one fixture | [NATIVE_FORWARDERS](../records/native-x86/NATIVE_FORWARDERS.md) |
| Recurrent switch with guards | Execution of the native fixture | 16 scenarios, 7 functions that must not change | [RECURRENT_GUARDS](../../tests/RECURRENT_GUARDS.md) |
| Dispatcher paths, stack aliases | Compiled pseudocode against the native program: results and calls | The functions of one fixture | `tests/test_hikari_dispatch.py` |
| VM region summaries | Captured transitions and native observations | Local dispatch sequences, not whole handlers | [VM region records](../records/vm-regions/README.md) |
| Recordings | Programs whose instructions are known one by one, and the published test vectors of the format | Reader, queries, IDA windows | [Testing](testing.md#recordings-from-end-to-end) |
| Registers and memory from recordings | In rax: a debugger that steps the program, and the CPU and memory of a stepped machine. Here: the digests of what rax restores | x86-64, i386, AArch64, RV64, ARM and Thumb programs; machines with x86-64, AArch64, RV64 and 32-bit Arm CPUs | [Test vectors](../../tests/fixtures/trace/README.md), `chernobog.trace_format`, `chernobog.trace_state` |

## On protected programs

| Input | Result |
|---|---|
| Paired x64 and i386 corpora: mutation, virtualization, both, three seeds each | The behavior of the inputs is verified. [Recovery of the functions is unknown](../records/samples/VMP_PAIRED_CORPUS.md) |
| The same corpora, folding of `SETcc` and `CMOVcc` | [No case occurred](../records/native-x86/VMP_CONDITION_CORPUS.md) |
| Protected variants of a program with two strings | [None of the nine shows a string](../records/strings/VMP_PROTECTED_STRINGS.md): each run stops at the jump into code without a function |
| WARBIRD entries | [No sweep is complete](../records/warbird/README.md) |
| Packed Morok programs | [Bounded replays agree](../records/samples/README.md) with a process in QEMU, up to the stated instruction |
| Hikari samples | Dispatchers are counted, and the bytes of the program are checked. The restored code was not compared with a source |

## Not covered

- **Rates.** No record states how often a pass succeeds on real programs. For ordinary
  programs there is one count of damage. On 2026-12-30, ten programs of a Linux
  distribution were opened twice, with the default settings and with
  `CHERNOBOG_IDA_KNOWN_FLAGS=0`. Of their 2275 functions, 2 were
  [cut off](../specifications/x86/control-flow-repair.md#known-conditions) by default, one in
  `gzip` and one in `diff`.
- **Each supported release.** The examples in these pages, and the count above, have not
  been repeated in IDA 9.4 and in 9.5. Names, casts and the order of statements can differ
  there, and so can what the decompiler finds by itself.
- **CI has no IDA.** The probes run by hand, on the platform of the person who runs them.
- **Windows.** CI builds the plugin there, and runs only the tests of emulation, prefixes,
  semantic MBA and CoBRA.
- **`REP` with string instructions.** `chernobog.x86_abstract` contains a comparison with
  the processor, but it currently executes no case of it. The rules are checked by
  assertions and by the records.
- **Parts without a test.** Chapters mark them as unverified:
  [some listing repairs](../specifications/x86/control-flow-repair.md#source-and-tests),
  [paired returns](../specifications/x86/early-hexrays.md#paired-returns), and
  [VM-family MBA](../specifications/mba/README.md#vm-family-mba).
- **The tools themselves.** Z3, the SDK, the compilers and QEMU are trusted.

A missing entry on this page means that nobody has compared it, not that it is wrong.
