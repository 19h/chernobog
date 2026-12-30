[← Native x86 records](README.md)

# Stack stubs: execution check and WARBIRD census

This is a dated record of how the recognition of 32-bit stack stubs was checked, and of
a count of these stubs in two supplied files. The current contract is in
[stack transfers](../../specifications/x86/stack-transfers.md).

## Validation

`tests/stack_stub_tests.cpp` covers all 84 register/form/PUSH-substitution variants,
truncated encodings, malformed returns, address wrap and rejected aliases.
`tests/vmp_native/stack_stubs32.S` independently executes all variants under 64
arithmetic-flag profiles, checking registers, ESP and residual stack words. Defining
`STACK_STUB_NEGATIVE_CONTROL` introduces a flag clobber that the oracle must reject;
`STACK_STUB_NEGATIVE_STACK` corrupts an otherwise untouched stack word. The executable
is a freestanding multiboot ELF32 image; successful QEMU `isa-debug-exit` status is 33
and rejection is 35.

`tests/ida_stack_stub_smoke.py` checks native proof records, initial microcode and
synchronous revocation after a byte patch or alternate interior entry in an isolated
IDB.

| Check | Observed result |
|---|---|
| Native run | 84 x 64 = 5,376 combinations completed with exit status 33 |
| Deliberate flag clobber and stack corruption | Both builds exited with 35 |
| Portable parser tests, including 10,000 deterministic malformed inputs | Passed with AddressSanitizer and UndefinedBehaviorSanitizer enabled |
| IDA 9.4 SP1 with its 32-bit x86 decompiler | All 84 cases passed, including adjacent and non-adjacent handlers |

Scripted reanalysis explicitly invokes `chernobog_native_analysis()` after IDA finishes,
matching the plugin post-analysis callback used during ordinary interactive analysis.
The explicit function ownership in the probe is fixture setup, not evidence that
arbitrary protected inputs recover function ownership automatically.

## Reproduction

Reproduce the independent machine check with:

```sh
mkdir -p out/stack-stub-validation
clang -target i386-unknown-linux-gnu -c tests/vmp_native/stack_stubs32.S -o out/stack-stub-validation/positive.o
ld.lld -m elf_i386 --image-base=0x100000 -e _start out/stack-stub-validation/positive.o -o out/stack-stub-validation/positive.elf
qemu-system-i386 -kernel out/stack-stub-validation/positive.elf -display none -monitor none -serial none -no-reboot -device isa-debug-exit,iobase=0xf4,iosize=4
```

Compile again with `-DSTACK_STUB_NEGATIVE_CONTROL` and separate output paths for the
negative control. The CMake test is `chernobog.stack_stubs`; run the IDA probe with
`tests/run_ida_smoke.py` and the exact plugin artifact under test.

## Assumptions

| Assumption | Dependent behavior | Falsification probe |
|---|---|---|
| Flat 32-bit near transfers and ordinary readable/writable stack | Handler-entry summary | Prefix, far-return, stack alias and truncation rejection; independent machine execution |
| Complete instruction boundaries and incoming-edge inventory | Native edge and microcode lowering | Add an interior branch; patch a supporting instruction; verify immediate revocation |
| QEMU models the admitted instructions correctly | Executed register/flag/stack comparisons | Run the deliberate flag-clobber control; repeat on physical i386 for independent hardware evidence |

Physical i386 execution and whole-program WARBIRD deobfuscation are untested. Source
semantics, executed machine checks and IDA checks are distinct evidence; none
establishes whole-program equivalence.

## Supplied WARBIRD samples

An executable-section byte census using `classify_stack_stub32` found:

| Supplied sample label | Bytes | RET 4 form | XCHG/RET form |
|---|---:|---:|---:|
| `rootfs/sppsvc.exe` | 2,595,152 | 16,657 | 162 |
| `sppsvc.exe` | 4,970,360 | 0 | 0 |

Sample SHA-256 identities:

- `rootfs/sppsvc.exe`: `d32fd90a270eb0cc462d0412711297f21d90a89b448f7dd8031f484bdff10faa`
- `sppsvc.exe`: `424702e276c09d5a578055fa0e8f50e1f174028cd8bb593aaa4896e74b168636`

The census scans each raw-backed executable section at every byte offset, using
`ImageBase + section.VirtualAddress + offset` as the candidate address. It counts byte
matches before IDA's instruction-boundary and ownership checks. It does not establish
that every match is reachable or admitted by the IDA adapter. In the Vista sample, 9,574
matches target VA `0x0120f7fb` and 6,928 matches target VA `0x0120f753`. These dominate
the observed legacy grammar. The newer sample requires additional pattern and metadata
research; zero matches for this grammar does not imply the absence of WARBIRD
protection. Neither sample has been rewritten or executed by these checks.
