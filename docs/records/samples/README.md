[← Records](../README.md)

# Sample records

Binaries that chernobog was measured on, and what those runs showed. The five supplied
binaries are in `samples/`, the others are not in this repository. Where a source exists,
the record names the build that produced the pair.

## Corpora

| Record | Subject |
|---|---|
| [VMP_PAIRED_CORPUS](VMP_PAIRED_CORPUS.md) | x64 Mach-O: one original, nine protected variants |
| [VMP_ELF32_CORPUS](VMP_ELF32_CORPUS.md) | The same for i386 ELF |
| [VMP_PROCESS_TERMINATION](VMP_PROCESS_TERMINATION.md) | How the runner ends a process |
| [PROTECTED_SAMPLE_CORPUS](PROTECTED_SAMPLE_CORPUS.md) | Identities of the supplied binaries, and what is not known about them |
| [VMP_SUPPLIED_SAMPLES](VMP_SUPPLIED_SAMPLES.md) | Inventory of the supplied binaries |
| [VMP_PROTECTED_INDIRECT_CENSUS](VMP_PROTECTED_INDIRECT_CENSUS.md) | Indirect jumps in the supplied x86-64 binaries |

## Hikari

| Record | Subject |
|---|---|
| [VMP_HIKARI_ENTRY_CONTROL](VMP_HIKARI_ENTRY_CONTROL.md) | Entry of a Hikari arm64 binary |
| [INDIRECT_TARGETS](INDIRECT_TARGETS.md) | Computed jumps that remain in the demo programs |
| [TABLE_ARGUMENTS](TABLE_ARGUMENTS.md) | Call arguments from tables, for every input |

## VMP hello

| Record | Subject |
|---|---|
| [VMP_HELLO_FIXTURE](VMP_HELLO_FIXTURE.md) | Static layout of the pair |
| [VMP_HELLO_RUNTIME_SHADOW](VMP_HELLO_RUNTIME_SHADOW.md) | Memory of the running process |
| [VMP_HELLO_OBSERVED_ENTRY_REPLAY](VMP_HELLO_OBSERVED_ENTRY_REPLAY.md) | Replay from an observed entry state |
| [VMP_HELLO_CALL_USE](VMP_HELLO_CALL_USE.md) | Bytes of a call argument |
| [VMP_HELLO_CALL_USE_GUI](VMP_HELLO_CALL_USE_GUI.md) | The same in the evidence workspace |
| [VMP_HELLO_POSTCALL_CHECKPOINT](VMP_HELLO_POSTCALL_CHECKPOINT.md) | The return after that call |

## Morok: supplied binaries

| Record | Subject |
|---|---|
| [VMP_SUPPLIED_MOROK_AUDIT](VMP_SUPPLIED_MOROK_AUDIT.md) | Identity and format of both ELF files |
| [VMP_SUPPLIED_MOROK_KEYGEN_BEHAVIOR](VMP_SUPPLIED_MOROK_KEYGEN_BEHAVIOR.md) | Behaviour compared with a candidate source |
| [VMP_SUPPLIED_MOROK_PACKED_CENSUS](VMP_SUPPLIED_MOROK_PACKED_CENSUS.md) | Is the packed section executed? |
| [VMP_SUPPLIED_MOROK_SYSCALL_CENSUS](VMP_SUPPLIED_MOROK_SYSCALL_CENSUS.md) | Processes and system calls |
| [VMP_MOROK_ENTRY_CONTROL](VMP_MOROK_ENTRY_CONTROL.md) | The packed entry |

## Morok: pairs built from source

| Record | Subject |
|---|---|
| [VMP_MOROK_PAIRED_CONTROL](VMP_MOROK_PAIRED_CONTROL.md) | The first clean and packed pair |
| [VMP_MOROK_KEYGEN_PAIRED_CONTROL](VMP_MOROK_KEYGEN_PAIRED_CONTROL.md) | The keygen pair that the records below use |
| [VMP_MOROK_KEYGEN_IDA_BOUNDARY](VMP_MOROK_KEYGEN_IDA_BOUNDARY.md) | What static analysis reaches |
| [VMP_MOROK_RUNTIME_TRACE](VMP_MOROK_RUNTIME_TRACE.md) | The first instructions of the process |
| [VMP_MOROK_UNPACKED_ENTRY](VMP_MOROK_UNPACKED_ENTRY.md) | The change into unpacked code |

## Morok: replay against a process

In order; each one continues where the previous one stopped.

| Record | Subject |
|---|---|
| [VMP_NATIVE_RUNTIME_SHADOW](VMP_NATIVE_RUNTIME_SHADOW.md) | A candidate trace from runtime memory |
| [VMP_NATIVE_RUNTIME_STATES](VMP_NATIVE_RUNTIME_STATES.md) | Register states against QEMU and GDB |
| [VMP_NATIVE_ENTRY_REPLAY](VMP_NATIVE_ENTRY_REPLAY.md) | Replay from the observed entry registers |
| [VMP_NATIVE_BOUNDARY_MEMORY](VMP_NATIVE_BOUNDARY_MEMORY.md) | Memory at the stop |
| [VMP_NATIVE_MEMORY_REPLAY](VMP_NATIVE_MEMORY_REPLAY.md) | Replay from the observed entry memory |
| [VMP_NATIVE_DEFINED_FLAGS](VMP_NATIVE_DEFINED_FLAGS.md) | Defined flags |
| [VMP_NATIVE_SECOND_INPUT](VMP_NATIVE_SECOND_INPUT.md) | A second valid input |
| [VMP_NATIVE_BRANCH_CHECKPOINT](VMP_NATIVE_BRANCH_CHECKPOINT.md) | The first branch that depends on the input |
| [VMP_NATIVE_BRANCH_CONTINUATION](VMP_NATIVE_BRANCH_CONTINUATION.md) | From there to a call |
| [VMP_NATIVE_OWNED_CALL_CHECKPOINT](VMP_NATIVE_OWNED_CALL_CHECKPOINT.md) | The target of that call |
| [VMP_NATIVE_POST_SYSCALL](VMP_NATIVE_POST_SYSCALL.md) | After a system call |
| [VMP_NATIVE_AFTER_RETURN](VMP_NATIVE_AFTER_RETURN.md) | Back in the caller |
| [VMP_NATIVE_AFTER_RETURN_OBSERVATION_PROTOCOL](VMP_NATIVE_AFTER_RETURN_OBSERVATION_PROTOCOL.md) | How that continuation is observed |
