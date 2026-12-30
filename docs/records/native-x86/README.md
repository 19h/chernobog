[← Records](../README.md)

# Native x86 records

Checkpoints of the native analysis in `src/ida_analysis/` and `src/common/`. Each one
compares a transfer with executed instructions, then checks what IDA shows with the
plugin before and after the change.

## Values and flags

| Record | Subject |
|---|---|
| [VMP_REGISTER_LOGIC](VMP_REGISTER_LOGIC.md) | AND, OR and XOR of two partly known registers |
| [VMP_PARTIAL_LOGIC](VMP_PARTIAL_LOGIC.md) | Logical operations with an immediate on partly known registers |
| [VMP_PARTIAL_SHIFT](VMP_PARTIAL_SHIFT.md) | SHL, SHR and SAR of partial registers |
| [VMP_PARTIAL_BSWAP](VMP_PARTIAL_BSWAP.md) | BSWAP of partly known registers |
| [VMP_PARTIAL_STATUS](VMP_PARTIAL_STATUS.md) | Flags of logical results that are only partly known |
| [VMP_BSWAP16_ABSTRACT](VMP_BSWAP16_ABSTRACT.md) | 16-bit BSWAP, whose result is undefined, in static analysis |
| [VMP_BSWAP16_REX](VMP_BSWAP16_REX.md) | 16-bit BSWAP with a REX prefix in replay |
| [VMP_MULTIPLY_FLAGS](VMP_MULTIPLY_FLAGS.md) | MUL and IMUL, full and truncated |
| [VMP_ROTATE_FLAGS](VMP_ROTATE_FLAGS.md) | ROL, ROR, RCL and RCR |
| [VMP_ACCUMULATOR_EXTENSIONS](VMP_ACCUMULATOR_EXTENSIONS.md) | CBW, CWDE, CDQE, CWD, CDQ and CQO |
| [VMP_STATUS_AH_FLAGS](VMP_STATUS_AH_FLAGS.md) | LAHF and SAHF |
| [VMP_SAVED_FLAGS](VMP_SAVED_FLAGS.md) | PUSHF and POPF in stack replay |
| [VMP_SAVED_FLAGS_OWNERLESS](VMP_SAVED_FLAGS_OWNERLESS.md) | The same in code without a function |
| [VMP_DIRECTION_FLAGS](VMP_DIRECTION_FLAGS.md) | CLD and STD in flag analysis |

## Instructions used as garbage

| Record | Subject |
|---|---|
| [VMP_BIT_SCAN_GARBAGE](VMP_BIT_SCAN_GARBAGE.md) | BSF and BSR |
| [VMP_BIT_TEST_GARBAGE](VMP_BIT_TEST_GARBAGE.md) | BT, BTC, BTR and BTS |
| [VMP_DOUBLE_SHIFT_GARBAGE](VMP_DOUBLE_SHIFT_GARBAGE.md) | SHLD and SHRD |
| [VMP_RDTSC_GARBAGE](VMP_RDTSC_GARBAGE.md) | RDTSC |
| [VMP_XADD_GARBAGE](VMP_XADD_GARBAGE.md) | XADD |

## Conditions

| Record | Subject |
|---|---|
| [VMP_CONDITION_MICROCODE](VMP_CONDITION_MICROCODE.md) | Folding SETcc and CMOVcc when microcode is generated |
| [VMP_CMOV_MEMORY](VMP_CMOV_MEMORY.md) | CMOVcc with a memory source: the read always happens |
| [VMP_CONDITION_CORPUS](VMP_CONDITION_CORPUS.md) | 40 runs on the protected corpus: no fold occurred |
| [VMP_CONDITION_DIAGNOSTICS](VMP_CONDITION_DIAGNOSTICS.md) | Why a condition stayed unresolved |
| [VMP_CONDITION_LIFECYCLE](VMP_CONDITION_LIFECYCLE.md) | Validity across patches, reopening and rebasing |
| [VMP_RELATIONAL_CONDITIONS](VMP_RELATIONAL_CONDITIONS.md) | Compound conditions on correlated alternatives |
| [VMP_BRANCH_FEASIBILITY](VMP_BRANCH_FEASIBILITY.md) | Excluding branches that no input can take |

## String instructions

| Record | Subject |
|---|---|
| [VMP_LODS_LOCAL_LOADS](VMP_LODS_LOCAL_LOADS.md) | LODS from known local memory |
| [VMP_STOS_LOCAL_MEMORY](VMP_STOS_LOCAL_MEMORY.md) | STOS |
| [VMP_MOVS_LOCAL_MEMORY](VMP_MOVS_LOCAL_MEMORY.md) | MOVS |
| [VMP_MOVS_FLAGS](VMP_MOVS_FLAGS.md) | MOVS keeps the status flags |
| [VMP_STRING_IO_FLAGS](VMP_STRING_IO_FLAGS.md) | STOS and LODS keep the status flags |
| [VMP_CMPS_LOCAL_FLAGS](VMP_CMPS_LOCAL_FLAGS.md) | CMPS |
| [VMP_SCAS_LOCAL_FLAGS](VMP_SCAS_LOCAL_FLAGS.md) | SCAS |
| [VMP_BOUNDED_STRING_MEMORY](VMP_BOUNDED_STRING_MEMORY.md) | Repeated stores and copies with a known count |
| [VMP_DIRECTION_FLAG_MEMORY](VMP_DIRECTION_FLAG_MEMORY.md) | Which bytes stay known when DF is unknown |
| [VMP_REP_MOVS_COUNT](VMP_REP_MOVS_COUNT.md) | The count after REP MOVS |
| [VMP_REP_MOVS_LOCAL_MEMORY](VMP_REP_MOVS_LOCAL_MEMORY.md) | REP MOVS with a count of zero or one |
| [VMP_STRING_REPEAT_COUNT](VMP_STRING_REPEAT_COUNT.md) | The count after REP STOS and REP LODS |
| [VMP_REP_LODS_ZERO](VMP_REP_LODS_ZERO.md) | REP LODS with a count of zero |
| [VMP_REP_LODS_BOUNDED](VMP_REP_LODS_BOUNDED.md) | REP LODS with a known count |
| [VMP_REPEAT_INDEX_POSTCONDITIONS](VMP_REPEAT_INDEX_POSTCONDITIONS.md) | Index registers after REP |
| [VMP_REP_COMPARE_LOCAL](VMP_REP_COMPARE_LOCAL.md) | REPE and REPNE with SCAS and CMPS, known count |
| [VMP_REP_COMPARE_EARLY](VMP_REP_COMPARE_EARLY.md) | End at the first comparison |
| [VMP_REP_COMPARE_BOUNDED](VMP_REP_COMPARE_BOUNDED.md) | Replay of several comparisons |

## Writable memory

| Record | Subject |
|---|---|
| [VMP_WRITABLE_LOADS](VMP_WRITABLE_LOADS.md) | MOV loads after a known store |
| [VMP_WRITABLE_EXTENDED_LOADS](VMP_WRITABLE_EXTENDED_LOADS.md) | MOVZX, MOVSX and MOVSXD |
| [VMP_WRITABLE_ALU](VMP_WRITABLE_ALU.md) | Arithmetic with a memory operand |
| [VMP_WRITABLE_EXCHANGE](VMP_WRITABLE_EXCHANGE.md) | XCHG with memory |
| [VMP_WRITABLE_MEMORY_TRANSFERS](VMP_WRITABLE_MEMORY_TRANSFERS.md) | PUSH/RET targets that come from writable memory |
| [VMP_PARTIAL_WRITABLE_MEMORY](VMP_PARTIAL_WRITABLE_MEMORY.md) | The same, assembled from smaller stores |

## Stack transfers

| Record | Subject |
|---|---|
| [VMP_PUSH_IMMEDIATE_PROOFS](VMP_PUSH_IMMEDIATE_PROOFS.md) | PUSH/RET with an immediate or register source |
| [VMP_STACK_WORD_TRANSFERS](VMP_STACK_WORD_TRANSFERS.md) | PUSH/RET with a word from the stack |
| [VMP_STACK_TOP_STORES](VMP_STACK_TOP_STORES.md) | A store to the stack top before RET |
| [VMP_STACK_ALIAS_INVALIDATION](VMP_STACK_ALIAS_INVALIDATION.md) | PUSHA and POPA invalidate aliases |
| [VMP_RET_IMM16_STACK_TRANSFER](VMP_RET_IMM16_STACK_TRANSFER.md) | RET with a stack adjustment |
| [STACK_STUBS](STACK_STUBS.md) | 32-bit stack stubs, executed in QEMU, and a count in two WARBIRD files |
| [VMP_CORRELATED_JOINS](VMP_CORRELATED_JOINS.md) | An exact target where paths join |
| [VMP_TARGET_COVERS](VMP_TARGET_COVERS.md) | A finite target set in place of one target |
| [VMP_MICROCODE](VMP_MICROCODE.md) | How stack transfers appear in microcode |

## Get-PC

| Record | Subject |
|---|---|
| [VMP_GET_PC](VMP_GET_PC.md) | CALL-next replaced by PUSH or PUSH/LEA/XCHG |
| [VMP_GET_PC_REGIONS](VMP_GET_PC_REGIONS.md) | Function ownership of closed gadgets |
| [VMP_GET_PC_NORETURN](VMP_GET_PC_NORETURN.md) | Correcting a wrong noreturn flag |
| [VMP_GET_PC_LEASES](VMP_GET_PC_LEASES.md) | Flags that IDA infers again, and caller contracts |
| [VMP_GET_PC32_BLOCK_END](VMP_GET_PC32_BLOCK_END.md) | PUSH-next at the end of a block |
| [VMP_GET_PC32_EXECUTION](VMP_GET_PC32_EXECUTION.md) | Execution of the ELF32 fixture |
| [VMP_GET_PC32_REJECTIONS](VMP_GET_PC32_REJECTIONS.md) | ELF32 cases that must abstain |

## Jumps

| Record | Subject |
|---|---|
| [VMP_DIRECT_JUMP_DECODE](VMP_DIRECT_JUMP_DECODE.md) | Decoding a jump target in an executable data segment |
| [VMP_DIRECT_JUMP_FLOW](VMP_DIRECT_JUMP_FLOW.md) | Reanalysis of targets that were only partly decoded |
| [VMP_INDIRECT_JUMP_REGION](VMP_INDIRECT_JUMP_REGION.md) | JMP register |
| [VMP_INDIRECT_JUMP_REXW](VMP_INDIRECT_JUMP_REXW.md) | JMP register with REX.W |
| [VMP_INDIRECT_JUMP_MEMORY](VMP_INDIRECT_JUMP_MEMORY.md) | JMP through a direct memory operand |
| [VMP_INDIRECT_JUMP_STACK](VMP_INDIRECT_JUMP_STACK.md) | JMP through stack memory |

## Calls

| Record | Subject |
|---|---|
| [NATIVE_FORWARDERS](NATIVE_FORWARDERS.md) | Callers with inlined forwarding functions, compared with the original program |

## Dataflow and ownership

| Record | Subject |
|---|---|
| [VMP_NATIVE_DATAFLOW](VMP_NATIVE_DATAFLOW.md) | Facts across branches and loops |
| [VMP_OWNED_CFG_SLICES](VMP_OWNED_CFG_SLICES.md) | Slices of predecessors in large functions |
| [VMP_OWNERLESS_DATAFLOW](VMP_OWNERLESS_DATAFLOW.md) | Code without a function |
| [VMP_OWNERLESS_128](VMP_OWNERLESS_128.md) | The limit of 128 instructions on a protected initializer |
| [VMP_PROTECTED_OWNERLESS_97](VMP_PROTECTED_OWNERLESS_97.md) | A region of 97 instructions under that limit |
| [VMP_OVERSIZED_OWNER_CACHE](VMP_OVERSIZED_OWNER_CACHE.md) | Inventory of functions over the limit |
| [NATIVE_PROOF_OWNERSHIP](NATIVE_PROOF_OWNERSHIP.md) | Receipts across saving, reopening, rebasing and undo |
| [VMP_NATIVE_TOPOLOGY](VMP_NATIVE_TOPOLOGY.md) | Revocation after a change of the control flow |
| [VMP_NATIVE_METADATA_UPDATES](VMP_NATIVE_METADATA_UPDATES.md) | Revalidation after a change of function metadata |
| [VMP_NATIVE_EDGE_BENCHMARK](VMP_NATIVE_EDGE_BENCHMARK.md) | 46 annotated transfers, first measurement |
| [VMP_NATIVE_EDGE_BENCHMARK_V2](VMP_NATIVE_EDGE_BENCHMARK_V2.md) | The same with target sets |
