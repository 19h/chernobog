[← Records](../README.md)

# MBA records

Checkpoints of the catalog, its typed proofs and the solver. The audits at the end
look at expressions that matched no rule, and ask why.

## Typed proofs

| Record | Subject |
|---|---|
| [VMP_MBA_CANONICALIZATION](VMP_MBA_CANONICALIZATION.md) | Typed instances, and shapes that hide a known identity |
| [VMP_TYPED_PREDICATES](VMP_TYPED_PREDICATES.md) | Constant predicates in the live traversal |
| [VMP_TYPED_PREDICATES_CORPUS](VMP_TYPED_PREDICATES_CORPUS.md) | The same on the corpus |
| [VMP_INTEGER_FLAGS](VMP_INTEGER_FLAGS.md) | Carry, overflow and other flag expressions |
| [VMP_MBA_LOAD_EFFECTS](VMP_MBA_LOAD_EFFECTS.md) | Rewrites that keep explicit memory reads |
| [VMP_MBA_CONSTRAINT_BINDINGS](VMP_MBA_CONSTRAINT_BINDINGS.md) | Rejected rules and bound constants |
| [VMP_MBA_RUNTIME_CERTIFICATION](VMP_MBA_RUNTIME_CERTIFICATION.md) | A timeout when the catalog is certified |

## Expression trees

| Record | Subject |
|---|---|
| [VMP_AST_CONSTRUCTION_BOUNDS](VMP_AST_CONSTRUCTION_BOUNDS.md) | Limits on the traversal of operands |
| [VMP_AST_VALUE_IDENTITY](VMP_AST_VALUE_IDENTITY.md) | When two operands are the same value |
| [VMP_MBA_ADDRESS_EXTENTS](VMP_MBA_ADDRESS_EXTENTS.md) | Comparing the extent of address operands |
| [VMP_MBA_LIVE_ADDRESS](VMP_MBA_LIVE_ADDRESS.md) | Address extents from the live SDK objects |

## Synthesis

| Record | Subject |
|---|---|
| [MBA_SMT](MBA_SMT.md) | Fixtures, checks and assumptions of the semantic pass |
| [MBA_D810](MBA_D810.md) | Memory reads, loops and diagnostics, after a review of four binaries |
| [MBA_COBRA_VALIDATION](MBA_COBRA_VALIDATION.md) | The checks that made CoBRA the default generator |
| [ADDRESS_KEYED_RECOVERY](ADDRESS_KEYED_RECOVERY.md) | Expressions with addresses as keys |

## Diagnostics and audits

| Record | Subject |
|---|---|
| [VMP_MBA_MATCHING_DIAGNOSTICS](VMP_MBA_MATCHING_DIAGNOSTICS.md) | Counters at each microcode site |
| [VMP_PROTECTED_MBA_DIAGNOSTICS](VMP_PROTECTED_MBA_DIAGNOSTICS.md) | The same on protected code |
| [VMP_MBA_FAILURE_WITNESSES](VMP_MBA_FAILURE_WITNESSES.md) | The first mismatch of a rule |
| [VMP_MBA_SEMANTIC_MISSES](VMP_MBA_SEMANTIC_MISSES.md) | Is a rejected rule valid anyway? |
| [VMP_MBA_INPUT_REPLAY](VMP_MBA_INPUT_REPLAY.md) | Replaying the inputs of the matcher |
| [VMP_MBA_COMPLETE_CAPTURE](VMP_MBA_COMPLETE_CAPTURE.md) | The complete inventory of one protected run |
| [VMP_MBA_SHIFT_AUDIT](VMP_MBA_SHIFT_AUDIT.md) | Shift counts |
| [VMP_MBA_UNARY_CHILD_AUDIT](VMP_MBA_UNARY_CHILD_AUDIT.md) | Unary children and read offsets |
| [VMP_MBA_NESTED_READ_AUDIT](VMP_MBA_NESTED_READ_AUDIT.md) | Nested explicit reads |
| [VMP_NESTED_MBA_AUDIT](VMP_NESTED_MBA_AUDIT.md) | Nested expressions |

## Receipts

| File | Subject |
|---|---|
| [MBA_COBRA_PROMOTION.json](MBA_COBRA_PROMOTION.json) | Qualification of the CoBRA backend as the default |
| [MBA_SMT_VALIDATION.json](MBA_SMT_VALIDATION.json) | Validation of the solver backend |
