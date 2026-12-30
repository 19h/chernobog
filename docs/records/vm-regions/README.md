[← Records](../README.md)

# VM region records

Checkpoints of the analysis in `src/vm/` and of the evidence workspace.

## Candidates and summaries

| Record | Subject |
|---|---|
| [VMP_VM_REGIONS](VMP_VM_REGIONS.md) | Recognizing read, decode and dispatch |
| [VMP_VM_PATHS](VMP_VM_PATHS.md) | Candidates that span several blocks |
| [VMP_VM_STACK_DISPATCH](VMP_VM_STACK_DISPATCH.md) | Dispatch with PUSH and RET |
| [VMP_PUSH_HANDLERS](VMP_PUSH_HANDLERS.md) | Handlers that push an immediate, and their stack check |
| [VMP_OBSERVED_SCAFFOLD](VMP_OBSERVED_SCAFFOLD.md) | A scaffold in code without a function |
| [VMP_VM_SEMANTICS](VMP_VM_SEMANTICS.md) | Local effects, and proved reuse of a summary |
| [VMP_REGION_BOUNDARIES](VMP_REGION_BOUNDARIES.md) | Where a region ends, and why |

## Capture

| Record | Subject |
|---|---|
| [VMP_NATIVE_REGION_CAPTURE](VMP_NATIVE_REGION_CAPTURE.md) | Executing a region across function boundaries |
| [VMP_NATIVE_WALK](VMP_NATIVE_WALK.md) | Continuing past an observed transfer |
| [VMP_NATIVE_INPUTS](VMP_NATIVE_INPUTS.md) | Input objects given by the caller |
| [VMP_REGION_TEMPORAL](VMP_REGION_TEMPORAL.md) | Capture with ABI models and allocation lifetimes |
| [VMP_VM_EMPTY_BINDINGS](VMP_VM_EMPTY_BINDINGS.md) | The same without a model |
| [VMP_NATIVE_CANDIDATE_REGION](VMP_NATIVE_CANDIDATE_REGION.md) | Decoding an executable data head |
| [VMP_NATIVE_CANDIDATE_TRACE](VMP_NATIVE_CANDIDATE_TRACE.md) | Executing from such a head |
| [VMP_NATIVE_EXTENSION_QUOTA](VMP_NATIVE_EXTENSION_QUOTA.md) | The limit when a region grows |

## Checked states and transitions

| Record | Subject |
|---|---|
| [VMP_VM_OBSERVATIONS](VMP_VM_OBSERVATIONS.md) | Captured registers and their VM roles |
| [VMP_VM_TRANSITIONS](VMP_VM_TRANSITIONS.md) | Checking a captured transition against a summary |
| [VMP_NATIVE_OBSERVATIONS](VMP_NATIVE_OBSERVATIONS.md) | The same for native regions |
| [VMP_TEMPORAL_STATE](VMP_TEMPORAL_STATE.md) | The same for captures with ABI models |
| [VMP_VISIT_VERDICTS](VMP_VISIT_VERDICTS.md) | Several visits, and solver failures |
| [VMP_UNDEFINED_RESULTS](VMP_UNDEFINED_RESULTS.md) | Undefined results that do not reach an output |
| [VMP_UNDEFINED_ENCODING](VMP_UNDEFINED_ENCODING.md) | Which encodings that covers |

## Evidence workspace

| Record | Subject |
|---|---|
| [VMP_EVIDENCE_VIEW](VMP_EVIDENCE_VIEW.md) | The first version, for one function |
| [VMP_NATIVE_EVIDENCE_VIEW](VMP_NATIVE_EVIDENCE_VIEW.md) | Native proofs |
| [VMP_SOLVER_EVIDENCE_VIEW](VMP_SOLVER_EVIDENCE_VIEW.md) | Solver queries |
| [VMP_NATIVE_CANDIDATE_GUI](VMP_NATIVE_CANDIDATE_GUI.md) | Candidate byte regions |
| [VMP_TEMPORAL_VM_GUI](VMP_TEMPORAL_VM_GUI.md) | Captured VM visits |
