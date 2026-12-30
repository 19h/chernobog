[← Records](../README.md)

# WARBIRD records

Checkpoints of the exploration in `src/vm/warbird/`. The semantic model has 13 versions.
Each one was checked with controlled programs and with a sweep over the eleven known
entry keys. No sweep has a complete entry. The current contract is in
[WARBIRD](../../specifications/vm/warbird.md).

The Windows files are not in this repository.

## Checkpoints

| Record | Models | Assumptions | Subject |
|---|---|---|---|
| [WARBIRD_SCALAR_MODELS](WARBIRD_SCALAR_MODELS.md) | 1 to 3 | A1–A8 | First version, finite key sets, bit instructions, open gates |
| [WARBIRD_IMPORTS_AND_MEMORY](WARBIRD_IMPORTS_AND_MEMORY.md) | 4 to 6 | A9–A23 | Imports, pool memory, XMM registers, guarded writes |
| [WARBIRD_NATIVE_DISPATCH](WARBIRD_NATIVE_DISPATCH.md) | 7, 8, 10, 11 | A24–A31, A38–A45 | Shared stack, executed setup and dispatcher |
| [WARBIRD_RECORDED_RELATIONS](WARBIRD_RECORDED_RELATIONS.md) | 9, 12, 13 | A32–A37, A46–A58 | Retained relations, counted loops, joined states |

## Receipts

A `.json` file has the source hashes and the checks of a model. The `.jsonl` file beside
it has one report for each entry key.

| Files | Model |
|---|---|
| [warbird-initial.json](warbird-initial.json) | 1, with its reports |
| [warbird-model2.json](warbird-model2.json), [.jsonl](warbird-model2.jsonl) | 2 |
| [warbird-model3.json](warbird-model3.json), [.jsonl](warbird-model3.jsonl) | 3 |
| [warbird-model4.json](warbird-model4.json), [.jsonl](warbird-model4.jsonl) | 4 |
| [warbird-model5.json](warbird-model5.json), [.jsonl](warbird-model5.jsonl) | 5 |
| [warbird-model6.json](warbird-model6.json), [.jsonl](warbird-model6.jsonl) | 6 |
| [warbird-model7.json](warbird-model7.json), [.jsonl](warbird-model7.jsonl) | 7 |
| [warbird-model8.json](warbird-model8.json), [.jsonl](warbird-model8.jsonl) | 8 |
| [warbird-model9.json](warbird-model9.json), [.jsonl](warbird-model9.jsonl) | 9 |
| [warbird-model9-ownership.json](warbird-model9-ownership.json), [.jsonl](warbird-model9-ownership.jsonl) | 9, ownership of the solver context |
| [warbird-model10.json](warbird-model10.json), [.jsonl](warbird-model10.jsonl) | 10 |
| [warbird-model11.json](warbird-model11.json), [.jsonl](warbird-model11.jsonl) | 11 |
| [warbird-model12.json](warbird-model12.json), [.jsonl](warbird-model12.jsonl) | 12 |
| [warbird-model13.json](warbird-model13.json), [.jsonl](warbird-model13.jsonl) | 13 |
