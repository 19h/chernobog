[← Documentation home](../../README.md)

# Records

A record states what one revision did on one set of inputs: which binaries, which
IDA, which hashes, how many cases passed, and what stayed open. It is evidence, not
documentation. It is not updated when the code changes, so a number or an option
default in a record can be out of date. The current contracts are in the
specifications.

Use a record to answer "was this ever measured, and on what?"

| Topic | Subject |
|---|---|
| [Native x86](native-x86/README.md) | Instruction transfers, flags, string instructions, get-PC, stack transfers, indirect jumps, dataflow |
| [MBA](mba/README.md) | Catalog matching, typed proofs, rejection audits, solver transcripts |
| [Strings](strings/README.md) | Use-time strings, read streams, allocation lifetimes, static transforms |
| [VM regions](vm-regions/README.md) | Region capture, local summaries, transition checks, the evidence workspace |
| [WARBIRD](warbird/README.md) | Versions of the semantic model, and sweeps over the known entries |
| [Recordings](recordings/README.md) | Time and memory for large recordings |
| [Formulas of functions](symbolic/README.md) | An experiment, the ledger of its limitations, and instructions compared with recordings |
| [Samples](samples/README.md) | Paired corpora, supplied binaries, process oracles, Hikari fixtures |

[VMP_IMPLEMENTATION.md](VMP_IMPLEMENTATION.md) is the ledger of the VMP work: one
table of requirements with their status, then one paragraph for each checkpoint. The
labels that other records use ("row 1b", "requirement 5") refer to that table.

## Reading a record

- **Files.** `NAME.md` is the text, `NAME_EVIDENCE.json` its manifest, and
  `NAME_CAPTURE.json.gz` an archive with the captured reports.
- **Paths.** Manifests keep the paths of their time. A manifest that names
  `docs/VMP_GET_PC.md` means the file that is now
  `docs/records/native-x86/VMP_GET_PC.md`.
- **Hashes.** A SHA-256 in a manifest identifies the content of a file when the record
  was made. Many of these files have changed since, so a hash that differs from the
  current tree is expected. Use `git log -- PATH` to find the matching revision.
- **Inputs.** Paths below `build/` are local artifacts. They are not in this repository.
  Five supplied binaries are in `samples/`:
  [identities](samples/PROTECTED_SAMPLE_CORPUS.md).
- **Status words.** "In progress", "remaining" and "incomplete" describe the time of
  the record.

## Changing a record

Correct a link or a wording that does not meet the repository rules. Do not change
results, hashes or manifests. If a measurement is repeated, write a new record and
link both ways.
