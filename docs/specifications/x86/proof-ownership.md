[← Native x86](README.md) · [Control-flow repair](control-flow-repair.md) · [Get-PC gadgets](get-pc.md) · [Stack transfers](stack-transfers.md)

# Proof ownership

The native analysis writes references and comments into your database. This page says
which of them chernobog can take back, when it does so, and what stays in the database
when you save it or remove the plugin.

## What is owned

A proof consists of a conclusion, for example "this branch is always taken", and of the
bytes, function boundaries and permissions that it depends on. For each proof, chernobog
owns exactly what it has added:

| Proof | Owned | Page |
|---|---|---|
| `CALL` of a get-PC gadget | Jump reference, comment, cleared no-return flag, moved function | [Get-PC](get-pc.md) |
| `RET` of a get-PC gadget | Reference, comment | [Get-PC](get-pc.md) |
| Address on the stack | Comment | [Get-PC](get-pc.md) |
| `PUSH`/`RET` and stack stub | Reference, comment | [Stack transfers](stack-transfers.md) |
| Known condition of `Jcc` | Reference to the selected exit, comment | [Control-flow repair](control-flow-repair.md) |
| Known condition of `SETcc`, `CMOVcc` | Comment | [Control-flow repair](control-flow-repair.md) |

A reference that existed before is not owned. A comment is owned as one exact line; your
own lines above and below it stay yours.

**Not owned**, so chernobog never removes them:

- references and comments of zero-register branches, opposite branches, entry predicates
  and indirect branches (`resolved to …`);
- bytes that were changed to `db`, created code, created functions, function tails, new
  [ends of functions](control-flow-repair.md#known-conditions), and the stack delta at the
  target of a get-PC gadget;
- the outlined flag of a function, and number formats of character stores;
- references and comments that start with `DEOBF:`. [Finite
  dispatch](finite-dispatch.md) manages those of jumps by itself, for one session.

## When a proof is revoked

A proof is withdrawn, and its reference and comment are removed, when something that it
depends on changes:

- a byte is patched, or an item is destroyed or created with another shape;
- a function boundary or a tail changes, or a function is deleted;
- the permissions, the size or the mode of the segment change;
- a new code reference leads into the instructions of the proof;
- a new reference writes to a constant that the proof uses.

This happens in the same step as the change. The instructions are then analysed again,
and a new result is published if there is one. Saving the database checks all proofs
too.

## Your edits have priority

| Your edit | Result |
|---|---|
| You add a reference that chernobog also added | It becomes yours and stays after a revocation. The plugin must be active when you add it |
| You add a reference to another target | A proof that needs the only exit is not published |
| You change the line of chernobog in the comment | It becomes your text and is not removed |
| You delete a function tail that chernobog moved | The move is not repeated until the bytes change |

## Example

The branch is always taken, because `xor eax, eax` sets the zero flag. The user adds a
line to the comment, then patches the instruction to `test eax, eax`:

```text
2011b4  31 c0   xor  eax, eax
2011b6  74 04   jz   short loc_2011BC   -> 2011BC
                ; analyst note
                ; [chernobog][ida-analysis] always taken (locally proven x86 …)

after the patch
2011b4  85 c0   test eax, eax
2011b6  74 04   jz   short loc_2011BC   -> 2011B8, 2011BC
                ; analyst note
```

`Undo` brings back the byte, the single reference and the comment.

To see what a result depends on, call `chernobog_native_evidence(function_ea)`:

```text
"kind": "local-flag-branch",  "site": "0x2011b6",  "target": "0x2011bc",
"dependency_0": "0x2011b6:7404;code;owner=0x2011b0;permissions=5;segment_bitness=2",
"dependency_3": "0x2011b4:31c0;code;owner=0x2011b0;permissions=5;segment_bitness=2",
"fresh": "true",  "validation": "current"
```

`fresh` is false when a dependency no longer matches, or when the published reference or
comment has changed. The function returns at most 128 records with 64 dependencies each.

## Receipts in the database

Each owned change has a receipt in the netnode
`$ chernobog.native_proof_ownership.v1`. It names the instruction, the references and
the comment line, and what is needed to restore a moved function or a no-return flag. It
does not contain the proof.

A receipt permits only one thing: to remove exactly what it describes. After a database
is opened, chernobog removes the recorded references and comments and calculates the
results again from the current bytes. An old conclusion is never reused. The log shows

```text
recovered 4 native ownership receipts; proofs queued for recomputation
```

| Bound | Limit |
|---|---:|
| Proofs in a database | 4,096 |
| References in a receipt | 8 |
| Bytes of a comment line | 512 |
| Bytes of a receipt | 786 |

If a receipt is damaged, the limit is reached, or a receipt cannot be written, chernobog
publishes no new proofs and says so in the log (`new proof publication disabled`). A
damaged receipt is kept as it is. If you see this message, open an older copy of the
database.

## Undo, rebasing and closing

| Event | What happens |
|---|---|
| Undo, redo | IDA restores metadata and receipts together. chernobog forgets its own state and reads the receipts at the next analysis step |
| Rebase, move of a segment | Proofs are revoked before the move and calculated again at the new addresses |
| Closing the database | References, comments and receipts stay in the saved file |
| Unloading chernobog while the database is open | All proofs are revoked |

## Removing chernobog from a database

A database that was saved with results keeps them. Without the plugin, references and
comments are ordinary metadata that nothing updates.

To remove what is owned, open the database once with `CHERNOBOG_DISABLE=1` and save it.
chernobog then removes all recorded references and comments, and publishes no new ones.
The list of things that are [not owned](#what-is-owned) stays, and so do the changed
function boundaries. To get rid of these too, load the original file again.

## Limits

- Changes that are made while the plugin is not loaded are not observed. If you add a
  reference in such a session that is equal to one of chernobog, it is taken for an
  owned one and can be removed.
- Annotations of versions without receipts are not recognized as owned.
- After a function has been moved, records of `RET` in `chernobog_native_evidence` can
  show `fresh` = `false`, although reference and comment are right.
- The behaviour after a crash or a damaged database is unverified.

## Source and tests

| Part | Place |
|---|---|
| Ledger, revocation, recovery | `src/ida_analysis/native_engine.cpp` |
| Format of the receipts | `src/ida_analysis/proof_receipt.hpp` |
| Evidence | `chernobog_native_evidence`, in the [IDC reference](../../reference/idc/native.md) |

Tests: `chernobog.core` for the format, including truncated and damaged receipts. Probes
for IDA: `tests/ida_native_ownership_smoke.py` saves, reopens, rebases, and undoes
conditions; `tests/ida_stack_ownership_smoke.py` saves and reopens stack transfers;
`tests/ida_native_proof_lifecycle_smoke.py` and
`tests/ida_condition_lifecycle_probe.py` change bytes, permissions and references in one
session.

Record: [native proof ownership](../../records/native-x86/NATIVE_PROOF_OWNERSHIP.md).
