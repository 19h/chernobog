[← Native x86](README.md) · [State](state.md) · [Flags](flags.md)

# Dataflow

How the facts at one instruction are obtained: which instructions are followed, what
happens at joins and loops, and when the analysis falls back or gives no answer.

## Queries

Every fact is computed for one instruction, on demand. Nothing is cached except the
list of functions that are too large.

| Query | Instructions before the queried one | Option |
|---|---|---|
| Condition of `Jcc`, `SETcc`, `CMOVcc` | 8 by default, 1 to 64 | `CHERNOBOG_IDA_FLAG_SCAN_DEPTH` |
| Target of `PUSH`/`RET` | 64 by default. A value from 1 to 63 lowers it, 0 means 64 | `CHERNOBOG_IDA_REGISTER_SCAN_DEPTH` |

## Method

1. **Inventory.** All code heads of the function are decoded, including its tails. The
   successors of every instruction come from its bytes, not from the references in the
   database. Both sides of a `Jcc` are therefore present even if one of them was removed
   as impossible.
2. **Slice.** Going backwards from the query, the nearest instructions are selected up
   to the depth above. Where a predecessor is cut off, its input is unknown. It is not
   treated as absent.
3. **Solution.** The [state](state.md) is propagated through the slice until nothing
   changes. At a join, only facts that hold on every incoming path remain. A loop starts
   with the facts from outside and loses those that the loop body changes.
4. **Alternatives.** If the answer is still unknown and the slice contains a join, the
   slice is solved again with up to 8 different states kept apart at each instruction.
   A ninth state joins all of them into one, which is called widening.
5. **Decided branches.** A `Jcc` that has the same outcome in every alternative loses
   its other side, and the slice is solved once more. The branches are decided from the
   unfiltered solution only.

The answer is the value or outcome that all remaining alternatives share. If the
second solution does not reach the query, there is no answer.

For a `PUSH`, the values of the alternatives are also listed as a set of targets. See
[stack transfers](stack-transfers.md).

## Unknown input

An instruction starts with an unknown state when it is:

- the entry of the function,
- the target of a code reference from outside the function,
- the target of a `CALL` inside the function, or of a reference that does not agree
  with the decoded instruction.

A `CALL` is not followed. Its return is assumed to happen, and everything is unknown
there, including preserved registers.

## When the function cannot be followed

One unsuitable instruction anywhere in the function is enough:

- An indirect jump, for example a switch, or a far transfer.
- A direct jump or `Jcc` whose target is not a code head of the same function, for
  example a tail call.
- An instruction whose fall-through is not a code head of the function, for example a
  call to a function that does not return, at the end.
- `LOOP`, `LOOPcc`, `JCXZ`, `JECXZ`, `JRCXZ`, `UD2`, and other instructions that end
  the flow and are neither `JMP` nor a near `RET`.
- `Jcc`, `SETcc` or `CMOVcc` with a `LOCK`, `REP` or `REPNE` prefix.
- A code reference into the middle of an instruction, or more than 256 references to
  one instruction.
- More than 4096 code heads.
- An instruction that belongs to another function or has another code size.

The same happens when a solution needs more than 128 rounds.

## Linear fallback

Without a graph, the analysis uses the straight line before the query. It goes
backwards, within the depth, and stops at the first of these:

- the query or a later instruction of the line is the target of another code reference,
- a `CALL`, or the end of a basic block, such as a `Jcc`,
- a gap, data, another function, another segment or another code size.

A `PUSH` that IDA marks as the end of a block in 32-bit code is still included if its
only successor is the next instruction.

The state before this line is unknown. The fallback is also used for code that belongs
to no function.

## Example

```asm
4010a0  85 ff             test    edi, edi
4010a2  74 0c             jz      short loc_4010B0
4010a4  b8 01 00 00 00    mov     eax, 1
4010a9  b9 02 00 00 00    mov     ecx, 2
4010ae  eb 0a             jmp     short loc_4010BA
4010b0  b8 02 00 00 00    mov     eax, 2
4010b5  b9 01 00 00 00    mov     ecx, 1
4010ba  01 c8             add     eax, ecx
4010bc  83 f8 03          cmp     eax, 3
4010bf  0f 94 c0          setz    al      ; [chernobog][ida-analysis] SETcc byte
                                          ; result 1 (locally proven condition)
4010c2  c3                retn
```

At `4010ba` neither `EAX` nor `ECX` has one value, but each path gives the sum 3.

| Analysis | Pseudocode |
|---|---|
| Off (`CHERNOBOG_DISABLE=1`) | An `if` with two assignments on each side, then `return v2 + v1 == 3;` |
| On | `return 1;` |

`chernobog_native_condition_diagnostics(0x4010A0)` for the `SETZ`:

```json
{
  "condition_basis": "universal-alternatives",
  "condition_widened": "false",
  "decision": "true",
  "flags_known": "0x0",
  "flags_value": "0x0",
  …
  "scan_depth": "8",
  "site": "0x4010bf",
  "status": "decided-under-model",
  …
  "support_count": "10",
  "support_omitted": "0"
}
```

The same code with `jmp rdx`, `UD2`, a tail call or a `LOOP` later in the function stays
undecided.

## Finding out why nothing happened

| Field of the diagnostics | Meaning |
|---|---|
| `status` | `decided-under-model`, `unresolved`, `unsupported-prefix` or `site-bytes-unavailable` |
| `condition_basis` | `joined-or-prefix-flags`: one state. `universal-alternatives`: the paths were tried separately |
| `condition_widened` | `true` when more than 8 states were joined |
| `flags_known`, `flags_value` | Masks as described in [flags](flags.md) |
| `support_count` | The number of instructions that the answer depends on |

`support_count` tells which method was used. With a graph it is the number of all other
instructions of the function. If it is much smaller, the fallback was used, and one of
the reasons above applies.

If the graph was used and `flags_known` is `0x0`, look for an instruction outside the
[model](README.md) between definition and use, or raise the depth.

The function reports up to 64 conditions and 64 supporting addresses per condition, and
inspects 4096 heads.

## Code without a function

`chernobog_native_region_facts(ea)` follows code that belongs to no function, starting
at an existing instruction. It reports the conditions, `PUSH`/`RET` pairs and indirect
jumps that it finds, and changes nothing in the database.

| | Rule |
|---|---|
| Start | An instruction in an executable segment that has no owner. Its input is unknown |
| Followed | Fall-through, direct jumps, both sides of `Jcc`, and the return of a `CALL` |
| Boundary | Code of a function, another segment, `RET`, indirect jumps, interrupts and system calls. Listed as an edge of kind `frontier` with a reason |
| Limits | 128 instructions, 128 rounds, 256 references to one instruction. If one is exceeded, the graph is shown without facts |
| Slice | None: the complete region is solved |

A jump into the middle of an instruction, or overlapping instructions, also leave the
report without facts.

`reason` is `complete_bounded_region` on success. `owned_code` means that the address
belongs to a function. For a copy of the code above at `401000`, after its function was
deleted, the report contains:

```json
{
  "condition_basis": "universal-alternatives",
  …
  "kind": "setcc-value",
  "outcome": "true",
  "site": "0x40101f",
  "status": "proved",
  …
}
```

`chernobog_native_candidate_region(ea)` does the same for bytes that IDA shows as
unnamed data in an executable segment. Its facts hold only if the bytes are code, and
are marked `conditional-byte-decode`.

## Proof and assumptions

- **Proved:** a fact holds for every path of the followed graph, starting with any
  state. The means is a complete solution; an intermediate one is never used.
- **Assumed:** the [common assumptions](README.md), that control enters a function only
  at its entry and at the references in the database, and that a `CALL` returns to the
  next instruction.

An indirect jump into the middle of a function that the database does not know can
make a fact wrong. A fact says nothing about whether the instruction is ever reached.

## Limits

- A function with more than 4096 code heads is remembered and skipped until its
  boundaries or items change. Only the linear fallback is used for it.
- Alternatives are compared as complete states. Paths that differ in an unrelated
  register count towards the 8.

## Source and tests

| Part | Place |
|---|---|
| Slice, solution, alternatives | `src/common/bounded_dataflow.h`: `backward_flow_slice`, `bounded_graph_inputs`, `BoundedAlternatives` |
| Graph of a function | `src/ida_analysis/x86_analysis.cpp`: `flow_before`, `owned_flow_shape_supported` |
| Decided branches | The same file: `universal_branch`, `refine_branches` |
| Fallback | The same file: `prefix_before` |
| Code without a function | The same file: `analyze_x86_region` |
| Diagnostics | `src/ida_analysis/native_engine.cpp`: `inspect_conditions`, `inspect_region` |

Tests: `chernobog.x86_abstract`. Probes for IDA: `tests/ida_dataflow_probe.py`,
`tests/ida_join_probe.py`, `tests/ida_cfg_slices_probe.py`,
`tests/ida_branch_feasibility_probe.py`, `tests/ida_oversized_owner_cache_probe.py`,
`tests/ida_ownerless_dataflow_probe.py`, `tests/ida_native_candidate_region_probe.py`.

Records:
[dataflow and ownership](../../records/native-x86/README.md#dataflow-and-ownership),
[conditions](../../records/native-x86/README.md#conditions).
