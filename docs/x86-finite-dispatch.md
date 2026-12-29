# AMD64 finite dispatch and outlined calls

The shared finite-domain evaluator supports stack-address arithmetic feeding
correlated byte lookups, signed relative jump tables, and single-target indirect
calls. Stack addresses remain unconstrained values identified by their frame,
offset and address-view metadata. No concrete stack address or alignment is
substituted. Every admitted byte assignment must produce the same call target,
or the complete conditional target set.

A proven call can supply its existing function type before native ABI argument
collection. This preserves narrow argument widths and used return values without
guessing a prototype. The instantiated MBA verifier also accepts object, stack
and local addresses as opaque values. Distinct address origins remain independent;
proofs do not assume image load addresses, pointer alignment or equalities between
different objects.

AMD64 stack values can follow a unique predecessor chain across calls only when the
SDK's complete may-def list excludes the queried slot. Escaped locals, ambiguous
predecessors, partial writes, unknown instructions and conflicting effects stop
propagation. The paired disjoint/escaped-local fixtures exercise this boundary.

## Control flow and instruction boundaries

Boolean switches with complete 0/1 case coverage become ordinary conditions.
The original false/true mapping and target-evaluation effects are preserved.
Predicates recovered from earlier instructions are captured at their original
IR evaluation point before branching. An intervening store or call must not
turn a historical comparison into a read of the new memory state.
Relative tables retain the displacement's signed extension before adding the
base address. Native jumps represented as tail calls can also enter a proven
shared-frame continuation; a real call does not establish that relationship.

Automatically named, bounded continuations can consume the incoming RBP/RSP or
nonvolatile registers before redefining them. AMD64 decoding uses variable-length
instructions and SIB base/index registers. Conventional frame-building prefixes,
user prototypes and incoming call references exclude independent functions.
Projection leaves native bytes and IDB function ownership unchanged. Native
frame and stack lifting remains with the SDK. A projected snippet can retain
frame-bookkeeping expressions in its pseudocode; this adapter does not claim
complete reconstruction of source-level local variables.

Address proof and decompilable boundaries are separate checks. AMD64 jump-address
diagnostics may include a decodable executable address that lies inside an
existing IDA item. Such a result retains the native jump and records the unresolved
boundary. It does not overwrite another instruction stream or create a function.
Partial range coverage cannot retain orphan projected blocks. Cached proofs check
all root/source chunks and their bytes, including noncontiguous function tails.

### Explicit orphan-region recovery

After decompiling a function, `chernobog_recover_indirect_regions(ea, flags)`
returns JSON for ownerless regions reached by its fresh static target proofs.
It does not use concrete execution observations as proof. Re-decompile after
applying recovery to discover further bounded continuations.

| Flags | Effect |
| --- | --- |
| `0` | Preview candidate boundaries and refusal reasons; no IDB mutations |
| `1` | Create bounded ownerless continuation functions at compatible boundaries |
| `3` | Also select a proven entry stream overlapping unprotected ownerless code |

Recovery requires an executable, bounded linear region with an incoming-frame
witness and a terminal instruction. It rejects existing function ownership,
data items, user names/types/comments, forced operands in replaced items,
incoming calls and references into abandoned instruction bytes. It decodes at
most 256 instructions and 4 KiB per candidate. Existing compatible items and
their operand representations remain intact. Only incompatible items are
removed; native bytes are never patched. A creation failure is reported as an
incomplete IDB recovery, rather than successful recovery.

For `N` decoded instructions, `B` inspected bytes and `X` incoming references,
region preflight takes `O(N * B + X)` time and `O(N + B)` storage. The decoded
body is limited to 4 KiB; an overlapping existing item can add at most 14 B at
each boundary. There are at most 64 candidate addresses per function snapshot.

Selecting an overlapping entry is an explicit analysis choice. The target proof
does not establish that the previous instruction stream is unreachable. Apply
such recovery to an analysis copy when both streams need to remain available.

### Competing streams in an owned function

`chernobog_native_stream_preview(function_ea)` is a read-only IDC query for an
AMD64 **function entry**. It does not use a previous decompilation, alter items,
install xrefs or publish native opaque predicates. It is separate from both
128-node ownerless queries and the orphan recovery flags above.

The inspector snapshots the loaded executable chunks and decodes each exact
successor address with the SDK, including addresses inside data or another
instruction. It keeps both arms of direct conditional branches and the normal
continuation of calls without following callees. It records unavailable bytes,
control transfers it cannot follow, returns and calls as frontiers. `nodes`
records the proposed instruction size and bytes alongside IDA's current item;
`edges` retains the architectural alternatives even when a branch is decided.
Each `conflicts` row identifies a **pair** of overlapping starts, not a byte
count or a request to choose a winner.

`records` gives the two destinations, outcome, predecessor support and reason:

- `OPEN`: no universal outcome. Keep both exits.
- `conditional`: a local implication on the candidate paths. It cannot authorize
  a layout edit. In particular a known condition after an open fork is not a
  witness that execution took that fork.
- `proven`: the decision also lies on a forced entry chain. Only rows with
  `reason: certified` and a matching span in `repairs` qualify for export.

The proof uses flat, ordinary single-threaded memory, stable code and normal
instruction completion. Full-width copies, LEA and checked constant adjustments
can relate a register to an incoming base. RBP has no special status. The
inspector forwards at most 64 little-endian bytes through one proven base at a
time. It never initializes that memory from writable database contents.
Different unknown bases can alias. Unsupported writes, pointer clobbers, calls,
segment overrides, locked operations and conflicting joins lose facts. Known
volatile inputs disable these proofs. This is not a model of MMIO, concurrent
writes, asynchronous entry or self-modifying code.

The limits are 128 chunks, 16 KiB, 4,096 visited starts, 8,192 edges, 32,768
entry points, 256 incoming references per byte and 32,768 in total. At most
512 predicates use 32-node backward slices, including virtual edge nodes,
with up to eight correlated alternatives and 64 rounds. A cut predecessor
contributes unknown, overflow joins all alternatives, and nonconvergence keeps
the condition open. Check `available` and `truncated` before using any rows.
No path is chosen by decode order, coverage or stack plausibility.

#### Exporting a new analysis copy

Start with a **closed, packed** `.i64`. Set `PLUGIN` to the built plugin and
`ENTRY` to the function entry. The first command only prints JSON; the second
requests a fresh proof and a separate output. The JSON includes instruction
bytes and should be handled like the input database.

```sh
python3 -I python/chernobog_stream_repair.py source.i64 --root "$ENTRY" \
    --ida "$(command -v idat)" --plugin "$PLUGIN"
python3 -I python/chernobog_stream_repair.py source.i64 --root "$ENTRY" \
    --ida "$(command -v idat)" --plugin "$PLUGIN" --output recovered.i64
```

The first supported repair is deliberately narrow: a forced taken Jcc skips
into an automatic code item at its fallthrough. The replacement is a linear
stream in the same single chunk that rejoins an unchanged head within 64 bytes.
The inspector must exclude every competing start that intersects the span,
including starts before it. Other entries are included in the live graph.
Reachable unexamined calls, incomplete control flow and a contested entry chain
block certification. A separate open overlap can remain unchanged. No general
code-from-data conversion or in-place apply operation is provided.

The worker disables automatic transformations, rechecks the proposal, ownership,
bytes, references and protected metadata, then reclassifies only incompatible
items on a disposable copy. It marks the excluded prefix as non-code data. It
checks stack deltas, retained edges, segment contents and loaded-byte masks,
function chunks and unaffected analysis. A fresh process reopens the checkpoint
and must reproduce its fingerprint before publication. Publication requires a
new filename on a filesystem supporting hard links. Exit status 2 means refusal
or failure, including when nothing qualifies. Existing outputs are never replaced.

#### Regression fixture

On x86-64 Linux, use the active probe to check generated branch operands and
the disabled probe to create an isolated source for the export commands:

```sh
work=$(mktemp -d)
gcc -O0 -fcf-protection=none -fno-stack-protector tests/x86_stream_fixture.c -o "$work/streams"
for disabled in 0 1; do
    python3 -I tests/run_ida_smoke.py "$work/streams" tests/ida_x86_stream_probe.py \
        --ida "$(command -v idat)" --plugin "$PLUGIN" --output-dir "$work/probe$disabled" \
        --set CHERNOBOG_DISABLE="$disabled"
done
ENTRY=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pair"]["root"])' \
    "$work/probe1/streams.json")
python3 -I python/chernobog_stream_repair.py "$work/probe1/source.i64" --root "$ENTRY" \
    --ida "$(command -v idat)" --plugin "$PLUGIN" --output "$work/recovered.i64"
```

The pair has one certified span and one genuinely open overlap. Repeating the
export on the recovered copy must refuse with no new file. `chernobog.x86_stream`
and `chernobog.stream_repair` cover the portable domain and failure paths.

## Outlined callee preservation

For a conventional framed AMD64 callee marked outlined, the adapter validates the
complete bounded native body, a known ordinary calling convention, the register
save prefix and the matching restore sequence at every normal return. Custom
calling conventions, writes into the saved frame slots, explicit SP-relative
stores, frame-pointer redefinitions, mismatched stack deltas/restores, unmodeled
jump exits and already-emitted native restores decline the adapter.

When the inlined IR omits those restores, the adapter captures the proven
nonvolatile general registers at the original call and restores them on every
validated normal return edge. Ordinary calls retain their ABI clobbers. This
prevents a callee's scratch table pointer from replacing the caller's live
object pointer.

The decompiler assigns temporary stack offsets to the inlined frame. A native
`lea reg, [rbp - n]` can remain a subtraction even when a direct access to the
same local already uses the relocated offset. Before local optimization, the
adapter uses the address of that slot instead. It requires a matching native
and generated displacement, a direct access at the same displacement in the
same entry block, and a consistent frame base. It never uses the caller's frame
size to guess an offset.

After local propagation, an unused store of `&local` to another temporary slot
can keep the entire frame address-taken. The adapter removes these spills as a
group only if no other operand references any destination byte, no other
temporary stack address escapes, and the inlined blocks have no unresolved
indirect accesses. An external frame or an incomplete scan retains the stores.

| Bound | Limit |
| --- | --- |
| Finite domain | 256 exhaustive assignments; 4,096 expression nodes |
| Continuation prefix | 32 decoded instructions; at most 15 B per AMD64 instruction |
| Function snapshot | 128 chunks; 16 KiB total code per root/source function |
| Outlined native body | One chunk, 16 KiB, at most 1,024 instructions |
| Inlined IR | At most 128 blocks and 8,192 inspected instructions |
| Frame address matching | 1,024 entry-block instructions, local frame at most 1 MiB |
| Dead address spills | 1,024 blocks, 4,096 instructions, 16,384 operand visits |

For `I` native instructions, `M` IR instructions, `R` admitted registers and `E`
normal exits, preservation uses `O((I + M) log I + R * E)` time and
`O(I + E + R)` auxiliary storage. All searches have the limits above.

## Assumption register and falsification probes

| Assumption or boundary | Impact | Probe |
| --- | --- | --- |
| Read-only image bytes describe the lookup tables | High | Change one table row or make its segment writable; the call proof must fail |
| Identical stack-address origins denote one value in the same MBA | High | Retain frame and address-view identity; distinct frame offsets fail an equality proposal |
| Ordinary callees honor their ABI and implicit stack contracts, including indirect writes | High | Decline custom conventions, direct saved-slot overwrites and mismatched pops; arbitrary indirect alias corruption is not proved absent |
| SDK may-def memory effects cover writes to an AMD64 stack slot | High | Pair a disjoint-local propagation test with an escaped-local refusal test; retain unknown effects as barriers |
| Native frame/SP metadata describes a continuation | High | Revalidate frame data and every function chunk; incomplete or overlapping instruction streams remain unprojected |
| A Boolean predicate may take either value | Medium | Enumerate both outcomes; this does not establish individual reachability |
| The stored callee prototype describes its ABI | High | Use it only after an exact target proof; absent prototypes retain native inference |
| An explicitly selected orphan stream is the desired analysis view | High | Preview boundaries, reject protected metadata/references, retain the original database for alternate streams |

The high-impact boundary outside this adapter is simultaneous recovery of
overlapping native instruction streams and arbitrary state-dependent dispatch.
An exact target address is not a proof that the SDK can represent both streams
at that boundary.
The medium-impact opportunity is further interprocedural state reconstruction;
concrete observations alone do not authorize replacing an unresolved transfer.

## Verification

```sh
python3 tests/build_x86_finite_fixture.py build/fixtures/x86-finite
python3 tests/build_x86_finite_fixture.py build/fixtures/x86-finite-false --runtime 0
```

Run `tests/ida_x86_finite_probe.py` with `tests/run_ida_smoke.py` and an explicit
plugin artifact. It checks signed relative destinations, native save captures,
negative ABI cases, nested/register-only continuations, typed calls, address MBA,
cache reuse, unchanged bytes and function owners, and table-proof invalidation.
`tests/ida_x86_region_recovery_probe.py` checks preview, protected metadata,
explicit overlap selection, byte preservation and projection-cache upgrades.
The fixture contains no bytes from another program. The two standalone native
fixture outcomes are 94 and 92, respectively.

Primary ABI references: [System V AMD64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI)
and [Microsoft x64 register conventions](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions#x64-register-usage).
The callback and microcode contracts are those in the released IDA SDK headers
`hexrays.hpp`, `funcs.hpp` and `intel.hpp`.
