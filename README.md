<h1 align="center">chernobog</h1>

<img width="1536" height="597" alt="chernobog" src="hero.png" />

---

<h5 align="center">
chernobog is a Hex-Rays decompiler plugin that defeats Hikari LLVM obfuscation.<br/>
Where IDA shows tangled switch dispatchers, chernobog restores the original control flow.<br/>
Flattening, bogus branches, encrypted strings—all reversed automatically.<br/>
<br/>
Opaque predicates evaluated. Dead code eliminated. Constants decrypted in place.<br/>
Instruction substitutions simplified back to their obvious forms.<br/>
The obfuscation dissolves. The algorithm emerges.
</h5>

> [!NOTE]
> **Chernobog 6.5** — new since 6.2.0 ([`v6.2.0...v6.5.0`](https://github.com/19h/chernobog/compare/v6.2.0...v6.5.0)):
>
> - **CoBRA MBA backend by default** — CoBRA generates algebraic candidates while independent Z3 proofs check both the candidate and the emitted microcode or ctree; `CHERNOBOG_MBA_BACKEND=legacy` retains the previous generator, and builds without CoBRA use Legacy
> - **Semantic MBA synthesis** — bounded Z3-backed simplification across basic blocks, byte-addressed memory, and proven loop invariants; nested linear reconstruction, Boolean synthesis, modular affine fitting, and known-bit comparison/division reductions extend the rule catalog, with equivalence checks on both candidates and emitted code
> - **Flag-field and mask simplification** — known-bit normalization removes redundant masks and exposes disjoint bit insertions, including plain field stores; existing scalar locals can be reused while store addresses, observer calls, and volatile accesses retain their semantics
> - **Complete-word and caller proofs** — complete unmasked linear regions are tried before their prefixes, proved word identities are reused within one solver session, and Legacy gains fixed constant-mask selector reductions; exact unconditional-chain execution avoids unnecessary invariant search while retaining the 1 s normal analysis budget
> - **Checked rewrite application** — candidate and emitted-object proofs are bound to their source, destination, frame, and current analysis snapshot; final cancellation and deadline checks reject stale or ineligible replacements, with backend, rejection, and phase-timing details exposed in semantic-analysis statistics
> - **Caller-context MBA simplification** — specializes pure scalar helpers with actual arguments, propagates immutable local values and branch facts, and simplifies constants, symbolic expressions, and impossible branches; emitted ctree casts and integer promotions are checked before replacement
> - **Deep deobfuscation** — a dedicated action raises the shared per-function semantic-analysis budget from 1 s to 30 s, with IDC equivalents and JSON statistics; these budgets do not bound total decompiler runtime
> - **Per-flag x86 abstract interpretation** — models the six arithmetic status flags, partial-register slices, and all sixteen condition codes; bounded dataflow retains correlated alternatives across direct branches and loop fixed points to resolve Jcc outcomes, fold SETcc/CMOV values, and recover exact PUSH/RET targets from immediate, register, immutable-memory, and tracked writable-memory operands
> - **Native x86 memory and flag transfers** — bounded models cover MOVS/STOS/LODS/SCAS/CMPS, admitted REP/REPE/REPNE forms, rotates, multiplication, and saved flags; exact local memory, direction, repeat counts, and defined flag bits are retained only where established
> - **Get-PC and call-as-jump recovery** — classifies 32-bit PUSH-continuation and x64 PUSH/LEA/XCHG address materialization with exact stack effects; call-context returns now lower to a natural-width pop and goto, preserving stack-pointer semantics across continuations
> - **32-bit saved-register stack stubs** — recognizes bounded PE32-style RET 4 and XCHG/RET dispatch, including supported PUSH substitutions; records handler and continuation evidence, and lowers the final return when the complete stub and handler share function ownership while preserving stack accesses and restored registers
> - **Direct-jump decoding into data-classified code** — decodes exact near-jump targets in executable segments that IDA classified as data, recovering entry code emitted by sectionless Mach-O protectors
> - **Persistent native proof ownership** — generated edges and comments carry database receipts with their instruction and memory dependencies, and are revoked on byte patches, rebasing, undo/redo, external fallthrough, and function-topology changes while preserving analyst annotations and overrides
> - **Use-time string evidence** — rax captures string bytes at each use across heap allocation lifetimes and address reuse, reaches cross-run consensus by semantic origin rather than heap address, reconstructs permuted and disjoint read streams, and annotates direct and admitted modeled indirect calls transiently
> - **Call-boundary string inspection** — exposes text observed before unmodeled calls in IDC, JSON, and an **Observed strings** evidence view; prefix observations remain separate from completed-run rewrite evidence, and entry-input collection gains cancellation and an explicit 256-reference visit bound
> - **Rotating string decryption** — proves bounded rotate/add/XOR decryption loops for every admitted index and input, validates UTF-8 or UTF-16LE plaintext, and annotates pseudocode without modifying the database
> - **Typed MBA instance proofs** — catalog, chain, and affine rewrites are proven in Z3 on the concrete typed microcode operands before mutation; a bounded bottom-up pass catches identities exposed under zero-extension and other conversions
> - **Native VM-region analysis** — a separate VM model recognizes read/decode/dispatch handlers across register renaming, cloning, table/relative and push/ret dispatch, and guarded immediate-push handlers; symbolic summaries are reused only after Z3 equivalence and checked against captured transitions. Temporal capture inspection adds read-only candidate projections and sampled transition checks. This is recognition and validation, not devirtualization
> - **WARBIRD diagnostics** — bounded symbolic exploration for admitted ci, ClipSp, and PEAuth profiles, including native setup/dispatcher execution, scalar and legacy XMM operations, aliased byte memory, selected pool effects, counted-store loops, and guarded forward-state joins; retains state/effect relations and reports incomplete paths. Diagnostic only: all corpus entries remain partial, no pseudocode replacement or whole-entry equivalence claim
> - **Native-region tracing and strings** — bounded execution of regions outside function ownership under explicit ABI call models; four-run consensus reconstructs strings from interleaved read streams, scalar reads, modeled call arguments, and prefixes stopped at unsupported instructions, guarded by opaque freshness leases
> - **Evidence workspace** — 20 new IDC inspection APIs and IDAPython companion views link execution events, allocation lifetimes, native conclusions, ownerless-region facts, and SMT transcripts with independently replayable SAT counterexamples
> - **Platform fixes** — ARM64 register-tracker INTERR 2947 on SIMD arguments, LP64 Z3 overload ambiguity on Linux, and an MSVC link failure from mismatched SDK class keys
> - **Pseudocode stability** — deferred caller-context refresh keeps views and microcode synchronized across navigation, preserves required empty-block placeholders, and rejects zero-width integer terms
> - **Expanded regression infrastructure** — paired x64 Mach-O and i386 ELF protected corpora with native behavior oracles, a Windows build container, and repository-wide clang-format and Black formatting
>
> Release notes for **6.5.0** specifically: [`v6.4.0...v6.5.0`](changelog/6.5.0.md). Previous release: [6.4.0](changelog/6.4.0.md).
>
> **Chernobog 6** is a major release. New since 5.3.0:
>
> - **rax hybrid engine** — bounded, focused-function emulation that materializes runtime strings and projects decoder, branch, memory, and Z3 cross-check evidence into the IDB (see [`RAX_HYBRID.md`](RAX_HYBRID.md))
> - **Native pre-lift analysis** — early native/Hex-Rays enrichment passes that repair call/pop and get-PC control flow, resolve indirect targets, and fold constants before decompilation
> - **Recurrent-switch CFF recovery** — encoded recurrent switch dispatchers are classified and rewritten with exact Z3 transition proofs
> - **VM-family MBA recovery** with exact-Z3 affine reconstruction, plus **cross-function Hikari CFG recovery**, reversible native opaque-predicate and branch patching, and writable-constant inlining
> - **Select/cmov cascade collapse** and static XOR/NOT stack-string recovery
> - **Multi-database support** (`PLUGIN_MULTI`) — isolated state per open database
>
> Chernobog 6 **runs on IDA Pro 9.4 and 9.5**. One build, compiled against SDK `940`, serves both. Older SDKs are rejected at build time.

## Features

Chernobog automatically detects and reverses the following Hikari obfuscation techniques:

### Control Flow Obfuscation
- **Control Flow Flattening (CFF)** - Restores the original control flow graph using Z3 symbolic execution to solve dispatcher state machines. A single two-phase handler (keyed on state values and block start addresses, not block indices) covers:
  - Single-level and hierarchical/nested dispatchers
  - Mixed switch and cascading-conditional dispatchers
  - State-variable aliasing and conditional (data-dependent) transitions
  - Index-based jump-table flattening
  - Encoded recurrent switch dispatchers, using bounded CFG recurrence,
    distributed-backedge, selector-transform, and target-diversity evidence;
    exact Z3 transition proofs replace the dispatcher with direct CFG edges
    before ctree construction
  - Unsigned range-check self-loops preceding recurrent switches, when every
    modeled returning path excludes the self-edge and proves one successor;
    copied operations retain their effects and native-address provenance
  - Hikari magic-constant dispatch detection
- **Bogus Control Flow (BCF)** - Identifies and removes opaque predicates, dead branches, and unreachable code blocks, including arithmetic identity predicates such as `x*(x+1) % 2 == 0` (always true)
- **Basic Block Splitting** - Merges artificially split basic blocks back together
- **Indirect Branches** - Resolves computed branch targets whose offset expression folds to an exact address, following register copies, zero/sign extensions, and add/subtract offsets (other bitwise or combined forms only when they reduce to a constant)
- **Indirect Calls** - Resolves Hikari's `call(table[index] - offset)` pattern to direct calls
- **Recurrent-Resolver Argument Cleanup** - Neutralizes call-site argument expressions in ABI registers that a recurrent, statically closed resolver thunk provably never reads; the physical ABI slots are retained so live arguments do not shift (default-on at `MMAT_CALLS`)
- **Select-Chain Collapse** - Collapses long cascades of conditional-move (select) diamonds from LLVM select lowering into equivalent branchless expressions, keeping very long chains within Hex-Rays' structural limits
- **Cross-Function Dispatch (opt-in, `CHERNOBOG_HIKARI_CFG`)** - Recovers Hikari's two-target ARM64 dispatch encoding across IDA function boundaries (relocation table + `CSET` index + signed bias, with an observed XOR key), adds exact IDB edges/comments, and can optionally replace the dispatch-target computation of compact tails with direct conditional branches
- **Aliased State Recovery** - Resolves proven x86 stack-pointer aliases and threads signed comparison dispatchers, preserving shared assignments and runtime branches. Optional bounded frame-object assumptions extend call-crossing recovery; see [contracts and validation](docs/hikari-state-recovery.md).
- **Native Forwarding Adapters** - Inlines bounded AMD64 call/return wrappers, including mutable indirect calls, using native microcode generation. Return-register restoration and other unsupported bodies remain separate calls; see [admission and validation](docs/native-forwarders.md).

### Data Obfuscation
- **String Encryption** - Decrypts XOR- and bitwise-NOT-encrypted strings and annotates them in the disassembly
- **Runtime UTF-8 Strings** - Materializes byte-exact, cross-run UTF-8 consensus
  as transient ctree literals, including non-Latin text and supplementary
  characters; malformed encodings and conflicting final-memory records are rejected
- **Constant Encryption** - Resolves encrypted constants (XOR patterns with global variables)
- **Stack String Construction** - Reconstructs strings built character-by-character on the stack
- **Global Constant Inlining** - Replaces loads from read-only globals with immediate values
- **Table Argument Recovery** - Simplifies correlated read-only lookups in direct-call arguments after exhaustive bounded evaluation; preserves mutable loads and effectful inputs. See [proof limits and validation](docs/finite-table-arguments.md).
- **Address-Keyed MBA Recovery** - Simplifies pure address-derived arithmetic and encoded addresses of mutable data while preserving runtime reads, frame identities, and access widths; see [proof model and validation](docs/address-keyed-recovery.md).

### Code Transformation (108 MBA Rules)
Mixed Boolean-Arithmetic (MBA) simplification using Z3-certified rules and lazy commutative matching:

The catalog is followed by bounded SMT synthesis over typed expressions and
cross-block state. Automatic analysis has a shared 1 s budget per function;
**Deep deobfuscation (Chernobog)** uses 30 s. Candidate replacements require an
equivalence proof before they reach the microcode. See [semantic MBA synthesis](docs/MBA_SMT.md)
for the memory model, loop-invariant search, limits, and headless entry points.

**Addition patterns:**
- `x - (~y + 1)` → `x + y` (two's complement)
- `(x | y) + (x & y)` → `x + y`
- `(x ^ y) + 2*(x & y)` → `x + y`
- `2*(x | y) - (x ^ y)` → `x + y`
- `~(~x + ~y) + 1` → `x + y + 2`

**Subtraction patterns:**
- `x + ~y + 1` → `x - y`
- `~(~x + y)` → `x - y`
- `x + (-y)` → `x - y`
- `(x + y) - y` → `x`

**XOR patterns:**
- `(x | y) - (x & y)` → `x ^ y`
- `(~x & y) | (x & ~y)` → `x ^ y`
- `(x + y) - 2*(x & y)` → `x ^ y`
- `(x | y) & (~x | ~y)` → `x ^ y`

**AND patterns:**
- `(x + y) - (x | y)` → `x & y`
- `~(~x | ~y)` → `x & y` (De Morgan)
- `x & (x | y)` → `x` (absorption)

**OR patterns:**
- `(x & y) + (x ^ y)` → `x | y`
- `~(~x & ~y)` → `x | y` (De Morgan)
- `x | (x & y)` → `x` (absorption)

Additional carry-disjoint rules include `x + (y & ~x)` → `x | y`,
`((y | ~x) + x) + 1` → `x & y`, and
`(x & y) + (~x & y)` → `y`.

**Negation, NOT, and multiplication identities:**
- `~~x` → `x`, `-x - 1` → `~x`, `~(x - 1)` → `-x`
- `-(-x)` → `x`, `~x + 1` → `-x`, `-(x - y)` → `y - x`, `-(x + y)` → `-x - y`
- `x * 2` → `x + x`, `x * (-1)` → `-x`, `(-x) * (-y)` → `x * y`
- Absorbing identities: `x + 0` → `x`, `x | x` → `x`, `x & x` → `x`

All 108 registered rules are checked for
8-, 16-, 32-, and 64-bit equivalence before admission.

### VM-Family MBA Recovery

With `CHERNOBOG_VM=1`, functions named `prog_bb_<digits>` are admitted only
after structural checks for instruction-pointer advancement and bytecode reads,
plus at least one of: an accumulator write, a threaded successor, or repeated
instruction-pointer advancement. The handler recovers SSE/scalar
accumulator packing, removes masked carrier constants, simplifies local MBA
identities, and persists handler summaries. Its optional Z3 residual pass is
enabled separately with `CHERNOBOG_VM_Z3=1`.

### Opaque Predicate Elimination
- **Jump Optimization** - Z3-based analysis for complex conditional simplification
- **Predicate Rules** - Pattern-based simplification for self-comparisons, tautologies, and identity patterns:
  - `setz x, x` → `1`, `setnz x, x` → `0`
  - `jb x, x` → never taken, `jae x, x` → always taken
- **Native Opaque Branches (opt-in, `CHERNOBOG_NATIVE_OPAQUE`)** - Before Hex-Rays lifts the function, proves and reversibly patches constant ARM64 `B.cond`/`CBZ`/`CBNZ` terminators to a direct `B` or `NOP` (original bytes retained for revert; input binary unchanged)

### Function Call Obfuscation
- **Identity Function Calls** - Detects and resolves identity-function call chains to their final targets (analysis/annotation only; no structural rewrite is applied)
- **Hikari Function Wrappers** - Identifies `HikariFunctionWrapper_*` functions that forward to `objc_msgSend` or the dynamic loader (`dlsym`/`dlopen`), resolves the real target (an `ObjC_Wrapper_*` identity for Objective-C, or the looked-up symbol for dynamic loads), and annotates the call sites with the resolved API. Only wrappers with a proven runtime API are admitted; the wrapper functions themselves are not renamed
- **Saved-Register Slot Resolution (savedregs)** - Resolves indirect call targets and string arguments read from saved-register stack slots using conservative reaching-definition tracing; results are IDB annotations (microcode is not mutated)

### Platform-Specific
- **Obfuscated Objective-C Method Calls** - Identifies direct and indirect `objc_msgSend` call sites on macOS/iOS binaries, traces selector strings and receivers, and annotates call sites with the resolved method signature
- **Pointer Reference Resolution** - Handles ObjC class references through indirection tables; CFConstantString annotations require an exact-length admissible UTF-8 payload, and encrypted/runtime-initialized payloads remain unannotated

### IDA Analysis Enrichment

Chernobog improves the native IDB before Hex-Rays lifting. The default-on,
per-database engine integrates selected viy analysis techniques without
importing the plugin wholesale:

- correct x86 redundant-prefix decoding; recover call/pop and constant
  push/return control flow
- annotate architectural-zero, adjacent-opposite, entry-flag, and locally
  proven x86 flag predicates
- add exact indirect targets resolved by IDA's register tracker and conservatively
  retype bounded jump-over-garbage gaps
- after autoanalysis, perform one bounded IDA decoder/xref pass for direct-call
  orphan functions and wrapper outlining; functions containing proven get-PC
  transfers also absorb only reachable, non-call code heads without another
  function owner or user name
- project fresh current-function rax evidence into guarded code/data references,
  undefined data types/strings, pointer offsets, function candidates, i386 purge
  metadata, and analysis comments

The post-autoanalysis pass is native metadata analysis, not execution. rax is
never run as a database sweep: it snapshots and explores only the focused
function, uses one worker, and does not recursively emulate callees. Dynamic
IDB mutations require at least two distinct runs by default; setting
`FUNC_NORET`, incomplete switch metadata, and observed-only opaque-predicate
comments remain separate opt-ins.

### Ctree-Level Optimizations
Applied after microcode optimization for additional cleanup:
- **Constant Folding** - Folds XOR expressions involving read-only globals to constants by reading the actual bytes from the binary (Hikari constant/string decryption at the Ctree level)
- **Switch Folding** - Collapses switches whose controlling expression is provably constant (e.g. `HIDWORD(x)` or `x >> N` state variables), removing the unreachable cases
- **Indirect Call Resolution** - Resolves Hikari's `(table[index] - offset)(args)` indirect calls to direct calls in the Ctree
- **String Decryption** - Decrypts strings visible only at Ctree maturity

### Scripting
- **IDC Orchestration** - 111 `chernobog_*` functions registered in IDA's IDC
  interpreter cover the whole plugin: introspection, runtime options,
  analysis-only detection, per-function and database-wide deobfuscation,
  pseudocode extraction, the native pre-lifting passes, bounded rax
  exploration with its evidence accessors, WARBIRD diagnostics, semantic MBA
  analysis, the MBA rule registry, and execution recordings. See
  [IDC Orchestration](#idc-orchestration).

## Requirements

- IDA Pro 9.4 or 9.5 with the Hex-Rays decompiler. The build requires SDK `IDA_SDK_VERSION` `940` (the oldest supported IDA). That binary connects to both decompilers.
- CMake 3.27+
- Ninja build system
- Rust stable toolchain with Cargo
- IDA SDK (set `IDASDK` environment variable)
- Git
- macOS 13.3+ on Apple hosts (the default deployment target; the bundled Z3 4.16's C++20 formatting path requires it — set `CMAKE_OSX_DEPLOYMENT_TARGET` to override)

Optional, per target:

- Docker — only for Linux builds from a non-Linux host
- LLVM (`clang-cl`, `lld-link`, `llvm-lib`, `llvm-rc`) plus an xwin sysroot (`XWIN_ROOT`) — only for Windows cross-builds

## Building

```bash
# Set your IDA SDK path
export IDASDK=/path/to/idasdk

# Materialize pinned source dependencies
git submodule update --init --recursive

# Build the plugin
make build

# Or manually with CMake
mkdir build && cd build
cmake .. -G Ninja
ninja
```

The build fetches and statically links Z3. rax is pinned as the `vendor/rax`
git submodule and is also linked statically; initialize it with
`git submodule update --init --recursive` after cloning. Neither a separate Z3
installation nor a rax shared library is required. Cargo must have the Rust
target matching the CMake target (for example, `rustup target add
aarch64-apple-darwin`). Configuration fails if the submodule is missing or is
checked out at a revision other than the repository pin, or if its worktree is
dirty.

### Windows Cross-Compile With Clang

Windows builds can be cross-compiled with `clang-cl` targeting
`x86_64-pc-windows-msvc`; no MinGW GCC toolchain or GitHub Windows runner is
required. This remains a local and manually-dispatched compatibility build;
published Windows release artifacts are compiled natively with MSVC.

```bash
# Prepare an xwin CRT/SDK sysroot once
xwin --accept-license splat --output /path/to/xwin

# Point the build at the sysroot and configure/build
export XWIN_ROOT=/path/to/xwin
cmake --preset windows-clang-release
cmake --build --preset windows-clang-release

# Or via Makefile
make build-windows-clang
```

This preset expects LLVM tools (`clang-cl`, `lld-link`, `llvm-lib`, and
`llvm-rc`) to be available in `PATH`.

### Build Every Platform From One Command

On macOS, `make all-platforms` now builds:

- an arm64 macOS plugin at `out/artifacts/chernobog_macos-arm64.dylib`
- an x86_64 macOS plugin at `out/artifacts/chernobog_macos-x86_64.dylib`
- a Linux x86_64 plugin at `out/artifacts/chernobog_linux-x86_64.so`
- a Windows x86_64 plugin at `out/artifacts/chernobog_windows-x86_64-clang.dll`

```bash
export IDASDK=/path/to/idasdk
export XWIN_ROOT=/path/to/xwin
make all-platforms
```

Notes:

- Linux builds run in Docker on non-Linux hosts and require `docker`.
- The local all-platform command uses the `clang-cl` + `xwin` flow above.

GitHub Actions builds native Linux ARM64, Windows x86-64, and Windows ARM64
release artifacts. Windows releases use the Visual Studio generator and MSVC
on native Windows runners, and CI verifies both the PE machine type and the
base IDA 9.4 register-finder import. Unix builds retain the current IDA 9.4 SDK
patch and its matching runtime stubs; the ABI-compatible base SDK pin is
Windows-specific. The ARM64 jobs select
`aarch64-unknown-linux-gnu` and `aarch64-pc-windows-msvc`, respectively. Unix
CI runs the portable CTest suite; the macOS x86-64 job uses the native
`macos-15-intel` runner instead of executing its tests through Rosetta. Windows
CI disables the tests because the SDK checkout does not include the IDA runtime
DLL required by the catalog test executable.

## Installation

```bash
# Automatic installation to ~/.idapro/plugins
make install
```

On macOS, `make install` also ad-hoc codesigns the copied dylib
(`codesign -s - -f`), replacing any existing signature.

Or manually copy the built plugin. The ida-cmake build writes the plugin into
the IDA SDK's plugin directory (`$IDASDK/bin/plugins`, `$IDASDK/src/bin/plugins`
for the GitHub SDK layout, or `$IDABIN/plugins` when the `IDABIN` environment
variable is set) as `chernobog.dylib`/`.so`/`.dll` (no `64` suffix):
- macOS: `$IDASDK/bin/plugins/chernobog.dylib` → `~/.idapro/plugins/`
- Linux: `$IDASDK/bin/plugins/chernobog.so` → `~/.idapro/plugins/`
- Windows: `$IDASDK\bin\plugins\chernobog.dll` → `%APPDATA%\Hex-Rays\IDA Pro\plugins\`

The windows for evidence and for execution recordings are written in Python. They
are beside the built plugin, and belong into the same directory:
`chernobog_evidence.py`, `chernobog_trace_view.py` and the directory
`chernobog_trace`.

Plugin discovery order is not treated as decompiler availability. If Chernobog
loads before the Hex-Rays dispatcher is ready, it logs a waiting message and
retries from loader/database notifications plus a bounded deferred GUI timer.
Manual invocation also retries activation.

## Usage

### Quick Start

1. Open a Hikari-obfuscated binary in IDA Pro
2. Navigate to an obfuscated function and open it in the decompiler (F5)
3. Right-click in the pseudocode view and select **"Deobfuscate (Chernobog)"**
   - Or press `Ctrl+Shift+D`
4. The function will be reanalyzed with obfuscation removed

### Runtime Settings

Right-click in pseudocode and select **Runtime settings... (Chernobog)**.
The dialog separates automatic deobfuscation from RAX emulation. RAX can be
disabled while static MBA rules, SMT synthesis, and other static passes run.
It also exposes RAX run/time/instruction limits, SMT MBA synthesis, affine
reconstruction, the MBA backend, forwarding-wrapper inlining, verbose logging,
writable-data constants, and bounded stack-object recovery.
**Apply** updates the running plugin and refreshes the current function;
**Cancel** leaves the settings and pseudocode unchanged.

These settings apply to the current IDA process and reset when it closes.
Writable-data modes assume admitted bytes retain their initial values.
Bounded stack-object recovery assumes exposed frame objects cannot access
unrelated frame objects. See the [recovery contracts](docs/hikari-state-recovery.md).
Scripts can open the same dialog with `chernobog_settings()` in IDC.

For static processing without emulation, enable **Automatic deobfuscation**,
disable **RAX emulation**, and enable **SMT MBA synthesis** as needed. RAX policy
changes cancel outstanding work and discard its transient evidence. The fast
MBA rule pass remains active independently of SMT synthesis.

### Automatic Mode

Set the environment variable `CHERNOBOG_AUTO=1` to automatically run bounded
rax emulation and deobfuscate functions when they are submitted to Hex-Rays.
Set `CHERNOBOG_RAX_ENABLED=0` to keep automatic static processing without RAX
emulation. This option and RAX limits can be changed in the runtime dialog.
When the variable is unset, auto mode can also be enabled by creating an empty
`~/.chernobog_auto` marker file; an explicit `CHERNOBOG_AUTO` value (including
`0`) overrides the marker. With auto mode disabled, native IDA and early
Hex-Rays analysis enrichment remains active, while emulation and deobfuscation
require the explicit rax and **Deobfuscate (Chernobog)** actions.

### Analyze Without Modifying

To see what obfuscation types are present without making changes:
1. Right-click and select **"Analyze obfuscation (Chernobog)"**
   - Or press `Ctrl+Shift+A`
2. Check the IDA output window for the analysis results

Detection flags are structural candidates, not transformation counts. A
candidate for which no guarded rewrite matches is reported as `No
transformations applied`. When rewrites do apply, the total is the sum of the
nonzero per-pass lines; zero-valued categories are omitted.

### Explore the Current Function With rax

In automatic mode, every function submitted to Hex-Rays reuses fresh rax
evidence or performs one bounded synchronous exploration of that function.
This includes interactive navigation, API/background decompilation, and
decompile-all. Exploration remains sequential and scoped to the function
Hex-Rays is currently processing; callees are not recursively emulated and
Chernobog does not independently enumerate the database. Cached pseudocode
navigation is covered even when Hex-Rays reuses a cfunc without rebuilding its
flowchart.
Consensus NUL-terminated runtime strings are materialized as transient literals
in the current pseudocode; the rax projection itself does not copy final-memory
bytes into the IDB.
Selected AArch64 numeric CFString address stores retain their exact address and
integer type while displaying a temporary use-site comment linking the current
IDB header to the observed final payload bytes. This requires an exact native
address-construction pattern, header layout, and runtime fact; see
[numeric CFString validation](tests/NUMERIC_CFSTRING_DISPLAY.md).

Open the function in pseudocode and press `Ctrl+Shift+E`, or select **Explore
current function with rax** from the pseudocode popup. Chernobog snapshots and
explores only the displayed function plus its mapped memory context; it does
not enumerate or emulate every function. Use **Show current-function rax
evidence** for decoder/SMIR, concrete path, branch, indirect-target, memory, and
Z3 cross-check evidence. Application-mode execution models bounded imports,
stops before unknown external code, and treats synthetic Objective-C entry
state or host summaries as exploratory rather than proof-complete. Use
**Cancel current-function rax exploration** to stop queued runs. With
`CHERNOBOG_AUTO=1`, automatic text/batch decompilation explores every function
without an address variable.
For a standalone explicit batch exploration, set `CHERNOBOG_RAX_BATCH_EA` to an
address inside the target function and invoke the plugin with argument
`0x524158` (ASCII `RAX`). The complete report semantics, capability boundaries,
and configuration are in [`RAX_HYBRID.md`](RAX_HYBRID.md).

An analogous analysis-only probe exists for control-flow flattening: set
`CHERNOBOG_CFF_BATCH_EA` to an address inside the target function and invoke the
plugin with argument `0x434646` (ASCII `CFF`) to generate uncached `MMAT_LOCOPT`
microcode, run the flattening detector, and print its verdict to the output
window. No mutation components are enabled, so it reports detector behavior
without applying any deobfuscation.

### Read Execution Recordings

`chernobog-trace` reads what rax has recorded while it ran a program or a whole
machine (`rax-user --record run.rxt program`, `rax --record boot.rxt ...`). It
needs neither IDA nor rax. The plugin answers
[the same questions for a database](#attach-recordings-to-a-database).

```bash
cmake -S src/trace -B build-trace && cmake --build build-trace --config Release

chernobog-trace inspect run.rxt                      # contents, and how it ended
chernobog-trace stats run.rxt                        # code and memory used, size
chernobog-trace verify run.rxt                       # check digests, restore everything
chernobog-trace events run.rxt --limit 100           # instructions in their order
chernobog-trace events run.rxt --address 0x401200    # every execution of one address
chernobog-trace events run.rxt --address 0x401200 --count
chernobog-trace events run.rxt --before 5000 --changes rax --limit 1
                                                     # what set RAX before event 5000
chernobog-trace events run.rxt --writes 0x7ff0:0x8000
                                                     # what wrote to this memory
chernobog-trace events run.rxt --type system-call    # what called the system
chernobog-trace events run.rxt --return-of 1200      # where the call at event 1200
                                                     # had returned
chernobog-trace registers run.rxt --event 1200       # registers before and after it
chernobog-trace memory run.rxt --event 1200 --address 0x7ff0:0x8000
                                                     # what this memory had before it
chernobog-trace memory run.rxt --event 1200 --address 0x7ff0:0x8000 --uses write \
    --before 1200 --limit 1                          # what wrote to it last
chernobog-trace values run.rxt --address 0x401200 --of eax
                                                     # what EAX had there, and how often
chernobog-trace calls run.rxt --at 1200              # the callers of event 1200
chernobog-trace calls run.rxt --address 0x401200     # how execution came to a function
chernobog-trace calls run.rxt --count                # how often each call was made
chernobog-trace coverage run.rxt --format csv        # executed addresses with counts
chernobog-trace coverage run.rxt --ranges            # the same, joined to ranges
chernobog-trace coverage run.rxt --first             # with the first event of each
chernobog-trace contexts run.rxt                     # guest threads or CPUs
chernobog-trace spaces run.rxt                       # address spaces and their processes
chernobog-trace modules run.rxt                      # loaded images
chernobog-trace events run.rxt --module 2 --address 0x1200
                                                     # by offset in an image
chernobog-trace windows run.rxt                      # recording windows
chernobog-trace export run.rxt -o run.jsonl          # all events (or --format csv)
```

A recording can be limited to the part that matters. The rest of the run then stays
fast, and `inspect` tells how many instructions were left out and why the recording
ended. Offsets count from the first byte of an image, wherever it is loaded:

```bash
# From one instruction of a library until it reaches another one, up to 100 times
rax-user --record run.rxt --record-module libexample.so \
    --record-start-offset 0x1200 --record-end-offset 0x1290 \
    --record-repeat --record-max-windows 100 program
# Five million instructions of a kernel, from one of its functions on
rax --record boot.rxt --backend emulator --arch x86-64 --kernel bzImage \
    --record-module vmlinux --record-start 0xffffffff81659240 \
    --record-limit 5000000
```

With `--record-module`, the recording of a machine knows where this image is, so that
it fits a database of the same file. Without it, the address has to be chosen
[by hand](#attach-recordings-to-a-database).

`--format` selects `text`, `json`, `jsonl` or `csv`. JSON results have a `schema`
number, and `next` tells where to go on (`--from` or `--before`) when `--limit`
cut the result. `export` has no limit and needs little memory. A file gets its
name only when it is finished. `chernobog-trace --help` lists the other options
and the exit status. The same input always gives the same output.

The filters by registers and memory (`--changes`, `--reads`, `--writes`,
`--accesses`) need a recording that has every such change. For others they fail
with their own exit status instead of finding nothing. The same holds for a
`--type` that the recording does not tell, for `--module` and `--space` when it does
not have modules or address spaces, and for `--process` when it does not have the
processes of an emulated operating system. Registers can have any of their usual
names. That of a part, such as `eax`, stands for the whole register here.

`flow` is the type of an instruction. For a branch, `target` is where it really
went, and `taken` tells whether a conditional one jumped. `before` and `after`
list what happened next to an instruction: system calls and their results,
signals and exceptions, another thread or CPU that went on, changes of modules,
memory maps, address spaces and privileges, and places where execution was left
out. For a machine they also have changes of physical memory by devices, and the
places of pages that an instruction uses for the first time. When another thread
goes on after an instruction, `after` has what still happened to its own thread.
Everything else comes `before` the next instruction. `after_gap` is true when
instructions were left out right before this one, although the window went on.
Between two windows anything can have run, so that `before` tells where a new one
starts.

`--return-of` and `--call-of` find the other end of a call by the addresses of
the call and of the instruction behind it. A recursive function that was left in
another way, as with `longjmp`, can make them find the return of an outer call.
If it is not clear how execution came to the end of the call, or if a part was
left out, they find nothing and say why. For the kernel of a machine the result is
marked as not certain, because a CPU can go on with another thread, which the
recording does not show.

`coverage` counts in `executions` how often an instruction was started, and in
`retired` how often it completed. The others faulted, or were undone and ran
again. `retired` is missing when the recording does not tell. `versions` is more
than one where different code or modes ran at an address.

`modules` has one row for each image and address, so an image that is loaded again
gets another number, and a forked process has its own copies. With `--module`,
addresses of instructions count from the first byte of the image, and `coverage`
adds up what ran at the same offset, wherever the images were. An address space
belongs to a process, which gets another one when it runs another program. For a
machine it stands for the translation tables that a CPU used. These do not tell
which process of the guest ran, so no process is shown.

A recording says which kinds of data it has. Everything else is shown as
unavailable (`null` in JSON), never as zero: for example, `registers: {}` means
that an instruction changed no register, and `registers: null` that registers
were not recorded.

The older traces of rax can be read as well. Every command converts them in
memory, unless `index` has put the result into the cache. `import` writes it to a
file of its own.

```bash
chernobog-trace import trace.txt -o trace.rxt
chernobog-trace index trace.txt                      # later commands start faster
chernobog-trace cache                                # what is in the cache
chernobog-trace cache --remove-stale                 # drop missing and changed files
```

The cache contains only what can be made again: converted traces, and summaries
of traces and recordings. It is in the user's directory for caches, or in the
directory that `--cache` or `CHERNOBOG_TRACE_CACHE` names. An entry belongs to the
contents of a file. It is therefore found when the file was moved, and not used
when the file was changed. An interrupted `index` leaves the cache as it was. No
command changes or deletes a recording or an older trace.

| Source | What it has | What it does not have |
|---|---|---|
| `rax-user --trace` | Addresses and bytes of instructions; threads only when they ran in parallel | Registers and memory; whether an instruction completed; the mode of 32-bit Arm code, except where only Thumb is possible |
| `rax --trace` (x86) | Instructions, and changes of eight general registers, the flags and XMM0 to XMM15 | R8 to R15; memory; instructions that the emulator did not log |
| `rax-user --mem-trace` (x86) | Addresses of instructions, and their memory accesses with up to eight bytes of the contents; what was mapped when a thread started | Bytes of instructions; registers; when maps changed, and whether they were shared |

No older trace says that one line directly follows the one before it, or whether
its end is the end of the program. Converted recordings therefore never claim
either. The flags in `rax --trace` can be older than their instruction. Lines and
records that are not understood are counted, reported and marked as gaps.

### Attach Recordings to a Database

The plugin finds the program of the current database in a recording, and then
speaks of it with the addresses of the database, wherever the program was loaded
and wherever the database has been moved to.

**Chernobog → Execution Traces** lists the recordings of the current database.
*Import* opens recordings and older traces, and *Attach* offers those that other
databases use. They load in the background, and loading can be cancelled. For the
selected recording, the tabs show and change

- its name, tags and notes, with what it has recorded and whether it is complete,
- where the program of the database is in it,
- the window, process, thread or CPU and the events that are used,
- the modules that were loaded.

*Activate*, or a double click, chooses the recording that everything else uses.
*Cache* shows what was derived from recordings, and removes it. *Timeline* opens
[the executed instructions](#browse-the-execution-timeline) of the selected one.

Scripts can do the same:

```python
import ida_expr, ida_idaapi, json

def trace(name, *arguments, **options):
    texts = [json.dumps(argument, ensure_ascii=False) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    value = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(
        value, ida_idaapi.BADADDR, "chernobog_trace_%s(%s)" % (name, ", ".join(texts)))
    if error:
        raise RuntimeError(error)
    return json.loads(value.c_str())

number = trace("import", "/path/to/run.rxt")["recording"]   # loads in the background
print(trace("status", number, wait=60000)["mapping"])       # verified
trace("events", 0, address=here(), limit=10)["rows"]        # 0 is the active recording
trace("events", 0, address=here(), count=True)["count"]
trace("coverage", 0)["rows"]                                # executed addresses
trace("coverage", 0, ranges=True)["rows"]
```

All functions return JSON. An answer has either `error`, with a `code` and a
`message`, or `status` and `mapping` before its other members. Numbers in options
can also be text such as `"0x401200"`. Unknown options are errors.

| `mapping` | Meaning | Questions about the program |
|---|---|---|
| `verified` | A module has the digest of the input file, or its build ID, UUID or PDB ID | Answered |
| `manual` | You chose the module or its address with `chernobog_trace_select()` | Answered |
| `ambiguous` | Several processes or address spaces ran the program | Choose `spaces`, or `all_spaces` |
| `unmapped` | No module is the program. A module that only has its name is a suggestion. | Choose `modules` or `base` |
| `stale` | The recording was changed after it was attached | Import it again |

Questions about everything else in the recording are always answered. The bytes
that ran are compared with the database: `code` is `same`, `relocated` (only
fixups differ), `different` or `unknown`, and rows of events then have both
versions. An address space of a machine is never presented as a process. Rows of
events have `database_address` for the instruction, and `database_target` for
where a branch went; both are `null` outside of the program. `revision` in
`chernobog_trace_list()` grows whenever something about the recordings of the
database has changed, except for the progress of loading.

| Function | Options |
|---|---|
| `chernobog_trace_import(path, options)` | `temporary`: forget it with the session |
| `chernobog_trace_status(recording, options)` | `wait`: milliseconds until it should be loaded |
| `chernobog_trace_select(recording, options)` | `modules`, `base`, `spaces`, `all_spaces`, or `automatic` to drop them. `window`, `lane`, `context` and `events` (`"100:200"`, `"100:"`) limit later questions, `everything` ends that. `keep_active`: change it without making it the active one. |
| `chernobog_trace_describe(recording, options)` | `name`, `tags` (a list), `notes` |
| `chernobog_trace_events(recording, options)` | Filters. `from` or `before`, `limit`, `count`. Or only `return_of` or `call_of` with the number of an event: the other end of a call, with `certain` and a `reason` if it is not |
| `chernobog_trace_coverage(recording, options)` | Filters. `from`, `limit`, `count`, `ranges`, `first`: the first event of each address, `recorded`: addresses of the recording instead of the database. `functions`: the [functions of the database](#coverage-of-functions) instead of addresses, with `unobserved` also those that did not run. Several recordings can be [put together](#coverage-of-several-recordings) |
| `chernobog_trace_registers(recording, options)` | `event`: the registers [before and after it](#registers-and-memory-at-an-event), with their `parts` |
| `chernobog_trace_memory(recording, options)` | `event`, and `address` in the database, `recorded_address`, or `physical_address` of a machine: what the [memory](#registers-and-memory-at-an-event) had there. `size`: 16 bytes if it is missing, and at most 65536. `moment`: `"before"` or `"after"`. `pointers`: which numbers of 4 or 8 bytes lead to the database. Or `uses`, with `from` or `before`, and `limit`: what used it |
| `chernobog_trace_values(recording, options)` | `address` or `recorded_address` of an instruction, and `of`: what has the [values](#observed-values); or `places`, a list of such pairs. Filters. `from`, `limit`; or `history` with `from` or `before`, and `limit` |
| `chernobog_trace_calls(recording, options)` | `at`: the [callers](#recorded-calls) of an event. `by`: what the invocation with this number called. `address`, `recorded_address`, `program` or `module`: how execution came to this code. `count`: how often each call was made, with `functions` between functions of the database, and with `site`, `recorded_site`, `site_program` or `site_module` for where the calls are. `values`: also arguments and results. `from`, `limit` |
| `chernobog_trace_annotations(recording, options)` | Shows [notes in the pseudocode](#notes-in-the-pseudocode). `mode`, `filter`, and `event` for the mode `historical`. Without options, it only answers what is shown |
| `chernobog_trace_notes(recording, options)` | `function`: an address in it. `mode`, `filter`, `event`: the same notes as text |
| `chernobog_trace_variables(recording, options)` | `function`: its variables, and where their values can be observed |
| `chernobog_trace_overlay(recording, options)` | Shows coverage as [colors in the windows](#show-coverage-in-the-windows-of-ida) of this database. `coverage`: an object with the options of `chernobog_trace_coverage` for the choice of recordings and executions. `colors`, `palette`, `opacity`, `unobserved`, `views`, `background`; `off` |
| `chernobog_trace_bookmarks(recording, options)` | `set`: an event or a list, with `name`, `note`, `color` (`"#80c0ff"`) and `group`; `remove`: events; `remove_group`. `export` adds an object that `import` takes for the same recording, also on another computer. An event that has another bookmark already keeps it, unless there is `replace` |
| `chernobog_trace_cache(options)` | `remove` with the `key` of an entry, `remove_stale` or `remove_all`; recordings are never removed |

The filters are `address` (`"0x401200"`, or `"0x401200:0x401300"` without the last
one, or a list) and `program` for the program of the database, or
`recorded_address`, `module` and `space` for anything in the recording; `reads`,
`writes`, `accesses`, `changes`, `type` and `process` as in `chernobog-trace`; and
`window`, `lane`, `context` and `events`. With `everything`, the limits from
`chernobog_trace_select()` do not apply.

Attached recordings and their choices are remembered for the file of the
database, outside of it: in the user's directory for data, or in the file that
`CHERNOBOG_TRACE_WORKSPACE` names. Names, tags, notes and bookmarks are there,
too. They belong to the recording, so that every database that uses it has them.
The database itself is not changed. Each open database has recordings of its own.
When a file is missing, another file with the same contents that was used before
takes its place, or the converted copy of an older trace in the cache.

#### Registers and memory at an event

A recording with registers and memory (`--record-profile standard`, which is the
default of current RAX versions) can tell what an instruction found and what it left
behind. `chernobog-trace registers` and `chernobog-trace memory` answer the same as
these functions:

```python
trace("registers", 0, event=1200)["rows"]                   # before, after, set
trace("memory", 0, event=1200, address=here(), size=64)     # as the program had it
trace("memory", 0, event=1200, recorded_address="0x7ffff7ffe9e0", moment="after")
trace("memory", 0, event=1200, physical_address="0x1a50000")  # of a machine
trace("memory", 0, event=1200, address=here(), uses="all")  # what used it, see below
```

With `parts` (`--parts`), each register also has its `usual` name, such as `a0` for
`x10`; its `parts` with a name of their own, such as `eax` and `ah`; and the
`fields` of `rflags`, `pstate`, `cpsr` or `fcsr`, such as `ZF`, with what they mean.
`database_before` and `database_after` tell where a register points to in the
database. Unknown digits of a value are shown as `?`.

Memory comes in rows of bytes about which the same is known. Nothing is ever shown
as zero because it is missing:

| `source` | Where the bytes come from |
|---|---|
| `write`, `read` | The instruction at the event `from` wrote or read them |
| `change` | Something else than an instruction stored them before the event `from`, such as a system call or a loader |
| `contents` | The recorder had them before the event `from`, at a checkpoint or because the memory was new |
| `later-read`, `later-contents` | The event `from` reads them later, or the recorder had them later, and nothing has changed them until then |

| `missing` | Why there are no bytes |
|---|---|
| `unseen` | The recording has nothing about this memory |
| `left-out` | Execution was left out before the event `from`, and nobody has used the memory since |
| `changed` | Something changed the memory, but the recording does not have the new contents |
| `no-page` | The recording does not tell where the machine had this page in physical memory |
| `device` | A device answers at this address of the machine, so there are no contents |

In the recording of a machine, the rows also have the `physical_address` of the
bytes. Their contents then come from every address through which the machine has
used the same physical memory, in all of its address spaces, and from what devices
have stored there. A page has a place from the first time that an instruction uses
it with the current translation tables.

`mapped` is what a program had mapped at the address, with the event `from` which it
was there and the one `until` which it stayed the same. That event is `null` when
nothing has changed it later.

With `pointers=8` (or 4), the bytes are also read as addresses, one after the other
from the first byte. The answer then has `pointers` for those that are in the image
of the program: the `offset` of the number and the `database_address` it leads to.

`uses` (`--uses`) lists what used this memory instead of what it had: each `read`
and `write` of an instruction, each `change` by something else, and each `gap`,
where instructions were left out and more uses are possible. It takes one of these,
several, or `all`. The list has the whole lane of the event in its order. `from`,
`before` and `limit` choose a part of it, so `before=event, limit=1, uses="write"`
finds the last write before an event. A row has the whole access, which can be
larger than the range. `complete` is false when others can have used the memory
without a trace, as for the bytes that are not `certain`.

Without checkpoints, only memory is known that instructions or the system have used.
`--record-profile full` makes one at the start of each recording window. It has all
memory, apart from what a program shares with others and from pages of files that it
has not used yet. `--record-checkpoint 1000000` makes another one after every million
instructions, so that long recordings are searched faster. `before` in the results
of `events` lists what a checkpoint has: `contents` for its memory, and
`system-registers` for registers of a machine such as `cr3`, which are known only
there.

Bytes are `certain` when the instruction at the event used them itself, or when the
recording has everything that changes memory. That is not so for memory that other
processes share, for recordings without `external-writes` among the contents that
`inspect` lists, and for traces that were imported. For registers, `certain` is
about all of them. Memory is that of the address space in which the instruction ran.

#### Observed values

`chernobog-trace values` and `chernobog_trace_values()` tell which values something
had whenever an instruction ran, and how often each of them occurred:

```python
trace("values", 0, address=here(), of="eax")["rows"]        # value, count, percent, first
trace("values", 0, address=here(), of="next")               # where a jump or call went
trace("values", 0, address=here(), of="read[rbp-8,4]", history=True)  # event by event
trace("values", 0, places=[{"address": 0x401200, "of": "rdi"},
                           {"address": 0x401380, "of": "rdi"}])       # counted together
```

| `of` | What has the value |
|---|---|
| `eax` | A register, or a part of one, when the instruction starts |
| `xmm0[8,4]` | Its 4 bytes that follow the first 8 |
| `eax:after` | The same when the instruction has completed |
| `eax:returned` | The same when a call has just returned to the instruction, so that this is a result of the call in front of it |
| `read`, `write` | The only read or write of the instruction. `read:1` is the second one; they count from 0. |
| `read-address`, `write-address` | Where this memory is, also with a number |
| `read[rbp-8,4]`, `write[0x404040,4]` | Memory with this address and size, as far as the instruction uses it. The register has the value that the instruction finds. An address without a register is one of the database, like `address`. |
| `next` | The address of the next instruction of the thread or CPU |

Not every execution has a known value, so the answer counts four cases. `known`
values are in the rows, and percentages are shares of them. `unknown` ones existed,
but the recording does not have them, or the instruction has several such accesses
and nothing tells which one is meant. In `absent` cases the instruction did nothing
of the kind, for example because it faulted. `different` counts executions of other
code than the database has at the address; their values are not used.

`lowest` and `highest` compare the values as unsigned numbers, `lowest_signed` and
`highest_signed` as signed ones of `size` bytes. `distinct` is missing when there
are more than 65536 different values. They are not listed then, but everything else
is still right. `database_address` is the address in the database when the value is
one of the program. In the image of the program, targets of `next` are an `offset`
from its first byte, so that they are the same wherever it was loaded.

#### Notes in the pseudocode

`chernobog_trace_annotations` shows what a recording tells about the lines of
decompiled functions, as comments behind them:

```c
__int16 __fastcall sub_6C90(__int64 a1, int a2)  // entered 2 times · a1 unk_2BA60 × 1 · unk_2BB60 × 1 · a2 29 × 1 · 285 × 1
  if ( *(_WORD *)(a1 + 2) != 0 )  // True 1 · False 1
      v2 = *(unsigned __int16 *)(a1 + 4 * v6 + 6);  // 0–65535
      if ( v2 == v10 && v9 < v4 )  // True 203 · False 113
          --v9;  // 0 × 101 · 1 × 25 · 2 × 6
```

*Notes in the pseudocode* in the Chernobog menu and in the context menu of the
pseudocode turns them on and off. *The past of the current event* follows the event
that the [windows about the recording](#follow-registers-memory-and-values) show.
From a script:

```python
trace("annotations", 0, mode="standard")                    # show notes
trace("annotations", 0, mode="standard", filter={"context": 3})      # of one thread
trace("annotations", 0, mode="historical", event=1200)      # as it was at an event
trace("annotations", 0, mode="off")
trace("notes", 0, function=here())["lines"]                 # only tell them
trace("variables", 0, function=here())["rows"]              # where to find values
```

| `mode` | Notes |
|---|---|
| `minimal` | How often each line ran |
| `standard` | Results of conditions, calls, and values that variables, arguments and memory got |
| `detailed` | All of these, also what is read from memory, with the place of each value in the machine and the first and last event |
| `historical` | For every line the last time that it ran up to `event`, and the values that it had then |
| `off` | None, as without a recording |

The notes are only in the text and never in the database, and they disappear with the
recording. A hint shows more about the notes of a line under the mouse, such as the
most frequent values with their events. When reading takes longer than a moment, the
text appears without notes first. A `filter` has the filters of
`chernobog_trace_events()`, apart from those that choose addresses.

A note is only there when it is certain what it is about. The decompiler does not tell
where every value of its text is in the machine, and compilers move, share and remove
code. So a condition has no note when it is unclear what one of its jumps means, and
an assignment has none when several instructions could have made the value, or when
the variable is only a part of a register. No note therefore never means that
something did not happen. `not observed` means that the line did not run in this
recording, not that it never can. Executions of other code than the database shows
are not counted.

In `standard` mode, addresses without a name are only in the hint. `variables` lists
the variables of a function with their `location` and their `definitions`. Each of
them has the instruction at which the variable gets a value, and `of` for
`chernobog_trace_values()`, or a `problem` that tells why this value cannot be
observed. With `address_taken`, other code can change the variable, too.

#### Recorded calls

`chernobog-trace calls` and `chernobog_trace_calls()` tell which functions called
each other:

```python
trace("calls", 0)["rows"]                          # where threads began
trace("calls", 0, at=1200, values=True)["rows"]    # the callers of event 1200
trace("calls", 0, by=17, limit=50)["rows"]         # what invocation 17 called
trace("calls", 0, address=here())["rows"]          # how execution came to this address
trace("calls", 0, count=True, functions=True)["rows"]          # the call graph
trace("calls", 0, count=True, address=here())["rows"]          # its callers
```

An *invocation* is a function from its call until execution came back behind the
call. Each one has a number that the same recording always gives it, the event of the
call, of its `first` and `last` instruction, and of the `next` one of its caller. It
counts all its `instructions`, its `own` ones without those of what it called, and
the `calls` that it made. `kind` is `call`; `start` when the recording does not have
the call; `system` for a call of the system of a machine that is not an exception;
or `handler` for signals, exceptions and interrupts. When a function jumps to another
one at its end, that is still the same invocation, and `address` shows it as
`entered` with a `jump`. `reached` is where a call went on with one of its first
instructions, as import stubs do.

| `end` | How the invocation was over |
|---|---|
| `returned` | Execution came back behind the call |
| `left` | It went on elsewhere and never came back, as after `longjmp` |
| `left-out` | Instructions are missing in the recording before it could come back |
| `ended` | The thread or process ended, or it ran another program |
| `unfinished` | The recording ended |

All of this follows from the addresses to which execution came, and from the stack
pointer where the recording has registers. When it allows more than one explanation,
the invocation is not `certain` and `reason` tells why. Without registers this is so
for the calls of a system that switches between threads. `mixed` means that something
in the invocation returned to a place from which nothing is known to have been
called. A recording must tell which instructions followed each other, which those
from `--record` do and older traces do not.

With `values`, rows have the `arguments` and the `result` that the type of the
function in the database describes, as far as they are in one register or on the
stack and the recording has them. A function that the emulator carried out itself has
its name in `emulated`. `count` has the instructions that made calls, and what they
called. Observed calls are never added to the cross-references of the database.

#### Coverage of several recordings

The first argument of `chernobog_trace_coverage` is 0 when the options name the
recordings. Their executions are added up by the address in the database, however
the program was loaded in each of them.

```python
trace("coverage", 0, recordings=[1, 2, 3])["rows"]          # what any of them ran
trace("coverage", 0, all_recordings=True, shared=True)      # what all of them ran
trace("coverage", 0, recordings=[1, 2], without=[3])        # what only 1 or 2 ran
trace("coverage", 1, without=[2, 3], first=True)            # the same for one, with
                                                            # its first events
```

`recordings` in a row tells how many of them have the address. In the answer it
lists each recording with its own counts and state; one that is `partial` can have
run more than it shows. `all_recordings` takes those whose `mapping` is `verified`
or `manual`, and `unusable` tells why others were left out. The limits that were
set with `chernobog_trace_select()` apply to each recording. Other limits by
windows, events, threads, processes or modules mean something else in every
recording, and are refused.

#### Coverage of functions

```python
trace("coverage", 0, functions=True)["rows"]                # functions that ran
trace("coverage", 0, functions=True, unobserved=True)       # and all others
```

A row has the `address` and `size` of a function with all of its parts; `covered`,
the bytes of instructions that ran; `addresses`, their number; `entries`, how
often the first instruction ran; `executions`, `retired` and, with `first`, the
first event of all instructions together. `different` counts addresses at which
something else ran than the database shows. These say nothing about the function
and are in none of the other numbers. `functions` in the answer is the number of
all functions of the database.

#### Show coverage in the windows of IDA

`chernobog_trace_overlay` colors the disassembly, the graph, the pseudocode and
the list of functions.

```python
trace("overlay", 0, coverage={}, colors="observed")         # what ran at all
trace("overlay", 0, coverage={}, colors="frequency")        # how often
trace("overlay", 0, coverage={"events": "5000:9000"})       # in a part of it
trace("overlay", 0, coverage={"process": 102})              # in one process
trace("overlay", 0, coverage={"recordings": [1, 2, 3]})     # in any recording
trace("overlay", 0, coverage={"recordings": [1, 2, 3], "shared": True})     # in all
trace("overlay", 1, coverage={"without": [2, 3]})           # only in the first one
trace("overlay", 0, coverage={}, colors="first")            # in which order
trace("overlay", 0, palette="cividis", opacity=30)          # only another look
trace("overlay", 0, off=True)
```

The colors are only drawn. Nothing is stored in the database, and an instruction,
a node, a function or a line of pseudocode that has a color of its own keeps it:
a small mark at the start of the line, or bold text in the list of functions,
tells about the coverage instead.

| `colors` | |
|---|---|
| `observed` | One color for what ran, and another one for code that was not observed, unless `unobserved` is false. Not observed does not mean that it never runs. |
| `frequency` | A color between those of `palette` for the number of executions that completed, on a logarithmic scale up to the greatest number |
| `first` | A color for the place of the first event among the first events of all addresses. It needs a single wanted recording, because the events of several ones have no order. |

Two more colors have a fixed meaning: `attempted` when no execution completed, and
`different` when something else ran than the database shows. An answer lists them
in `meaning`, and in `scale` some numbers with their colors. The palettes
`viridis`, `cividis`, `plasma` and `grays` get brighter from the first color to
the last one, so that people who do not see all colors can use them; `palettes`
under `look` in the answer has their colors. A list of 2 to 16 colors such as
`["#202060", "#ffe060"]` is possible, too. `opacity` is a number from 5 to 95, or 0
for one that keeps text legible, which is `automatic` in the answer. `background` is
the color behind the text, such as `"#202020"`: with it, all colors differ from the
background, and the list of functions can have them, because its colors cannot be
transparent. `views` limits the windows to some of `disassembly`, `pseudocode` and
`functions`.

A line of pseudocode has the color of the instructions that its statement was
made from, and the highest number of them. When two statements were made from the
same instructions, a recording cannot tell which of them ran, and both only have
the small mark. Statements without instructions of their own, such as `break`,
have no color.

The colors follow the recordings: another scope, an address space or a file that
was read again changes them after the next question. When they cannot be shown any
longer, `shown` is false and `problem` tells why. Without options, the function
only answers what is shown.

### Browse the Execution Coverage

**Chernobog → Execution Coverage** lists the functions of the database with how much
of them ran, and chooses the colors for the windows of IDA. It opens below the
disassembly.

*What ran in* chooses the executions:

| Choice | Observed in |
|---|---|
| The active recording | All of it, or the part that was selected for it |
| A part of the active recording | A window, or a range of events. *Current* takes the current event of the timeline. |
| One process, thread or CPU of it | The one that you choose |
| Any of the checked recordings | At least one of them |
| Each of the checked recordings | All of them |
| Only the checked recordings | At least one of them, and none of the others |

Only recordings whose place in the database is known can be checked.

*Colors show* whether code ran, how often, or when it ran first. The last one needs
a single recording. The line below explains the colors. Code that was *not observed*
did not run in these recordings, which does not mean that it never runs. The palettes
get brighter from the least to the greatest number; *Choose colors…* makes one of
your own. An *Automatic* opacity keeps text legible on the background of the theme.
IDA remembers these choices.

*Show colors* turns the colors on and off. *Show or hide coverage colors* in the
menu and in the context menus of the disassembly and of the pseudocode does the
same without the window. The colors stay when the window is closed. They are never
stored in the database, and a color of your own stays visible.

Click a title to sort by it, and type a part of a name or an address to find
functions. Enter or a double click goes to the disassembly, F5 to the pseudocode.
The context menu also opens the timeline with all recorded executions of a
function. *Other code* counts the addresses at which something else ran than the
database shows; these are not part of the other numbers.

### Browse the Execution Timeline

**Chernobog → Execution Timeline** shows every executed instruction of a
recording in its order. Only the rows that can be seen are loaded, so that long
recordings open as fast as short ones. *Show recorded executions* in the context
menu of the disassembly and of the pseudocode opens it for the current address.

A row has the number of the event, the thread or CPU, the address, the
instruction from the database, and an observation: whether a conditional branch
was `Taken`, where an indirect one went, which registers and memory changed if
the recording has them, and whether the instruction faulted. Processes and
windows have columns when there are several. Right-click the titles to choose
columns. What happened between instructions has rows of its own: gaps, new
windows, switches of threads and address spaces, exceptions, system calls and
modules. When the bytes that ran differ from the database, or are not part of it,
the row shows these bytes and not the instruction of the database.

| Key | |
|---|---|
| Up, Down, Page Up, Page Down, Home, End | Previous and next row, page, or the first and last event |
| O, Shift+O | Next and previous execution of the instruction |
| C, Shift+C | Next and previous call |
| R | From a call to its return, and back |
| V, Shift+V | Next and previous change of a register or of memory |
| G | Go to the number of an event |
| B | Set or change a bookmark |
| Enter, F5 | Go to the disassembly or the pseudocode |
| Esc, Ctrl+Enter | Back to the event before a jump, and forward again |
| Ctrl+C | Copy the row |

*Follow in* keeps the disassembly, the pseudocode or both at the current
instruction while the timeline has the keyboard. The context menu also has the
first and the last execution, the start of each window, and conditions made from
the current row.

The lists above the rows choose the type of event, the thread, process or CPU,
the module and the window; the field takes a name, an address or a range of the
database. *More* adds changes of a register, uses of memory, address spaces and
ranges of events. Navigation stays inside of these conditions. A jump to a hidden
event goes to the next one that is shown, and says so. Conditions that the
recording cannot answer are refused with the reason, and never look like an empty
result.

A return is found by following calls and returns. When there is a gap or something
else that makes it uncertain, the window tells why. Choosing single invocations of
a function is not possible yet.

*Bookmarks* opens the marked events beside the rows, in their groups. They can be
exported to a file, and imported for the same recording on another computer.

### Follow Registers, Memory and Values

Three more windows of the Chernobog menu show what a recording with registers and
memory knows about one event. The timeline and all of these windows share this
current event: when one of them goes somewhere else, the others follow. Each of them
also has buttons for the instructions before and after it, and a field for the number
of an event. They show the code themselves while the timeline is closed.

What the recording does not know is a `?`, and never a zero. **Bold** is what the
instruction itself has changed or used.

**Execution Registers** has all registers before and after the instruction, with
their usual names, their parts, single flags, and where they point to in the
database. *Only set here* leaves those that the instruction sets, even to the same
value. Vectors can be split into numbers of any kind. *Change* goes to the previous
or next change of the selected register in the same thread.

**Execution Memory** shows the memory at an address, a name, or a register such as
`rsp+0x10`, whose value then follows the current event. With nothing in the field, it
shows what the instruction uses. *Automatic* takes an address for one of the database
when the database has something there; the list beside it chooses another meaning. The
bytes can be shown as numbers, floating-point numbers, addresses or text. A hint tells
where each byte comes from, and *italic* bytes are known only because of something
later. Below the bytes are the selected ones as numbers.

- *Change* goes to the previous or next change of the selected bytes.
- *Compare with this event* marks the bytes that are different at each event that you
  go to from then on. Bytes that are unknown at one of both are counted separately.
- *Uses* lists what read and changed the selected bytes before and after the event.

**Observed Values** counts the values of a register, of memory or of a destination at
an instruction (see [`of`](#observed-values)), or of a variable of the decompiler. The
tabs have the different values with their share, the observations around the current
event, and the instructions that tell values of a variable, with a reason for those
that do not. The list beside the variables chooses which executions count. The value
that a variable has at the current event is the one that was observed last in the same
thread.

The menu *Chernobog* in the context menus of the disassembly and of the pseudocode
starts from the code under the cursor:

| Action | |
|---|---|
| Show recorded executions | The timeline with all executions of the instruction |
| Show observed values | The values of the variable or register under the cursor |
| Show recorded destinations | Where a jump, call or return went, and how often |
| Show recorded registers, Show recorded memory | The state when the instruction runs next, seen from the current event, or when it ran last if it does not run any more. For data, the memory at its address |
| Go to the first execution, Go to the last execution | Both make it the current event |
| Bookmark the current event… | Name it, or change its bookmark |
| Copy the observation as JSON | The event and its registers |

When a recording cannot answer, a message tells what it lacks.

### Environment Variables

| Variable | Description |
|----------|-------------|
| `CHERNOBOG_AUTO=1` | Automatically run bounded rax emulation and deobfuscation for every function submitted to Hex-Rays |
| `CHERNOBOG_VERBOSE=1` | Enable verbose logging |
| `CHERNOBOG_DEBUG=1` | Enable debug output to `/tmp/chernobog_debug.log` |
| `CHERNOBOG_RESET=1` | Clear decompiler cache on startup |
| `CHERNOBOG_DISABLE=1` | Disable transformations while retaining plugin lifecycle and optional cache reset |
| `CHERNOBOG_IDA_ANALYSIS=0` | Disable native IDA analysis enrichment, early Hex-Rays enrichment, and rax evidence materialization |
| `CHERNOBOG_IDA_EARLY_HEXRAYS=0` | Disable all flowchart/codegen/generated/preoptimized analysis-quality passes while retaining later Chernobog deobfuscation |
| `CHERNOBOG_IDA_CALL_POP_FLOWCHART=0` | Disable call/pop CFG repair at `hxe_flowchart` |
| `CHERNOBOG_IDA_CALL_POP_CODEGEN=0` | Disable return-to-direct-jump repair in the pre-MBA microcode filter |
| `CHERNOBOG_IDA_CONDITION_CODEGEN=0` | Disable local SETcc/CMOV microcode folding; memory-source CMOV otherwise retains an explicit typed read intrinsic under the flat-memory contract in `docs/records/native-x86/VMP_CMOV_MEMORY.md` |
| `CHERNOBOG_IDA_GENERATED_GOTOS=0` | Disable the generated-MBA return/indirect-jump fallback |
| `CHERNOBOG_IDA_EARLY_CONSTANTS=0` | Disable constant folding at `hxe_preoptimized` |
| `CHERNOBOG_IDA_FORCE_CHAR_STRINGS=0` | Disable character numforms for reconstructed string stores at `hxe_preoptimized` |
| `CHERNOBOG_IDA_GADGET_SCAN_DEPTH=<n>` | Bound call/pop gadget scans (default 8; range 1..64 instructions) |
| `CHERNOBOG_IDA_EARLY_MAX_BLOCKS=<n>` | Bound each early Hex-Rays pass (default 100000; range 1..1000000 blocks) |
| `CHERNOBOG_IDA_EARLY_MAX_INSNS=<n>` | Bound each early Hex-Rays pass (default 1000000; range 1..100000000 microinstructions/native heads) |
| `CHERNOBOG_IDA_POST_SCAN_HEADS=<n>` | Bound the one-shot native orphan-call scan to `n` heads in executable segments (default 1000000; hard range 1..100000000) |
| `CHERNOBOG_IDA_DIRECT_JUMP_DECODE=0` | Disable decoding at existing exact near-jump targets in executable segments classified as data |
| `CHERNOBOG_IDA_DIRECT_JUMP_TARGETS=<n>` | Bound target-validation attempts per native-engine reset (default 256; hard maximum 4096; 0 admits none) |
| `CHERNOBOG_IDA_POST_SCAN_FUNCTIONS=<n>` | Bound the one-shot wrapper scan to `n` IDA functions (default 100000; hard range 1..10000000) |
| `CHERNOBOG_IDA_POP_RET_DEPTH=<n>` | Bound call/pop-return get-PC gadget scans (default 4; range 1..64) |
| `CHERNOBOG_IDA_FLAG_SCAN_DEPTH=<n>` | Bound x86 flag-predicate back-scans (default 8; range 1..64) |
| `CHERNOBOG_IDA_REGISTER_SCAN_DEPTH=<n>` | Extra register-tracker depth for indirect-target resolution (default 0; range 0..1024) |
| `CHERNOBOG_IDA_ORPHAN_SCAN_INSNS=<n>` | Bound the orphan-callee decoder scan (default 2000; range 1..1000000) |
| `CHERNOBOG_IDA_WRAPPER_MAX_INSNS=<n>` | Maximum instructions for a function to qualify as an outlinable wrapper (default 20; range 1..256) |
| `CHERNOBOG_IDA_WRAPPER_MAX_CALLERS=<n>` | Maximum callers for wrapper outlining (default 1; 0 = unlimited; up to 1000000) |
| `CHERNOBOG_IDA_MAX_GAP=<n>` | Maximum jump-over-garbage gap retyped between heads (default 0x100; capped at 1 MiB) |
| `CHERNOBOG_IDA_ENTRY_WINDOW=<n>` | Instruction window for entry-flag predicate proofs (default 0x10; capped at 1 MiB) |
| `CHERNOBOG_IDA_GET_PC_TRACE=1` | Emit exact classifier and transactional native-edge diagnostics for call/pop fixture debugging |
| `CHERNOBOG_CFF_BATCH_EA=<addr>` | Text/batch mode: with plugin argument `0x434646` (ASCII `CFF`), run the analysis-only flattening detector on the containing function and print detector evidence; no mutation components are enabled |
| `CHERNOBOG_RAX_APPLY_ANALYSIS=0` | Retain current-function rax reporting/display evidence but suppress all IDB materialization from it |
| `CHERNOBOG_RAX_MIN_DYNAMIC_RUNS=<n>` | Minimum distinct current-function runs for dynamic xrefs/types (default 2; range 1..32) |
| `CHERNOBOG_RAX_MIN_NORET_RUNS=<n>` | Minimum conclusive non-returning runs for a no-return comment (default 3; range 2..64) |
| `CHERNOBOG_RAX_SET_NORET=1` | Opt in to setting `FUNC_NORET`; comments alone remain default |
| `CHERNOBOG_RAX_SWITCH=1` | Opt in to incomplete observed-target custom-switch metadata |
| `CHERNOBOG_RAX_OPAQUE=1` | Opt in to observed-only opaque-predicate comments |
| `CHERNOBOG_MAX_FUNCSIZE_KB=<n>` | Set Hex-Rays' process-local function-size ceiling to decimal `n` KiB (1..1048576); leaves `hexrays.cfg` unchanged |
| `CHERNOBOG_WRITABLE_CONST=1` | Inline loaded 1/2/4/8-byte writable scalars with classified direct reads, no direct writes, no address escape, and no loader fixup on the scalar |
| `CHERNOBOG_WRITABLE_CONST=2` | Additionally admit address-taken scalars/objects (including resolved data-pointer xrefs without retained fixups) and relocation-backed code-pointer slots in writable data; requires ruling out indirect mutation |
| `CHERNOBOG_STACK_ALIAS_OBJECTS=1` | Retain unexposed local pointer cells across calls that receive other frame objects; assumes callees stay within the passed objects. See [state-recovery contracts](docs/hikari-state-recovery.md). |
| `CHERNOBOG_NATIVE_OPAQUE=1` | Before Hex-Rays lifting, reversibly rewrite proven constant ARM64 `B.cond`/`CBZ`/`CBNZ` terminators to `B` or `NOP`; writable seeds additionally require `CHERNOBOG_WRITABLE_CONST=1` or `2` |
| `CHERNOBOG_PATCH_BRANCHES=1` | Retained for configuration compatibility; optimized-IR tail targets no longer authorize native branch patches |
| `CHERNOBOG_DEAD_GLOBAL_STORES=1` | Remove direct stores to auto-named writable scalars with write xrefs but no direct reads, fixups, data references, or user/export names |
| `CHERNOBOG_HIKARI_CFG=1` | Recover exact two-target ARM64 Hikari dispatch edges across IDA function boundaries and add IDB xrefs/comments |
| `CHERNOBOG_HIKARI_CFG=2` | Additionally replace the dispatch-target computation of compact tails with reversible direct conditional branches, keeping stores and hoisted values |
| `CHERNOBOG_MBA_AFFINE=1` | Enable exact-Z3 affine MBA reconstruction (opt-in) |
| `CHERNOBOG_MBA_SMT=0` | Disable bounded semantic MBA synthesis and caller-context simplification (default-on; IDC alias `mba_smt`) |
| `CHERNOBOG_MBA_BACKEND=cobra\|legacy` | Select the algebraic generator (default `cobra`); `legacy` retains the previous generator. Builds with `CHERNOBOG_WITH_COBRA=OFF` use Legacy. Both generators retain candidate and emitted-code Z3 proofs; see [CoBRA validation](docs/MBA_COBRA_VALIDATION.md). |
| `CHERNOBOG_MBA_DEBUG=1` | Log affine decisions to `/tmp/chernobog_mba_debug.log` |
| `CHERNOBOG_VM=1` | Enable VM-family detection and rewriting (opt-in) |
| `CHERNOBOG_VM_Z3=1` | Enable additional exact-Z3 VM residual simplification |
| `CHERNOBOG_VM_CARRIER_POOL=...` | Comma-, semicolon-, or whitespace-separated VM carrier constants, parsed with base autodetection |
| `CHERNOBOG_VM_DEBUG=1` | Log VM decisions to `/tmp/chernobog_vm_debug.log` |
| `CHERNOBOG_VM_DUMP_JSON=1` | Dump VM summaries to `/tmp/chernobog_vm_summary_<EA>.json` |

File-based debug and dump output (`CHERNOBOG_DEBUG`, `CHERNOBOG_MBA_DEBUG`,
`CHERNOBOG_VM_DEBUG`, `CHERNOBOG_VM_DUMP_JSON`) is available on macOS and Linux
only; it is compiled out and has no effect in Windows builds.

Each native-analysis pass gated by `CHERNOBOG_IDA_ANALYSIS` also has an
individual default-on toggle; set any to `0` to disable that pass alone while
leaving the rest of the enrichment engine active: `CHERNOBOG_IDA_REDUNDANT_PREFIX`,
`CHERNOBOG_IDA_CALL_POP` (native call/pop get-PC recovery, distinct from the
`CHERNOBOG_IDA_CALL_POP_FLOWCHART`/`_CODEGEN` early-Hex-Rays toggles above),
`CHERNOBOG_IDA_PUSH_RET`, `CHERNOBOG_IDA_ZERO_REGISTER`,
`CHERNOBOG_IDA_OPPOSITE_BRANCHES`, `CHERNOBOG_IDA_ENTRY_PREDICATES`,
`CHERNOBOG_IDA_KNOWN_FLAGS`, `CHERNOBOG_IDA_INDIRECT_BRANCHES`,
`CHERNOBOG_IDA_JUMP_GAPS`, `CHERNOBOG_IDA_DIRECT_JUMP_DECODE`, `CHERNOBOG_IDA_ORPHAN_FUNCTIONS`, and
`CHERNOBOG_IDA_OUTLINE_WRAPPERS`.

Direct-jump decoding uses current instruction bytes and an existing exact jump
reference. The destination must be unknown, initialized, explicitly executable,
and in the same 32/64-bit mode. Defined items and interior labels are preserved;
an existing label at the target remains intact. This handles sectionless Mach-O
code that IDA classifies as data without changing segment permissions or adding
proof edges. IDA controls subsequent decoding and function-tail assignment.
`chernobog_native_analysis()` reports `direct_jump_decode_attempts`,
`direct_jump_targets_decoded`, and `direct_jump_decode_truncated`; the budget
bounds Chernobog's seed attempts, not all work subsequently scheduled by IDA.

The current-function rax evidence consumer (`CHERNOBOG_RAX_APPLY_ANALYSIS`)
similarly exposes per-category toggles — code and data references, code
creation, pointer offsets, data typing, string creation, comments, function
recovery, stack purge, argument registers, and no-return comments — each a
`CHERNOBOG_RAX_*` switch documented in [`RAX_HYBRID.md`](RAX_HYBRID.md).

Raising `CHERNOBOG_MAX_FUNCSIZE_KB` admits larger functions to Hex-Rays and can
materially increase decompilation time and memory use. It does not override
Hex-Rays' separate structural-complexity limit.

`CHERNOBOG_WRITABLE_CONST=1` models the load-time value of writable scalar
seeds. It is intended for static initializer and Hikari constant-pool analysis.
Indirect stores or external runtime mutation are not provably excluded by IDA's
direct xrefs; use the mode only when those mutation paths have been ruled out
for the analyzed corpus. Tier 1 rejects address-taken scalars. Tier 2 accepts
loader-fixup references to those scalars and therefore depends on the stronger
assumption that no escaped pointer is used to mutate them before a folded load.
Tier 2 also permits exact indirect-tail resolution through pointer-width loader
fixups in writable data when the resolved target is an executable function
entry; this additionally assumes the pointer slot itself is not mutated first.

`CHERNOBOG_NATIVE_OPAQUE=1` runs once per database after autoanalysis and before
Hex-Rays constructs the function CFG. It interprets only straight-line facts
inside each IDA native basic block: integer constants, exact read-only or
explicitly admitted scalar loads, non-escaping `X29`-relative stack slots,
AArch64 `NZCV`, and the terminal `B.cond`/`CBZ`/`CBNZ`. Calls invalidate
register, flag, and stack facts. Unknown instructions, operand extensions,
shift forms, aliases, widths, stores, or branch predicates fail closed. A
proven taken edge becomes an in-range direct `B`; a proven fallthrough becomes
`NOP`. Both use IDA's patch database, retain original bytes for revert, update
code references, and annotate the proof site; the input binary is unchanged.
The scan is `O(I + X)` time and `O(R + S)` transient state per block, where
`I` is decoded instructions, `X` is scalar-classification references, `R` is
tracked registers, and `S` is tracked stack slots. Writable-mode assumptions
remain exactly those described above; mode 0 admits only read-only storage.

`CHERNOBOG_PATCH_BRANCHES` remains accepted for configuration compatibility.
A target proved in optimized IR can depend on a single-predecessor assumption
that later edge discovery invalidates. Such results no longer authorize native
`BR` patches. Discovered targets instead enter a guarded CFG view, and a new
edge restarts generation from native instructions. See
[indirect-target proof lifetime](docs/indirect-cfg-proof-lifetime.md).

`CHERNOBOG_DEAD_GLOBAL_STORES=1` is a closed-world analysis mode. Its static
gate rejects direct reads, loader/data references, fixups, user-named objects,
unaligned or non-scalar destinations, and non-writable or executable segments.
IDA xrefs cannot prove the absence of an indirect read or an external observer;
the mode therefore requires that those paths be ruled out for the corpus.

`CHERNOBOG_HIKARI_CFG` recognizes the ARM64 Hikari pattern that initializes
two-entry relocation tables in one root block, indexes them with `CSET`, and
adds a shared signed 32-bit bias before `BR`. Recovery requires two loader
fixups, a unique pair of executable function-entry targets, and an XOR key
observed in the same register in the corpus. Tier 1 leaves instructions intact.
Tier 2 rewrites only compact spans that have no external incoming edge: the
instructions that compute the target (table load, index, keyed bias arithmetic
and any PC-relative materialization) become direct conditional branches, while
stores and every other value a successor block may read stay in place. Hikari
hoists such values across dispatch edges, so they are not treated as dead. IDA
retains the original bytes for revert, and the input file is never modified.

### Plugin Info

Press `Ctrl+Shift+H` to display plugin information and supported obfuscation types.

### IDC Orchestration

Chernobog registers `chernobog_*` functions in IDA's IDC interpreter, so every
capability reachable through a hotkey, popup action, or environment variable is
also scriptable. The functions appear as soon as the plugin loads a database;
`chernobog_help()` prints the complete table with one-line descriptions, and
`chernobog_list_options()` prints every option alias with its variable, current
value, and meaning.

```c
#include <idc.idc>

static main()
{
    auto ea, detection, text;

    auto_wait();
    msg("%s\n", chernobog_version());

    for (ea = get_next_func(0); ea != BADADDR; ea = get_next_func(ea))
    {
        detection = chernobog_detect(ea);          // analysis only
        if (!detection.ok || !detection.any)
            continue;
        msg("%a %s: %s\n", ea, get_func_name(ea), detection.names);

        chernobog_rax_explore(ea);                 // bounded, one function
        text = chernobog_deobfuscate_text(ea);     // admit, re-run, decompile
        msg("%s\n", text);
    }
}
```

[`idc/chernobog_report.idc`](idc/chernobog_report.idc) is a complete worked
example that surveys a database, reports rax witnesses, and transforms the
obfuscated functions.

The same surface is reachable from IDAPython by evaluating IDC expressions.
[`LLM_ORCHESTRATION.md`](LLM_ORCHESTRATION.md) documents that route in the
detail an autonomous agent needs: a paste-ready helper that returns Python
values, argument encoding, result shapes, recipes, the cost and side effect of
each call, and the interpreter behaviours that are easy to get wrong.

| Function | Result |
|----------|--------|
| `chernobog_help()` | Every registered function with a one-line description |
| `chernobog_version()` | Build revision, source fingerprint, SDK, pinned rax revision |
| `chernobog_status()` | Lifecycle, mode, rax, rule, and architecture state |
| `chernobog_activate()` | Install the Hex-Rays lifecycle now; `1` when ready |
| `chernobog_get_option(name)` | Current value of an option alias or `CHERNOBOG_` variable |
| `chernobog_set_option(name, value)` | Set an option for this process; `1` on success |
| `chernobog_settings()` | Open the runtime settings dialog; `1` on Apply, `0` on Cancel |
| `chernobog_list_options()` | Aliases, variables, current values, and descriptions |
| `chernobog_detect(ea)` | Obfuscation candidates from uncached `MMAT_LOCOPT` microcode |
| `chernobog_obf_names(mask)` | Comma-separated names for an obfuscation mask |
| `chernobog_analyze(ea)` | Print the `Ctrl+Shift+A` candidate report |
| `chernobog_detect_flatten(ea)` | Control-flow flattening detector evidence |
| `chernobog_deobfuscate(ea)` | Run the `Ctrl+Shift+D` action on one function |
| `chernobog_deobfuscate_text(ea)` | Admit, re-decompile uncached, return the pseudocode |
| `chernobog_deep_deobfuscate(ea)` | Fresh deobfuscation with a scoped 30 s semantic MBA budget; `1` on success |
| `chernobog_deep_deobfuscate_text(ea)` | Fresh deep deobfuscation returning pseudocode |
| `chernobog_mba_smt_stats(ea)` | JSON statistics for the latest function semantic-analysis generation |
| `chernobog_decompile(ea)` | Pseudocode without forcing a new pass |
| `chernobog_deobfuscate_range(start, end)` | Deobfuscate every function entry in `[start, end)` |
| `chernobog_deobfuscate_all()` | Deobfuscate every function in the database |
| `chernobog_warbird_profiles()` | JSON admission profiles and documented entry keys; indices `0` = ci, `1` = ClipSp, `2` = PEAuth |
| `chernobog_warbird_start(ea, profile_index, hexadecimal_key)` | Start bounded WARBIRD diagnostics on an immutable snapshot; key is a hexadecimal string, result is JSON |
| `chernobog_warbird_poll()` | JSON job status or diagnostics; stale results are discarded, no pseudocode substitution |
| `chernobog_warbird_cancel()` | Cancel the active WARBIRD diagnostic job; JSON result |
| `chernobog_request(ea)` | Admit a function for the next decompilation |
| `chernobog_enabled_for(ea)` | `1` when auto mode or an explicit request admits this function |
| `chernobog_pending(ea)` | `1` when the LOCOPT pipeline has not completed for this function |
| `chernobog_clear_function(ea)` | Drop per-function tracking and rax evidence |
| `chernobog_clear_all()` | Drop every cache and tracking set for this database |
| `chernobog_clear_cache()` | Clear the Hex-Rays decompiler cache |
| `chernobog_hikari_cfg()` | Run Hikari ARM64 dispatch recovery, report its statistics |
| `chernobog_native_opaque()` | Run pre-lifting opaque predicate resolution |
| `chernobog_native_analysis()` | Run native IDA analysis enrichment, report its counters |
| `chernobog_early_stats()` | Cumulative early Hex-Rays pass counters |
| `chernobog_rax_explore(ea)` | Bounded synchronous exploration of one function |
| `chernobog_rax_result_name(code)` | Name for a `chernobog_rax_explore()` result code |
| `chernobog_rax_fresh(ea)` | `1` when exact evidence for this function is still current |
| `chernobog_rax_show()` | Print the last evidence report |
| `chernobog_rax_cancel()` | Stop queued runs at the next instruction boundary |
| `chernobog_rax_clear()` | Discard the session and its published evidence |
| `chernobog_rax_summary(ea)` | Scope, provenance, and every evidence counter |
| `chernobog_rax_string_count(ea)` | Number of consensus runtime string witnesses |
| `chernobog_rax_string(ea, index)` | One runtime string witness by index |
| `chernobog_rax_target_count(ea, insn_ea)` | Number of observed targets for an indirect call/jump |
| `chernobog_rax_target(ea, insn_ea, index)` | One observed indirect target by index |
| `chernobog_rax_branch(ea, insn_ea, expected_taken)` | Cross-check a universal branch claim against observations |
| `chernobog_rule_stats()` | Registry size, verification outcome, and match counters |
| `chernobog_rule_count()` | Number of registered MBA rules |
| `chernobog_rule_name(index)` | Name of a registered rule by index |
| `chernobog_rule_hits(name)` | Hit count for one rule; `-1` when the name is unknown |
| `chernobog_rule_reset_stats()` | Reset per-rule hit counters |
| `chernobog_trace_import(path, options)` | Attach a recording and load it in the background; all results are JSON, and `options` can be left out ([details](#attach-recordings-to-a-database)) |
| `chernobog_trace_status(recording, options)` | State, contents and mapping of a recording |
| `chernobog_trace_list()` | Attached recordings |
| `chernobog_trace_select(recording, options)` | Make a recording the active one; choose its program and scope |
| `chernobog_trace_describe(recording, options)` | Name, tags and notes of a recording |
| `chernobog_trace_detach(recording)` | Remove a recording from this database; its file stays |
| `chernobog_trace_cancel(recording)` | Stop loading a recording |
| `chernobog_trace_modules(recording)` | Loaded modules, and which of them is the program |
| `chernobog_trace_contexts(recording)` | Threads or CPUs, and address `spaces`, or null if the recording does not tell them |
| `chernobog_trace_windows(recording)` | Recording windows |
| `chernobog_trace_events(recording, options)` | Executed instructions in their order |
| `chernobog_trace_coverage(recording, options)` | Executed addresses or functions with counts |
| `chernobog_trace_registers(recording, options)` | Registers before and after an event |
| `chernobog_trace_memory(recording, options)` | Contents of memory at an event, and what tells them |
| `chernobog_trace_values(recording, options)` | Values that registers, accesses and targets had at instructions, and how often |
| `chernobog_trace_calls(recording, options)` | Which functions called each other, with their arguments, or how often they did |
| `chernobog_trace_variables(recording, options)` | Variables of a decompiled function, and where their values can be observed |
| `chernobog_trace_notes(recording, options)` | What a recording tells about each line of a decompiled function |
| `chernobog_trace_annotations(recording, options)` | Show these notes in the pseudocode, or none |
| `chernobog_trace_overlay(recording, options)` | Show coverage as colors in the windows of the database |
| `chernobog_trace_known()` | Recordings that this or other databases have used |
| `chernobog_trace_bookmarks(recording, options)` | Marked events of a recording, with names, notes, colors and groups |
| `chernobog_trace_cache(options)` | Data that was derived from recordings; can be removed |

Conventions:

- Address arguments accept **any address inside a function**, exactly like the
  popup actions and the batch probes; the containing function is used.
- Failure is a return value, never an IDC exception. Numeric functions return
  `0` or `-1`, string functions return `""`, and object results always carry
  their complete attribute set with an `ok` or `available` flag — so
  `chernobog_detect(ea).mask` is safe to read without checking first.
- The `status` object names auto mode `auto_mode`, because `auto` is an IDC
  keyword.
- Every call resolves the plugin instance for **IDA's current database**. With
  several IDBs open, a script always drives the one it is running in.
- Options accept either an alias (`"rax_runs"`) or the variable itself
  (`"CHERNOBOG_RAX_EXPLORE_RUNS"`), and either a string or a number; setting a
  value to `""` clears it. Address-valued options are rendered in base 16, so
  `chernobog_set_option("rax_batch_ea", 0x1576)` is unambiguous. `auto` and
  `verbose` are cached at startup and are re-applied immediately when set.
- `chernobog_detect()` and `chernobog_detect_flatten()` generate uncached
  `MMAT_LOCOPT` microcode with no mutation components enabled and add nothing
  to the decompiler cache. Use them to survey a database without changing it.
- `chernobog_deobfuscate_all()` and `chernobog_deobfuscate_range()` honour
  IDA's cancel request and report `cancelled` when the user interrupts them.
- rax remains one-function-at-a-time and bounded. `chernobog_rax_explore()`
  reuses exact fresh evidence, waits for a matching in-flight job, or explores
  only that function; it never sweeps the database. Runtime strings and
  indirect targets are cross-run concrete witnesses, not universal claims,
  which is why there is no "unique target" entry point.

## How It Works

Chernobog combines IDA processor/IDB listeners with Hex-Rays ingress,
optimizer, and ctree callbacks. It loads as one instance per open database
(`PLUGIN_MULTI`): every optimizer callback, analysis cache, and evidence store
is keyed by database context, so multiple IDBs open in one IDA process stay
fully isolated. The system uses a multi-phase approach:

### Phase 0: Native analysis and decompiler ingress

Default-on, bounded analysis-quality passes run at the same stages as the
corresponding IDA and Hex-Rays analysis mechanisms:

- `ev_ana_insn`/`ev_emu_insn`: repair native instructions, xrefs, junk gaps,
  call/pop and push/return control flow, opaque branches, and statically
  resolved indirect targets while IDA autoanalysis is constructing the IDB.
- `auto_empty_finally`: close proven get-PC functions over unowned non-call
  CFG successors, then promote direct orphan callees and mark small wrapper
  functions as outlined.
- `hxe_flowchart` and the microcode filter: repair call/pop successors and
  translate resolved gadget returns before microcode generation.
- `hxe_microcode`: provide a generated-MBA fallback for unresolved
  return/indirect-jump terminators.
- `hxe_preoptimized`: fold bounded static constants and attach character
  numforms before later optimizer passes consume the MBA.

These static passes do not run rax or emulate the program. The separate rax
path remains a bounded, one-function-at-a-time exploration for each function
submitted to Hex-Rays, as described above. The early stages are also distinct
from Chernobog's existing LOCOPT and final-ctree algorithms; similarity of an
output rewrite does not make the analysis stages equivalent.

For a native flowchart with `B` blocks, `E` edges, `I` instructions, and `K`
marked call/pop sites, repair costs
`O(I + B log B + K log B + E)` time and `O(B)` transient state. For an MBA
with `R` candidate return terminators, generated-goto repair costs
`O(B log B + R log B + E)` time and `O(B)` state. For an MBA whose blocks
contain `I_b` microinstructions, constant resolution has the
conservative worst-case bound `O(Σ_b I_b²)` for SDK def-list construction and
worst-case abstract-state invalidation; the register domain is capped at 256
exact ranges. Character collection adds `O(I + C log C)` time and `O(S + C)`
state, where `S` is the number of exact stack/frame slots and `C` the number of
candidate character bytes. Native post-analysis scans are `O(H + F + G)` time
and `O(G)` worklist state, where `H` is the bounded executable-head count, `F`
the bounded function count, and `G` the reachable non-call edges of affected
get-PC functions. Later autoanalysis completions examine only retained targets.

Early folding carries exact register and stable frame-slot facts forward only
within one microblock. Calls clear both domains; unknown/overlapping register
or memory definitions invalidate affected facts. Static memory folding requires
loaded 1/2/4/8-byte storage outside external segments and rejects every
observed direct `dr_W` reference. This admits initialized writable bytes used
by string reconstructors. IDA's direct-xref model cannot exclude an indirect
or external mutation; disable
`CHERNOBOG_IDA_EARLY_CONSTANTS` when that closed-world assumption is invalid
for the analyzed input.

### Phase 1: Analysis and Transformation (MMAT_LOCOPT)
Both analysis and application run at `MMAT_LOCOPT` — the earliest maturity at
which Hex-Rays invokes the block optimizer, and the first point at which the CFG
can be modified safely:
- **Pattern Detection**: Identifies obfuscation patterns (flattening, MBA, encrypted strings, etc.)
- **Z3 Symbolic Execution**: Analyzes dispatcher state machines and solves for control flow transitions
- **CFG Reconstruction**: Applies control flow changes, storing transitions by state values and block start addresses (not block indices) for stability across maturity levels
- **Recurrent-Switch Reconstruction**: Enumerates bounded paths from each
  encoded case back to the dispatcher, proves a unique next target for every
  feasible path, separates infeasible paths from unresolved ones, specializes
  shared side-effecting frontiers, and bypasses the dispatcher so Hex-Rays can
  prune it in its normal optimizer lifecycle. Rewrites are
  planned against stable addresses, applied transactionally from an MBA
  snapshot, verified, and rolled back if any application step rejects. The pass is
  fail-closed if state storage escapes, a call can spoil private state, any
  transition is ambiguous, path/solver bounds are exceeded, or a rewrite would
  skip observable effects.
- **MBA Simplification**: Z3-certified simplification with average O(1) root-opcode lookup and lazy commutative matching
- **Peephole Optimization**: Local optimizations (constant folding, dead code elimination)

### Phase 2: Late Passes (MMAT_CALLS, MMAT_GLBOPT1, MMAT_GLBOPT2, hxe_glbopt)
- **Indirect Call Resolution and Resolver Cleanup (`MMAT_CALLS`)**: Once call arguments are materialized, indirect calls are resolved, a first VM-family pass runs, and pure call-site argument expressions that a recurrent, statically closed resolver thunk provably never reads are neutralized (physical ABI slots are retained so live arguments do not shift)
- **Deferred Reapplication (`MMAT_GLBOPT1`)**: Global-constant inlining is retried and the deferred identity-call and deflattening analyses are applied — or flattening is freshly re-detected — once addresses have resolved
- **Late VM/MBA Recovery (`MMAT_GLBOPT2`)**: VM-family and residual MBA passes run again
- **Late Branch Resolution (`hxe_glbopt`, auto mode only)**: Register-defined indirect tail targets are resolved in microcode and constant same-block conditional branches are simplified. New discovered edges restart native generation; cached addresses retain target guards and an indirect fallback. Native opaque-predicate patching runs earlier, at flowchart/auto-analysis time (see `CHERNOBOG_NATIVE_OPAQUE`)

### Phase 3: Ctree Cleanup (CMAT_FINAL)
- **High-Level Optimization**: Additional cleanup at the decompiler AST level
- **String Annotation**: Exact-address ciphertext/plaintext pairs are emitted
  as persistent pseudocode comments. Bytewise initializers are grouped only
  within the same linear ctree block; conflicting branch-local reconstructions
  are rejected, as are conflicting plaintext producers for one exact address.
  Indexed source bytes are evaluated only when the global-constant admission
  proof establishes the requested element width.
- **Switch Folding**: Collapses switches whose controlling expression is provably constant, removing the unreachable cases

The Ctree cleanup hook runs automatically only in auto mode; the manual
**Deobfuscate (Chernobog)** action applies its Ctree passes through its own path.

### Key Technical Features

#### Z3 Integration
The Z3 theorem prover is used for:
- Solving control flow state machines
- Evaluating opaque predicates (always-true/false detection)
- Verifying expression equivalence for complex patterns
- Analyzing jump conditions

#### Two-Phase Deobfuscation
Many handlers use a two-phase analyze/apply approach to ensure stability:
1. Analysis phase captures transitions using state values and addresses
2. Application phase verifies and applies changes when CFG is stable

#### Lazy Commutative Matching
Rather than pre-generating factorially many pattern variants, the matcher tries
the swapped operand order at match time for the five commutative microcode
operators (`m_add`, `m_mul`, `m_and`, `m_or`, `m_xor`) with binding rollback.
Add/subtract equivalences such as `x + (-y) == x - y` are separate registered
rules rather than generated variants.

## Testing

The executable regression suite is integrated with CTest:

```bash
# Native Release build and all tests
cmake --preset native-release
cmake --build --preset native-release
ctest --test-dir build --output-on-failure

# Explicit macOS architecture builds
cmake --preset macos-arm64-release
cmake --build --preset macos-arm64-release
ctest --test-dir out/build/macos-arm64-release --output-on-failure

cmake --preset macos-x86_64-release
cmake --build --preset macos-x86_64-release
ctest --test-dir out/build/macos-x86_64-release --output-on-failure
```

Test coverage includes:
- exact-width bit-vector and target-endian decoding semantics
- snapshot function/content hash equivalence, sparse segment traversal, rebases,
  and zero-run hashing against independent bytewise references
- exact function/context evidence bytes and loaded masks across segment gaps,
  partial buffers, and unaligned ranges
- bounded static decoding and macro traversal, exact-cap completion, and
  cancellation through data/undecodable tails ([validation](tests/STATIC_ANALYSIS_BUDGET.md))
- split-block detector equivalence and bounded CFG queries ([benchmark](tests/BLOCK_MERGE_BENCHMARK.md))
- bounded `memchr`/`strnlen` runtime results and consumed-byte provenance
  ([validation](tests/BOUNDED_LIBC_MODELS.md))
- alignment-independent SIMD hashing and comparison
- unique-model Z3 solving, including ambiguous/unsatisfiable/64-bit cases
- recurrence-value freshness, isolated feasibility queries, and cached path
  witnesses with independent uniqueness exclusion ([validation](tests/SYMBOLIC_EXECUTOR.md))
- native prefix prechecks that avoid recursive decoding of ordinary opcodes,
  with identical instruction and prefix metadata ([validation](tests/NATIVE_PREFIX_GATE.md))
- all 108 registered MBA rules, Z3-verified at 8, 16, 32, and 64 bits
- commutative AST matching and binding rollback for five microcode operators
- Hikari XOR-string recovery with both terminator forms and corruption rejection
- rax hybrid-engine regression: ARM64 memory mapping and accounting, external/application boundaries, Objective-C entry ABI, decoder/SMIR analysis, in-flight cancellation, and worker/evidence generation

The reader of `.rxt` execution recordings in `src/trace` needs neither the IDA
SDK nor rax, so it can be built and tested on its own:

```bash
cmake -S src/trace -B build-trace
cmake --build build-trace --config Release
ctest --test-dir build-trace --build-config Release --output-on-failure
```

Its tests compare what it restores from the
[published test vectors](tests/fixtures/trace/vectors.txt) of the format,
including truncated and damaged files. They also compare every query with a walk
over all instructions, and written recordings with what was put into them. Builds
of the cache are cancelled at many points, damaged, and run at the same time.
Sessions of two databases are used side by side. The
first configuration downloads zstd and SQLite;
`CHERNOBOG_ZSTD_SOURCE_DIR` and `CHERNOBOG_SQLITE_SOURCE_DIR` name local copies
instead. `chernobog_trace_benchmark --check FILE...` measures queries at random
places of long recordings, and fails when one of them is too slow.

`tests/trace_acceptance.py` checks the way from the recorder to the answers. It makes
a small program and a small kernel, whose instructions it knows one by one, and
records them with rax:

```bash
python3 tests/trace_acceptance.py --rax DIRECTORY --tool build-trace/chernobog-trace \
    --idat "$CHERNOBOG_IDAT" --plugin "$CHERNOBOG_PLUGIN"
```

The recordings begin and end at different places, repeat, and have limits. Each must
have exactly the instructions that the options ask for, count the others, and tell why
it ended. The recording of the machine must show its address spaces and an exception,
and older logs must have the same coverage without claiming anything that they do not
have. With the last two options, the recordings are also attached to the programs in
IDA. DIRECTORY has `rax` and `rax-user`. Logs of machines need a `rax` that was built
with the feature `trace`, which `--rax-with-trace` can name.

Disposable live-IDB scripts under `tests/ida_early_*_smoke.py` cover x86
call/pop CFG recovery at native, flowchart, and codegen stages plus ARM64
preoptimized constant/character reconstruction. The parameterized
`tests/ida_native_negative_smoke.py` covers ordinary calls, multi-caller
prologues, orphan callee promotion, and indirect SEH dispatchers.
`tests/ida_cff_plugin_probe.py` repeats uncached decompilation and asserts that
the reference recurrent dispatcher is absent from every result, proven-unused
recurrent-resolver arguments are neutralized, and output converges
deterministically after Hex-Rays type propagation.
`tests/ida_decompile_probe.py` and `tests/ida_interr_scan.py` provide targeted
and whole-IDB decompiler regression checks for timeouts and internal errors.
`tests/ida_rax_smoke.py`, `tests/ida_rax_deobf_smoke.py`, and
`tests/ida_rax_gui_lifecycle_smoke.py` cover current-function rax exploration,
automatic rax-before-deobfuscation integration, and GUI first-view string
materialization (the last requires the graphical IDA executable).
`tests/ida_runtime_utf8_smoke.py` covers UTF-8 runtime literals, explicit IDB
encoding, protected metadata, repeated decompilation, and invalidation after a
decoder-key change; see [the reproducible fixture](tests/RUNTIME_UTF8.md).
`tests/ida_early_indexed_read_smoke.py` and
`tests/ida_early_writable_read_smoke.py` check that unknown indexed reads and
writable globals remain loads, while exact readonly loads retain their folds.
`tests/ida_cff_dispatcher_probe.py` checks every key and target of the reference
249-case switch before the recurrent rewrite. `tests/ida_recurrent_guard_smoke.py`
and its matched-run comparator check sixteen native-reference scenarios,
observable dispatcher effects, rejected transitions, unchanged native bytes,
and copied-instruction address mappings. Four supported fixture dispatchers are
removed; seven negative functions retain their exact recorded microcode and
execution traces ([fixture validation](tests/RECURRENT_GUARDS.md)). The reference
ELF's range-guarded dispatcher also completes three uncached decompilations with
zero case labels; see [the proof model and corpus results](tests/RECURRENT_SWITCH.md).
`tests/ida_numeric_cfstring_smoke.py` checks pointer-value preservation,
per-use display text, rejected candidates, header changes, and unchanged IDB
bytes and persistent metadata during display.
`tests/ida_cff_detector_smoke.py` drives the headless CFF detector probe
(`CHERNOBOG_CFF_BATCH_EA`), `tests/ida_cff_switch_probe.py` checks recurrent
switch-dispatch classification, and `tests/ida_cff_transition_probe.py` is a
plugin-free dump of transition microcode.
`tests/ida_idc_smoke.py` exercises the whole IDC surface through IDA's IDC
interpreter rather than the Python bindings: registration and introspection,
option aliases and numeric/address values, analysis-only detection, admission
tracking, bounded rax exploration and its evidence accessors, the rule
registry, transformation with text extraction, and the sweep and cache-clearing
entry points. It also asserts that object results keep their full attribute set
on failure paths, since a missing attribute is a runtime error in IDC.
`tests/ida_trace_probe.py` attaches a recording to the program or library that ran
in it (`CHERNOBOG_TRACE_PROBE`). It compares the coverage with single events and
with the bytes of the database, also after the program was rebased and patched,
and checks that nothing in the database has changed. `tests/ida_trace_view_probe.py`
uses the window for recordings in the graphical IDA, where `xvfb-run` can take the
place of a display. `tests/ida_trace_timeline_probe.py` does the same with the
timeline, and compares where its keys lead with a list of all events.
`tests/ida_trace_coverage_probe.py` compares every choice of the window for coverage
with the answers about it; for combinations it needs a second recording of the same
program (`CHERNOBOG_TRACE_OTHER`).
`tests/ida_trace_overlay_probe.py` finds the pixels of every visible line in the
disassembly, the graph, the pseudocode and the list of functions, and compares
their colors with the coverage, also where the user has chosen a color.
`tests/ida_trace_state_probe.py` compares the windows for registers, memory and
observed values with the answers of the plugin, goes from change to change, and uses
the actions and menus for code. With a recording that has no registers, it checks that
the windows say so.

The program-model test target is independent of both the IDA SDK and rax;
it also provides optional reproducible [hashing benchmarks](tests/PROGRAM_MODEL_BENCHMARK.md).
The evidence test target requires only the pinned rax C header, links neither
IDA nor rax, and provides [identity-capture benchmarks](tests/EVIDENCE_BENCHMARK.md)
and [identity-comparison benchmarks](tests/IDENTITY_COMPARISON_BENCHMARK.md).
On UNIX, the Python static-analysis and block-merge suites compile production
sources against counted SDK shims. CTest forwards common/configuration C++ flags,
Apple architecture/SDK/deployment settings, the common sysroot, and Clang target
and external-toolchain settings. Standalone runs retain host defaults unless
`--cxx` and repeated `--cxx-flag=<token>` arguments are supplied. These runners
execute the resulting binaries directly: compiler launchers, cross-execution
emulators, target-specific properties, linker-only flags, and separate
compile/link sysroots are not propagated. The host must support executing the
selected architecture; these suites verify algorithm behavior, not the SDK ABI.
The other CTest targets do not constitute a live-IDB decompiler integration
test. Runtime validation requires an IDA/Hex-Rays build compatible
with the SDK used to compile the plugin and a representative binary corpus.

Use the pristine runner to copy raw inputs and load the specified plugin in a
fresh IDA user directory. Set Chernobog options explicitly with `--set`:

Retained runs include a [JSON timing and artifact report](tests/IDA_RUN_REPORT.md)
in `run.json`; use `--output-dir` to retain successful runs.

```bash
python3 tests/run_ida_smoke.py \
  --ida /path/to/idat \
  --plugin /path/to/chernobog.dylib \
  --output-dir /tmp/chernobog-smoke \
  --set CHERNOBOG_SMOKE_EA=0x401000 \
  /path/to/original-binary tests/ida_decompile_probe.py
```

The runner copies the raw input, creates an isolated `IDAUSR`, records SHA-256
digests for the input and exact plugin artifact, requires a Chernobog `PASS`
marker because IDA does not consistently propagate `qexit(N)`, and disables
rax execution/materialization by default. `--enable-rax` opts in. Database
inputs (`.i64`, `.idb`, and sidecar formats) are rejected unless
`--allow-database` is explicit. A retained `--output-dir` contains `ida.log`
and the disposable database for audit. The required log pattern can be
overridden with `--expect-log`; `--ida` and `--plugin` default to the
`CHERNOBOG_IDAT` and `CHERNOBOG_PLUGIN` environment variables, `--license`
(default `IDA_LICENSE_FILE`) supplies an optional key file, `--ida-user-template`
selects the source of the isolated user directory (default `~/.idapro`), and
`--verbose` echoes runner activity.

IDA does not unload a previously mapped plugin image when the dylib/so/DLL is
rebuilt in place. Restart IDA before GUI validation and match the startup line
`[chernobog] build=<revision> dirty=<0|1> source=<fingerprint> sdk=940 rax=<revision> dbctx=<id>`
to the artifact under test; otherwise GUI output can come from stale code.

## Limitations

- Requires functions to be decompilable by Hex-Rays
- Custom or heavily modified Hikari variants may not be fully supported
- Encoded recurrent switch dispatchers are rewritten only when every bounded
  returning path has a unique proved target and the complete rewrite plan is
  side-effect safe within the Hex-Rays integer, storage, and call-spoil model;
  unsupported graph shapes remain intact. Guard recovery currently supports
  unsigned register/constant self-loops. Real calls in copied dispatcher or
  suffix bodies are rejected; modeled pure rotate helpers are supported
- Some obfuscation patterns may require manual cleanup after automated processing
- Anti-analysis tricks (anti-debug, VM detection) are not handled
- General Z3 analysis is bounded by a 5 s default query timeout (shorter for
  opaque-predicate and rule-verification checks). Recurrent-switch recovery
  uses at most 1 s per query and a 30 s total solver deadline, plus 32 blocks
  per path, 256 paths per case, and 4096 total paths; exceeding any bound leaves
  the original dispatcher intact

## Contributing

Contributions are welcome! Areas that could use improvement:

- Support for additional obfuscation modes
- Performance optimizations for large functions
- Support for other LLVM-based obfuscators (additional OLLVM variants, etc.)
- Additional MBA simplification rules
- New dispatcher/flattening patterns for the deflatten handler

When adding new MBA rules, define the rule with the `DEFINE_MBA_RULE` macro and
register it with `REGISTER_MBA_RULE` in the matching `rules_*.cpp`:
```cpp
DEFINE_MBA_RULE(MyRule, "my_rule",
    sub(x_0(), neg(x_1())),  // pattern: x - (-y)
    add(x_0(), x_1())        // replacement: x + y
);

REGISTER_MBA_RULE(MyRule);   // without this the rule is never applied
```
`DEFINE_MBA_RULE` only defines the rule class; it takes effect only once
`REGISTER_MBA_RULE` adds it to the registry. New rules must pass Z3 equivalence
verification at 8, 16, 32, and 64 bits during registry initialization or they
are rejected and logged. Rules that need constant-operand validation use
`DEFINE_MBA_RULE_WITH_CHECK`.

## License

This project is provided for educational and research purposes.

## Acknowledgments

- The IDA Pro and Hex-Rays teams for their excellent reverse engineering tools
- The Z3 theorem prover team for their powerful SMT solver
- The Hikari project for documenting their obfuscation techniques
- The D810 project for foundational deobfuscation research
- The reverse engineering community for their research on deobfuscation
