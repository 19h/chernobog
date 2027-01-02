<h1 align="center">chernobog</h1>

<img width="1536" height="597" alt="chernobog" src="hero.png" />

<p align="center">
  A Hex-Rays plugin that removes the obfuscation of Hikari and other OLLVM descendants:
  flattening, opaque predicates, mixed Boolean-arithmetic, indirect control flow, encrypted
  strings and constants. It repairs x86 control flow before lifting, rewrites microcode and
  pseudocode, and leaves the input file alone. One binary for IDA 9.4 and 9.5 on Linux,
  macOS and Windows.
</p>

What `F5` shows for a small [flattened function](docs/getting-started/first-function.md),
and what it shows after `Ctrl+Shift+D`:

```c
v5 = -559083519;                                    // before
v2 = (a2 ^ a1) + 2 * (a2 & a1);
v3 = 0;
while ( 1 )
{
  while ( v5 == -559083519 )
  {
    v5 = -1091624958;
    v3 = v2;
  }
  if ( v5 != -1091624958 )
    break;
  LODWORD(v3) = mix(v3);
  v5 = -889311229;
}
return (unsigned int)v3;
```

```c
return 0x9E3779B1 * ((unsigned int)a2 + (unsigned int)a1);    // after
```

## Install

Copy the file for your platform from the [releases](https://github.com/19h/chernobog/releases)
to `~/.idapro/plugins/chernobog.so` (`.dylib`, or `%APPDATA%\Hex-Rays\IDA Pro\plugins\chernobog.dll`),
or build it with the [IDA SDK](https://github.com/HexRaysSA/ida-sdk):

```sh
git clone --recursive https://github.com/19h/chernobog.git && cd chernobog
export IDASDK=/path/to/ida-sdk
make install
```

[Installation](docs/getting-started/installation.md) and
[building](docs/getting-started/building.md) have the requirements and other platforms.

## Use

| Do | Get |
|---|---|
| Open a file | Native x86 analysis runs with the auto-analysis of IDA |
| `Ctrl+Shift+D` in the pseudocode | The function is deobfuscated, now and at each later `F5` |
| `Ctrl+Shift+A` | The kinds of obfuscation that the function seems to have |
| `Ctrl+Shift+E` | The function is executed in an emulator, with [evidence](docs/guides/evidence-workspace.md) of what it did |
| `CHERNOBOG_AUTO=1` | Every function is deobfuscated when it is decompiled |
| `chernobog_deobfuscate_text(ea)` | The same [for scripts](docs/guides/scripting.md) |

Without automatic mode, a function that you did not request keeps its normal pseudocode.

## What it handles

| You see | chernobog | Runs |
|---|---|---|
| A loop around a `switch` or comparisons of a state variable | Connects each case with its successor: [flattening](docs/specifications/hikari/flattening.md) | On request |
| Conditions that always have the same result | Removes the dead branch: [predicates](docs/specifications/hikari/predicates.md) | On request |
| `(a ^ b) + 2 * (a & b)` | Writes `a + b`: [108 rules](docs/specifications/mba/rules.md), then [synthesis](docs/specifications/mba/synthesis.md) with Z3 | On request |
| `jmp rax`, `BR X8`, `call [table+rcx*8]` | Writes the branch or the direct call: [indirect control flow](docs/specifications/hikari/indirect-control.md) | On request |
| ARM64 functions of a few instructions that end in a computed jump | Finds both targets, can patch them: [dispatch between functions](docs/specifications/hikari/cross-function-dispatch.md) | Option |
| Encrypted strings and constants | Shows the value: [data](docs/specifications/hikari/data.md) | On request, option for writable data |
| `call $+5`, `push`/`ret`, junk bytes behind a branch | Repairs references and functions: [native x86](docs/specifications/x86/README.md) | Always |
| Strings that exist only at run time | Shows them at their use: [emulation](docs/specifications/emulation/README.md) | With emulation |
| `PACIA`, `BLRAA` | Shows them by name, resolves proved targets: [pointer authentication](docs/specifications/arm64/pointer-authentication.md) | Always |
| Handlers of a virtual machine | Describes and traces them, no pseudocode: [VM regions](docs/specifications/vm/README.md) | IDC functions |
| A function of which you want the exact meaning | Shows what it does for every input, and which parts were recorded: [Z3 pseudocode](docs/guides/z3-pseudocode.md) | On request |
| An [execution recording](docs/guides/recordings/README.md) of rax | Coverage, timeline, registers, memory, values, calls, strings, changed code and what differs between runs, at the addresses of the database | Windows, scripts, `chernobog-trace` |

## What it changes

- Most rewrites rest on a proof with Z3, the evaluation of every input, or exact decoding.
  Some match a shape and can be wrong. Each [specification](docs/specifications/README.md)
  says what is proved and what is assumed.
- Native analysis runs on every x86 file, and can cut off a function behind a loop, also in
  programs that are not obfuscated. `CHERNOBOG_IDA_KNOWN_FLAGS=0` prevents it. See the
  [known wrong results](docs/reference/limits.md#known-wrong-results).
- Microcode and pseudocode change for one decompilation. The database gets cross-references,
  functions and comments, and in some cases patched bytes that IDA can revert. Some comments
  replace yours: [proofs and mutation](docs/architecture/proofs-and-mutation.md).
- Options that take something for granted, such as constant contents of writable memory, are
  off: [choosing options](docs/guides/choosing-options.md).

It does not unpack programs, defeat anti-debugging, or turn virtualized code into
pseudocode. [Limits](docs/reference/limits.md) lists the budgets, and
[verification](docs/development/verification.md) what has been compared with what.

## Documentation

- **Start** — [Installation](docs/getting-started/installation.md) ·
  [Building](docs/getting-started/building.md) ·
  [First function](docs/getting-started/first-function.md)
- **Guides** — [Choosing options](docs/guides/choosing-options.md) ·
  [Scripting](docs/guides/scripting.md) ·
  [Evidence workspace](docs/guides/evidence-workspace.md) ·
  [Execution recordings](docs/guides/recordings/README.md) ·
  [Z3 pseudocode](docs/guides/z3-pseudocode.md) ·
  [Troubleshooting](docs/guides/troubleshooting.md)
- **[Architecture](docs/architecture/README.md)** — [Pipeline](docs/architecture/pipeline.md) ·
  [Proofs and mutation](docs/architecture/proofs-and-mutation.md) ·
  [Source map](docs/architecture/source-map.md)
- **Reference** — [Actions](docs/reference/actions.md) ·
  [Options](docs/reference/options/README.md) ·
  [IDC functions](docs/reference/idc/README.md) ·
  [Python interface](docs/reference/python.md) ·
  [`chernobog-trace`](docs/reference/chernobog-trace.md) ·
  [Scripts](docs/reference/scripts.md) ·
  [Limits](docs/reference/limits.md)
- **[Specifications](docs/specifications/README.md)** —
  [Hikari](docs/specifications/hikari/README.md) ·
  [MBA](docs/specifications/mba/README.md) ·
  [Native x86](docs/specifications/x86/README.md) ·
  [ARM64 pointer authentication](docs/specifications/arm64/pointer-authentication.md) ·
  [Emulation](docs/specifications/emulation/README.md) ·
  [VM regions](docs/specifications/vm/README.md)
- **[Records](docs/records/README.md)** — dated measurements with their inputs and hashes
- **Development** — [Contributing](CONTRIBUTING.md) ·
  [Testing](docs/development/testing.md) ·
  [Verification](docs/development/verification.md) ·
  [Documentation policy](docs/documentation-policy.md)
- **Releases** — [6.5.0](changelog/6.5.0.md) · [6.4.0](changelog/6.4.0.md) ·
  [6.3.0](changelog/6.3.0.md) · [6.0.0](changelog/6.0.0.md)

The pages describe the current source. Release 6.5.0 has no execution recordings.

## License

This project is provided for educational and research purposes.

## Acknowledgments

- The IDA Pro and Hex-Rays teams for their reverse engineering tools
- The Z3 theorem prover team for their SMT solver
- The Hikari project for documenting its obfuscation techniques
- The D810 project for foundational deobfuscation research
- [CoBRA](https://github.com/trailofbits/CoBRA) for the generator of MBA candidates
- [rax](https://github.com/HexRaysSA/rax) for emulation and execution recordings
- The reverse engineering community for its research on deobfuscation
