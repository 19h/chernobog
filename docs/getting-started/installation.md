[← Documentation home](../../README.md) · [Building](building.md) · [First function](first-function.md)

# Installation

Install a released binary or a build of your own. One binary works in IDA 9.4 and IDA 9.5.
The Hex-Rays decompiler is required.

## From a release

The [releases](https://github.com/19h/chernobog/releases) have the plugin for each platform.
Copy it to the `plugins` directory of your IDA user directory and call it `chernobog`:

| Platform | File of the release | Copy to |
|---|---|---|
| Linux x86-64, ARM64 | `chernobog_linux-x86_64.so`, `chernobog_linux-arm64.so` | `~/.idapro/plugins/chernobog.so` |
| macOS x86-64, ARM64 | `chernobog_macos-x86_64.dylib`, `chernobog_macos-arm64.dylib` | `~/.idapro/plugins/chernobog.dylib` |
| Windows x86-64, ARM64 | `chernobog_windows-x86_64.dll`, `chernobog_windows-arm64.dll` | `%APPDATA%\Hex-Rays\IDA Pro\plugins\chernobog.dll` |

If you set `IDAUSR`, use the `plugins` directory there. Z3 and rax are linked into the
plugin. The Linux x86-64 binary of release 6.5.0 needs glibc 2.38 and the libstdc++ of
GCC 13 or later. On an older system, [build](building.md) the plugin.

Releases after 6.5.0 have two more kinds of files:

| File of the release | For |
|---|---|
| `chernobog_python.zip` | The windows and the [Python interface](../reference/python.md). Extract it into the `plugins` directory |
| `chernobog-trace_PLATFORM.tar.gz`, for Windows `.exe` | [`chernobog-trace`](../reference/chernobog-trace.md), which reads recordings without IDA. Put it anywhere |

This documentation describes the current source, which has more than release 6.5.0. In
particular, that release cannot open [execution recordings](../guides/recordings/README.md).

## From a build

```sh
make install
```

builds the plugin, copies the newest binary it finds to `~/.idapro/plugins`, and adds the
windows. On macOS it also signs the copy with an ad-hoc signature. `chernobog-trace` goes to
`~/.local/bin`, or to the directory that you give with `make install TOOL_DIR=DIRECTORY`.

Without `make`, copy these files into the `plugins` directory:

| File | For |
|---|---|
| `chernobog.so`, `.dylib` or `.dll` from the build | The plugin |
| `python/chernobog_evidence.py` | [Evidence windows](../guides/evidence-workspace.md) |
| `python/chernobog_trace_view.py` and the directory `python/chernobog_trace/` | [Windows for recordings](../guides/recordings/README.md) |

The plugin works without the Python files. They must come from the same version as the
plugin: for release 6.5.0, take `chernobog_evidence.py` from its tag.

Keep one copy of the plugin. Two files with different names in the `plugins` directory are
two plugins that install the same hooks.

## Check

Open a database. The Output window says

```text
[chernobog] 117 IDC functions registered; run chernobog_help() for the list
...
[chernobog] MBA rule registry initialized: 108 registered, 108 verified, 0 rejected, 108 patterns
...
[chernobog] Plugin ready (1 components initialized)
```

The last two lines appear when the decompiler is loaded. If chernobog is loaded first, it
waits for it and tries again. `chernobog_version()` in the IDC command line returns the
revision, the SDK and the revision of rax of the loaded binary.

If a line is missing, see [troubleshooting](../guides/troubleshooting.md). Otherwise go on
with [the first function](first-function.md).

## Remove

Delete the files. Databases need no cleaning to open without the plugin. Comments,
references and patched bytes that chernobog wrote stay in them:
[what changes a database](../architecture/proofs-and-mutation.md).
