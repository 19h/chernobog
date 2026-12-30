[← Documentation home](../../README.md) · [Installation](installation.md)

# Building

How to build the plugin, and the reader for recordings without IDA.

## Requirements

| Tool | Note |
|---|---|
| IDA SDK with `IDA_SDK_VERSION` 940 | `IDASDK` names its directory. Any other version is refused, also a newer one: the binary for 9.4 runs in 9.5 |
| CMake 3.27, Ninja, Git | |
| C++ compiler | C++23 for CoBRA, C++17 for the rest |
| Python 3 | Checks the CoBRA sources at configuration |
| Rust, stable, with Cargo | Builds rax. The target of the build must be installed, for example `rustup target add aarch64-apple-darwin` |

macOS builds are for 13.3 or later. Set `CMAKE_OSX_DEPLOYMENT_TARGET` for another version;
Z3 needs at least this one.

## Build

```sh
git clone --recursive https://github.com/19h/chernobog.git
cd chernobog
export IDASDK=/path/to/ida-sdk
make build
```

In a clone without submodules, run `git submodule update --init --recursive` first.

`make build` is the preset `native-release` in the directory `build/`:

```sh
cmake --preset native-release
cmake --build --preset native-release
```

The first configuration downloads Z3 4.16.0, Zstandard 1.5.7 and SQLite 3.55.0. Z3, CoBRA
and rax are built from source, which takes most of the time of the first build.

The plugin is written to the plugin directory of the SDK: `bin/plugins`, or
`src/bin/plugins` in the layout of the GitHub SDK. If the SDK is read-only, choose another
place:

```sh
cmake --preset native-release -DCHERNOBOG_PLUGIN_OUTPUT_DIR=local-plugins
```

A relative path is below `build/`. `make install` looks in all these places and takes the
newest file, see [installation](installation.md#from-a-build).

## Options of CMake

| Option | Default | Meaning |
|---|---|---|
| `CHERNOBOG_WITH_COBRA` | `ON` | `OFF` builds without CoBRA. The MBA backend is then [Legacy](../specifications/mba/synthesis.md) |
| `CHERNOBOG_PLUGIN_OUTPUT_DIR` | empty | Directory of the plugin |
| `BUILD_TESTING` | `ON` | [Test programs](../development/testing.md) |
| `CHERNOBOG_ZSTD_SOURCE_DIR`, `CHERNOBOG_SQLITE_SOURCE_DIR` | empty | Local sources, for a build without a network |

## Pinned sources

rax and CoBRA are pinned to a revision. The configuration stops when

- a submodule is missing, is at another revision, or has local changes;
- the sources of CoBRA are not the recorded base with the recorded patches from
  `patches/cobra/`. This check reads the Git history of `vendor/cobra`. In a shallow
  clone, run `git -C vendor/cobra fetch --unshallow` first.

After you pull, run `git submodule update --init --recursive`.

## Other platforms

| Target | Host | Command | Result |
|---|---|---|---|
| macOS ARM64 | macOS | `make build-macos-arm64` | `chernobog_macos-arm64.dylib` |
| macOS x86-64 | macOS | `make build-macos-x86_64` | `chernobog_macos-x86_64.dylib` |
| Linux x86-64 | Linux, or macOS with Docker | `make build-linux-clang` | `chernobog_linux-x86_64.so` |
| Windows x86-64 | Any, with LLVM and xwin | `make build-windows-clang` | `chernobog_windows-x86_64-clang.dll` |

The results are in `out/artifacts/`. `make all-platforms` builds what the host can build.

The Windows build uses `clang-cl`, `lld-link`, `llvm-lib` and `llvm-rc` from `PATH`, and the
CRT and SDK files that xwin downloads:

```sh
xwin --accept-license splat --output /path/to/xwin
export XWIN_ROOT=/path/to/xwin
make build-windows-clang
```

The release binaries do not come from these commands. CI builds each of them on its own
platform, the Windows ones with MSVC: `.github/workflows/build.yml`.

## chernobog-trace alone

The reader for recordings needs no IDA SDK, no submodules and no Rust:

```sh
cmake -S src/trace -B build-trace
cmake --build build-trace --config Release
ctest --test-dir build-trace --build-config Release --output-on-failure
```

The program is `build-trace/chernobog-trace`. In a build of the plugin it is
`build/src/trace/chernobog-trace`. The [reference](../reference/chernobog-trace.md) lists
its commands.
