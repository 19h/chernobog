[← Sample records](README.md)

# Indirect targets

What the probes for finite indirect targets expect, and on which inputs.

The current contract is in
[Indirect branches and calls](../../specifications/hikari/indirect-control.md).

The page that held these numbers names neither the IDA version of the runs nor the
hashes of the inputs. The numbers are the values that the probes require. The probes
below were not run again for this record. They need macOS, or binaries that are not in
this repository.

## Hikari demo programs

Added in `349ddfd` (2026-11-23). `tests/ida_hikari_demo_dispatch_probe.py` reads the
`obfuscated` executables of the indirect-branch demo of Hikari, which are arm64 Mach-O
files. It counts the computed jumps that are left in `main` after `MMAT_GLBOPT3`.

| Program | `CHERNOBOG_WRITABLE_CONST` | Computed jumps left |
|---|---|---:|
| AES | Off | 33 |
| Branches | Off | 4 |
| AES | `2` | 0 |
| Branches | `2` | 0 |

In each case the probe also requires:

- the calls and constants of the original program in the pseudocode, in two
  decompilations without the cache,
- the bytes of the text segment as before.

| Variable | Changes the run |
|---|---|
| `CHERNOBOG_PROBE_SLIDE` | Moves the database first. The numbers must be the same |
| `CHERNOBOG_PROBE_WRITE_RVA` | Adds a write reference to one slot. With `2`, the numbers of "off" must come back |

The probe runs through `tests/run_ida_smoke.py --enable-rax`, once for each executable.

## Late join

`tests/build_cfg_join_fixture.py` writes an arm64 or x86-64 program in which two callers
enter one shared dispatch, with state 0 and with state 1. The second caller is found
only after the first target is known. The program returns 71 or 83.

`tests/ida_cfg_join_probe.py` requires both results and the input in the pseudocode,
also after a second decompilation. In the variant with pointer authentication the target
cannot be listed after the join. There, the computed jump must stay.

The variant with raw authentication is for analysis only. It is not a test of pointer
authentication on a processor.

## Synthetic dispatch

```sh
python3 tests/build_finite_dispatch_fixture.py /tmp/finite-dispatch/fixture
python3 tests/build_finite_dispatch_fixture.py /tmp/nested-dispatch/fixture --nested
```

Both commands need macOS. `tests/ida_finite_dispatch_probe.py` then checks both targets,
the shared frame, unchanged bytes and function owners, and that a changed table byte or
permission removes the result.
