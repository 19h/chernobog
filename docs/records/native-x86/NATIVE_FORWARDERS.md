[← Native x86 records](README.md)

# Native forwarders

A comparison of callers whose forwarding functions were inlined with the original
program.

The current contract is in [Calls](../../specifications/hikari/calls.md).

The fixture `tests/forwarder_fixture.c` was added in `c05ca08` (2026-10-23).

| Function | Required |
|---|---|
| `direct_wrapper`, `aligned_wrapper`, `framed_wrapper` | Inlined |
| `indirect_wrapper` | Inlined. The call still reads the pointer, which the program changes between two runs |
| `chain_wrapper` | Inlined, and the wrapper in it too |
| `postprocess_wrapper`, which adds 1 to the result | Stays |
| `restore_wrapper`, which restores `rax` | Stays |
| `custom_wrapper` | Stays while its type has a user-defined calling convention |

`tests/test_forwarder_inline.py` compiles the pseudocode of `forward_caller` and
`negative_caller` in place of the original, and runs both programs with eight inputs and
two pointer targets: 16 cases. It compares the results, the number of calls and the last
argument. `tests/ida_forwarder_probe.py` also checks a second decompilation, the
function flags and the bytes.

```sh
python3 tests/test_forwarder_inline.py \
    --ida /path/to/idat --plugin /path/to/chernobog.so --output-dir /tmp/forwarder-inline
```

## Runs

| Date | Plugin | Host | Result |
|---|---|---|---|
| 2026-12-30 | Built from `dd9a1b5` with local changes, source fingerprint `a5d368b8249c` | Linux, x86-64 | 16 cases agree |

The original page reports the same 16 cases without a date, a host or an IDA version.
