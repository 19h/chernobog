[← Sample records](README.md)

# Table arguments

A comparison of recovered call arguments with the program they came from, for every
input.

The current contract is in [Calls](../../specifications/hikari/calls.md).

The fixture `tests/finite_table_arguments_fixture.c` was added in `83fb404`
(2026-10-23). The case that reads data was added in `8fc20a0` on the same day.

| Case | Required |
|---|---|
| Direct call, argument from two read-only tables | The constant argument |
| The same with the first table in writable memory | The read stays |
| Two calls with side effects in the argument | Both calls stay, and their results stay apart |
| Read of a global whose address comes from tables | The global is named, and its value is read at run time |

`tests/test_finite_table_arguments.py` compiles the pseudocode in place of the original
functions, and runs both programs for all 256 values of the index. The fixture changes
the writable table and the global for each value.

```sh
python3 tests/test_finite_table_arguments.py \
    --ida /path/to/idat --plugin /path/to/chernobog.so --output-dir /tmp/table-arguments
```

## Runs

| Date | Plugin | Host | Result |
|---|---|---|---|
| 2026-12-30 | Built from `dd9a1b5` with local changes, source fingerprint `a5d368b8249c` | Linux, x86-64 | All 256 inputs agree |

The original page reports the same comparison without a date, a host or an IDA version.
