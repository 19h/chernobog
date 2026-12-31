[← Recordings](README.md) · [Comparing](compare.md) · [Proofs](../../architecture/proofs-and-mutation.md)

# Checking conclusions

chernobog and IDA conclude things about a program without running it: this branch is never
taken, this variable never changes, this call does not return. A recording can show that such
a conclusion is wrong.

It cannot show that one is right. Every execution in it can agree, and the next one may not.
Nothing on this page changes what chernobog concludes, or the database. When you want it, the
solver [begins](order.md) where a recording disagrees.

## In IDA

Attach a recording, decompile the functions that matter, then ask:

```python
for row in trace("consistency", 1, result="disagreed")["rows"]:
    print(row["database_address"], row["says"], row["source"], row["observed"], row["event"])
```

```text
0x2012eb always goes on at 0x2012e0 references 0x2012ed 52
0x2013b1 never comes back references None 1
0x203404 reads always find the bytes 28000000 global constants 0x9 483
```

`trace` is the [helper for scripts](../scripting.md#recordings). In this example, the
instruction at `0x2012eb` ends a loop, which the
[analysis of conditions](../../specifications/x86/control-flow-repair.md#known-conditions) has
taken for endless. The second row follows from the first one. The variable in the third row
was changed through a pointer, although
[an option](../../reference/options/deobfuscation.md) said that this does not happen.

`event` is where the recording disagrees. Give it to the other questions, or to
`trace("registers", 1, event=483)`, to see everything that is known there.

| Claims of | Are there |
|---|---|
| The decompiler: simplified expressions, branches, targets, constants and strings | After the function was decompiled with chernobog. `function="0x401000", decompile=True` does it now |
| The [native analysis](../../specifications/x86/proof-ownership.md) | When it has published them |
| IDA: targets of indirect jumps and calls, jumps that lost a way, calls that do not return | Always |

A patch, undo or another base address removes the claims of the decompiler until the function
is decompiled again. Another function boundary removes those of this function.

## Results

| `result` | Meaning |
|---|---|
| `corroborated` | At least one observation agrees, and none disagrees |
| `disagreed` | At least one observation is not what the claim says. `observed` is what was there instead |
| `incomplete` | The recording does not decide it. `reason` tells why: the instruction did not run, or its registers were not recorded |
| `incomparable` | Both are not about the same thing, for example because other code ran at this address |

`agreeing` and `disagreeing` count the observations. `standing` also tells what the claim is
based on:

| `standing` | Meaning |
|---|---|
| `proven` | It was derived from the code, and no recording disagrees. It holds under the [assumptions](../../architecture/proofs-and-mutation.md) of this proof |
| `observed`, `consensus` | One recording agrees with an unproven claim, or several do |
| `contradicted` | A recording disagrees, whatever the claim is based on |
| `unknown` | No recording decides it |

With `with`, several recordings are asked together: a number, a name, or a tag for a
[group](compare.md#groups). One that disagrees is enough.

For one function, the [evidence workspace](../evidence-workspace.md#recorded-observations) shows
what each attached recording has seen, with everything that tells where it comes from.

## What a disagreement means

- **An assumption is not true.** Options that permit more, such as constants in writable
  memory, are the most frequent reason.
- **The analysis is wrong.** The row has what is needed to show it: the claim, the event and
  the value.
- **The claim is about something else.** A buffer that the pseudocode shows as `"stdin"`
  had the name of a file in this run.

## Without IDA

Export the claims of a database into a file, and check later recordings against it, for
example after each build of a test:

```python
import json
json.dump(trace("consistency", 1, export=True), open("claims.json", "w"))
```

```sh
chernobog-trace consistency run.rxt --claims claims.json --result disagreed
```

The exit status is 5 when the recording refutes a claim. `--kind`, `--address`, `--events` and
`--window` limit the question; `--count` only prints how many claims have each result. The
program of the claims is found in the recording by its digest or build ID, wherever it was
loaded.

This repository has an example:

```sh
chernobog-trace consistency tests/fixtures/trace/pair-a.rxt \
    --claims tests/fixtures/trace/pair-claims.json --result disagreed
```

```text
claim  kind      database_address  says                        result     agreeing  disagreeing  event  observed
0      flow      0x2012e0          always goes on at 0x2012d0  disagreed  12        3            274    0x2012e2
19     no-return 0x201274          never comes back            disagreed  0         3            18     -
```

Some rows and columns are left out here.

## Your own claims

`trace("consistency", 1, claims=[...])` and the file take claims of your own. The file is an
object with `claim_schema`, which is 1, `program` as in an exported file, and `claims`.
Addresses are those of the database.

| `kind` | Says | Needs |
|---|---|---|
| `flow` | After the instruction, execution only goes on at one of `values` | `values` |
| `value` | A register or access of the instruction always has one of `values` | `of`, `values` |
| `equal` | It always has the result of a calculation | `of`, `inputs`, `term` |
| `memory` | Whoever reads this memory finds these bytes | `bytes` |
| `text` | The program has this text. With a `function`, when this function runs | `text`; the address can be missing |
| `unreached` | Nothing runs from the address up to `last` | |
| `no-return` | The call never comes back | |

All of them can have `code`, the bytes of the instruction: `48 8b 05 .. .. .. ..` leaves out
what the loader changes. Other code at the address is then never compared. In IDA, the bytes
of the database are used when it is missing. `basis` is `proof`, `analysis` or `observation`,
and `source` is free text.

`of` is written as for [values](state.md): `eax` is the register before the instruction,
`eax:after` the one behind it, and `read` or `write` what it read or wrote. This says that
`lea eax, [rax + rsi * 2]` adds two numbers that were in other registers before:

```json
{"kind": "equal", "address": "0x1070", "of": "eax:after",
 "inputs": [{"name": "x", "address": "0x106a", "of": "edi"},
            {"name": "y", "address": "0x106a", "of": "esi"}],
 "term": {"op": "add", "bits": 32,
          "operands": [{"op": "input", "bits": 32, "input": 0},
                       {"op": "input", "bits": 32, "input": 1}]}}
```

An input is the value at the last execution of its address before the result. Both must be in
the same block. `op` is `number` with `value`, `input` with its position in `inputs`, `add`,
`subtract`, `multiply`, `divide`, `and`, `or`, `xor`, `not`, `negate`, `zero-extend`,
`sign-extend`, `low`, `high`, `shift-left`, `shift-right`, `shift-right-signed`, `equal`,
`unequal`, `below` or `less`. `bits` is the size of its result, up to 64.

## Limits

- Claims about loops and memory that chernobog has only simplified late in the decompiler are
  not collected: the microcode then has other values in the registers than the program.
- Copies of code that the unflattening makes for one case are left out, too.
- An `equal` claim is checked at the first 65,536 executions, and a `memory` claim at as many
  reads. `limited` tells that there were more.
- `text` needs a recording with memory, and `equal` one with registers. The first question
  about `text` or `no-return` reads the whole recording.
