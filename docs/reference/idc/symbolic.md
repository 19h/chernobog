[← IDC functions](README.md) · [Steps of a function](../../specifications/symbolic/steps.md)

# Formula functions

Functions that describe what the code of a function does. They change nothing in the
database, except for [a note of Hex-Rays](../../specifications/symbolic/steps.md).

| Function | Returns |
|---|---|
| `chernobog_symbolic(ea, options)` | What the function does for every input, as [text](../../specifications/symbolic/text.md) that is close to C |
| `chernobog_symbolic_open(ea, options)` | The number of a view, which has the same text when it is ready. The work goes on [in the background](#in-the-background) |
| `chernobog_symbolic_status(view)` | How far the view is |
| `chernobog_symbolic_lines(view, options)` | Some of its lines, in parts with their kinds |
| `chernobog_symbolic_cancel(view)` | Nothing. The work ends, and what is there stays |
| `chernobog_symbolic_close(view)` | Nothing. The view is forgotten |
| `chernobog_symbolic_code(ea, options)` | The [steps](../../specifications/symbolic/steps.md) of every machine instruction of the function, as text in JSON |

They need Hex-Rays. Every answer has `schema`, which is `1`, and either the result or
`error` with `code` and `message`. The code is `unavailable` when the function cannot be
translated, `cancelled` when somebody did not want to wait, and `invalid` for wrong options
and for a view that does not exist. The message says why, for example `there is no function at
this address`.

`options` is a JSON object, and can be left out. These are for an address:

| Option | Effect |
|---|---|
| `limit` | Not for the steps: after how many milliseconds a [simpler view](../../specifications/symbolic/text.md#views) takes the place of one that is not ready. 20,000 when it is missing |
| `patience` | Not for the steps: after how many milliseconds another thread begins with a quick view. 2,000 when it is missing |
| `part_size` | Reads the function in parts of about as many bytes |
| `without_microcode` | `true` translates the instructions without Hex-Rays |

The last two are for tests. They make chernobog do what it otherwise does only when Hex-Rays
[refuses](../../specifications/symbolic/steps.md#functions-that-hex-rays-refuses) a function.

## What a function does

The answer of `chernobog_symbolic` has these members:

| Name | Contents |
|---|---|
| `name` | Of the function |
| `detail` | `complete`, or `partial` or `quick` when the [time was over](../../specifications/symbolic/text.md#views) |
| `text` | The text, behind comments with what it [assumes](../../specifications/symbolic/text.md#proof-and-assumptions) |
| `addresses` | For each line of the text, the instruction that it comes from, or null |
| `assumptions` | Each assumption alone, with `kind`, `text`, and the `addresses` of the blocks where the text needs it. Without any, it has to hold everywhere |
| `unknown` | Instructions without a translation, as below |
| `counts` | `jumps`: lines with `goto`. `splits`: loops that were [split](../../specifications/symbolic/models.md) by a value. `questions`: for Z3, about ways. `impossible_ways`, `unknown_ways`: what it said. `hidden_stores`, `hidden_conditions`: what the text [leaves out](../../specifications/symbolic/text.md#what-is-left-out). `older_memories`: variables with all of memory |
| `problem` | Only when there is no full view for another reason than the time: what went wrong. The text is from a quick view then |
| `milliseconds` | `microcode`: for Hex-Rays. `code`: to make steps of its microcode. `prototype`: for its type and its frame. `names`: for the names in all views. `total`: until the text was there |

Names, prototypes, fields and named variables come from the database and the decompiler. IDA
waits until the answer is there, and shows a box with `Cancel` when it takes long. That is less
than a second for most functions. The largest ones can take longer than the limit, because a
quick view has none.

```c
auto answer = chernobog_symbolic(here());
print(answer);
print(chernobog_symbolic(here(), "{\"limit\": 5000}"));
```

### In the background

`chernobog_symbolic_open` reads the function, and returns. It has `view`, `name`, the address
`start` and the list `unknown`. Other threads make the text. They cannot ask the database, so
somebody has to call `chernobog_symbolic_status` again and again. Each call looks up names for
30 milliseconds at most, and takes the newest text:

| Name | Contents |
|---|---|
| `view`, `name`, `start` | As above |
| `working` | Whether another text can still come |
| `waiting` | Whether there are more names to look up, so that the next call should come at once |
| `cancelled` | Whether somebody has ended the work before it was ready |
| `version` | How many texts there were. It is `0` before the first one |
| `detail`, `lines` | Of the newest text: what it is, and how many lines it has. Null before the first one |
| `problem`, `milliseconds` | As above. `total` is missing before the first text |

A function that takes longer than the option `patience` gets a quick text first. The full one
replaces it.

`chernobog_symbolic_lines` returns the lines `from` up to `from + count` of the newest text,
10,000 at most, with its `version`. Each line has `indent`, `address` or null, and `tokens`. A
token is a list with its kind, its text and, for something in the program, its address. The
kinds are `plain`, `keyword`, `type`, `number`, `variable`, `name`, `field`, `label` and
`comment`.

A view stays until it is closed, also when the database changes meanwhile. There can be 64 of
them in a database, which forgets them when it is closed.

```python
import json, time, idc

def ask(text):
    return json.loads(idc.eval_idc(text))

view = ask("chernobog_symbolic_open(%#x)" % idc.here())["view"]
while ask("chernobog_symbolic_status(%d)" % view)["working"]:
    time.sleep(0.02)
ask("chernobog_symbolic_status(%d)" % view)
for line in ask("chernobog_symbolic_lines(%d)" % view)["lines"]:
    print("    " * line["indent"] + "".join(token[1] for token in line["tokens"]))
ask("chernobog_symbolic_close(%d)" % view)
```

## Steps

The answer of `chernobog_symbolic_code` has these members:

| Name | Contents |
|---|---|
| `code` | The text. `chernobog_symbolic_check` in the build directory compares it with [recordings](../../guides/recordings/README.md) |
| `own_rules` | Addresses of instructions that chernobog translates itself, because the microcode does not have them or is not exact |
| `unknown` | Instructions without a translation, with `address` and `name`. The registers that they change have an unknown value afterwards |
| `parts`, `reason` | Only for a function that was not read as a whole: its parts with `start`, `end` and `has_microcode`, and what Hex-Rays said |

```c
print(chernobog_symbolic_code(here()));
print(chernobog_symbolic_code(here(), "{\"without_microcode\": true}"));
```
