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
| `chernobog_symbolic_find(view, options)` | The [line](#find-a-line) for an address, or the next one with some words |
| `chernobog_symbolic_variable(view, options)` | What a [variable](#variables) is, which lines set it, and where recordings have its values |
| `chernobog_symbolic_formulas(view, options)` | The same as the text, as [formulas for solvers](#formulas-for-solvers) |
| `chernobog_symbolic_label(view, options)` | Which recordings are used to find [labels](#labels) for the lines of a view: recorded, proved or unknown |
| `chernobog_symbolic_evidence(view)` | What each of them says about the view |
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
| `fixed` | Not for the steps: a list of inputs with [a value](#values-of-inputs) |
| `formulas` | Only for `chernobog_symbolic`: `true` adds the [formulas](#formulas-for-solvers) |
| `part_size` | Reads the function in parts of about as many bytes |
| `without_microcode` | `true` translates the instructions without Hex-Rays |

The last two are for tests. They make chernobog do what it otherwise does only when Hex-Rays
[refuses](../../specifications/symbolic/steps.md#functions-that-hex-rays-refuses) a function.

### Values of inputs

With the option `fixed`, the text only tells what the function does for
[some values](../../specifications/symbolic/text.md#values-of-inputs) of its inputs. Each
item of the list has one place and one value:

| Member | Meaning |
|---|---|
| `register` | A register at the start of the function, or a part of it, by a name that [recordings](../../guides/recordings/state.md#values) understand: `rdi`, `edi`, `rdi[0,4]` |
| `slot` | Something on the stack at the start, by its distance to the stack pointer. At `0` is the address to which the function returns |
| `address` | Data of the program at the start |
| `always` | `true` together with `address`: the data has this value for as long as the function runs |
| `value` | A number without a sign |
| `points_to` | Instead of `value`: an address of the database |
| `bytes` | The size of the value, from 1 to 8. A register has one already, and an address has that of a pointer when it is missing |

A value that is not possible is an error with the code `invalid`, and the message says why.
Whether the function itself changes data with `always` is only known later. Then the view
has a `problem` and no text.

```python
import json, idc

fixed = [{"register": "esi", "value": 3}, {"address": 0x404010, "bytes": 4, "value": 0}]
options = json.dumps(json.dumps({"fixed": fixed}))
print(json.loads(idc.eval_idc("chernobog_symbolic(here(), %s)" % options))["text"])
```

## What a function does

The answer of `chernobog_symbolic` has these members:

| Name | Contents |
|---|---|
| `name` | Of the function |
| `detail` | `complete`, or `partial` or `quick` when the [time was over](../../specifications/symbolic/text.md#views) |
| `text` | The text, behind comments with what it [assumes](../../specifications/symbolic/text.md#proof-and-assumptions) |
| `formulas` | Only with the option `formulas` |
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
| `labels` | How far the [labels](#labels) are. Null when nobody wants them |

A function that takes longer than the option `patience` gets a quick text first. The full one
replaces it.

`chernobog_symbolic_lines` returns the lines `from` up to `from + count` of the newest text,
10,000 at most, with its `version`. Each line has `indent`, `address` or null, and `tokens`, and
it can have a [`label`](#labels). A
token is a list with its kind, its text and, for something in the program, its address. The
kinds are `plain`, `keyword`, `type`, `number`, `variable`, `name`, `field`, `label` and
`comment`. Registers, as in `out rbx = x`, are of the kind `name`.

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

### Find a line

`chernobog_symbolic_find` searches the newest text. Its answer has `version`, and `line`, which
is null when there is none. The options are one of these two:

| Option | Finds |
|---|---|
| `address` | The first line that comes from this instruction. When the text leaves it out, it is that of the closest instruction before it |
| `text` | The first line with this text, and with `backward` the last one. `from` is the number of the line where the search begins, which is a result, too. Large and small letters from A to Z are the same |

### Variables

`chernobog_symbolic_variable` describes one variable of the newest text. The option
`variable` is its name there, such as `v3`. A name that the text does not have is an error
with the code `invalid`.

| Name | Contents |
|---|---|
| `version`, `variable` | The number of the text, and the name |
| `type` | As in its declaration, with a space or a star at the end |
| `kind` | `parameter`, `merged`: it gets its value on several ways. `rounds`: it counts those of a loop. `held`: it has the value of an expression. `result`: of a call, or of an instruction that is only known by name. `frame`: a place in the frame with a name |
| `set`, `used` | The numbers of the lines that give it a value, and of those that read it |
| `sources` | The [instructions](../../specifications/symbolic/text.md#where-values-come-from) that give it a value |
| `input` | Only for a parameter: its place, with `register` or `slot`, and its size in `bytes`. This is the whole parameter when the database has the prototype, and otherwise the part that the text uses. Together with a value, it is an item for the option [`fixed`](#values-of-inputs) |

Each source has an `address`, and [`of`](../../guides/recordings/state.md#values).
Together, they are a place for [`chernobog_trace_values`](recordings.md#contents), which
then returns the values that the variable had. `of` is null for a flag of the processor,
because recordings have no names for single flags. `lines` has the lines of the text that
set this value. It is empty for what the caller gives.

```python
options = json.dumps(json.dumps({"variable": "v4"}))
answer = ask("chernobog_symbolic_variable(%d, %s)" % (view, options))
for source in answer["sources"]:
    print(source)
```

```text
{'address': '0x2012e2', 'of': 'r8[0,1]:after', 'lines': [20]}
{'address': '0x2012f8', 'of': 'r8[0,1]:after', 'lines': [23]}
```

### Formulas for solvers

`chernobog_symbolic_formulas` returns the `version` of the newest text, and `formulas`,
which are [this text in SMT-LIB 2](../../specifications/symbolic/formulas.md). They are
null before the first text.

With the option `line`, the number of a line, the formulas end with a question: is there
an input with which execution comes to this line? A line to which execution does not
come, such as a comment or a bracket, is an error with the code `invalid`.

```python
import json, subprocess, idc

def ask_view(name, view, **options):
    options = json.dumps(json.dumps(options))
    return ask("chernobog_symbolic_%s(%d, %s)" % (name, view, options))

line = ask_view("find", view, address=idc.here())["line"]
text = ask_view("formulas", view, line=line)["formulas"]
answer = subprocess.run(["z3", "-in", "-T:10"], input=text, capture_output=True, text=True)
print(answer.stdout)
```

### Labels

`chernobog_symbolic_label` compares a view with the
[recordings](../../guides/recordings/README.md) that are attached, and returns at once. The work
begins when the last text of the view is there. It changes nothing in the text. Another call
begins again, for example when another recording was attached.

| Option | Effect |
|---|---|
| `recordings` | A list with the numbers of those to use. When it is missing, these are all that fit to the database. `[]` leaves only what can be proved |
| `calls` | How many calls are followed in each recording, when they show all of its ways. 16 when it is missing |
| `limit` | After how many milliseconds the search for inputs ends. 2,000 when it is missing |

The answer has `recordings`, the numbers of those that are used, and `omitted`, with the reason
for each one that is not. A number in the option that cannot be used is an error.

`labels` in the answer of `chernobog_symbolic_status` has these members:

| Name | Contents |
|---|---|
| `working` | Whether other labels can still come |
| `version` | How often there were others. `label_version` in the answer of `chernobog_symbolic_lines` is the same number |
| `stage` | `counted`: the addresses in the recordings were compared. `followed`: recorded calls were followed, too. `searched`: everything is there. Null before the first one. A view with values of inputs has no stage `counted`, because addresses do not tell them |
| `problem` | Only when something went wrong |

Each line that execution can come to has a `label` then. A bracket has none. For a condition, it
is the one of the lines below it.

| `label` | Other members |
|---|---|
| `recorded` | `count`: how often. `exact` is `false` when it can be more often. `recording` and `event`: the first time, for [`chernobog_trace_events`](recordings.md#contents) and others |
| `proved` | No recording has it, and there is an input with which the function comes there. `needs_results` is `true` when called functions have to return certain values for that. Nobody knows whether they can |
| `unknown` | `reason`: `limit`, `no path` or `undecided`, as for [ways](../../specifications/symbolic/models.md#inputs-that-take-a-way). It is missing before the stage `searched`, because nobody has looked |
| `impossible` | Only in a view that is not complete |

`uncertain` is `true` when a recording can have it, but does not tell. An example is the start of
the function before its calls were followed.

`chernobog_symbolic_evidence` has `version` and `stage` as above, the label of the `start`, in
`ways` how many ways of the [model](../../specifications/symbolic/models.md) have each label, and
`recordings`. Each of those has the number `recording`, and:

| Name | Contents |
|---|---|
| `calls`, `followed`, `complete` | Recorded calls, how many of them were followed, and how many to their end |
| `calls_with_other_values`, `calls_without_values` | When inputs have [a value](#values-of-inputs): calls that had another one, and those where the recording does not tell. `calls` has only the others |
| `has_all_calls` | `false` when there are more than 2,000 calls, and so only some of them were asked for the values of their inputs |
| `instructions`, `left_out` | Of the followed calls. The steps from one instruction to another that none of them shows |
| `equal`, `wrong` | How many values are equal to those of the view, and how many calls contradict it |
| `problems` | The first contradictions, with `event`, `place`, and the values `recorded` and `calculated` |
| `refuted_steps` | Steps that the view calls impossible, with `from`, `to`, `count` and `event` |
| `refuted_assumptions` | What the view assumes and is not so, with `text` and `event`. Nothing is said about the rest of such a call |
| `not_compared` | Values that could not be compared, with `place`, `reason`, `count` and `event` |
| `ends` | Why calls were not followed any longer, and how often |
| `problem` | Why the recording was not used, or only a part of it. The other members can be missing then |

[Models](../../specifications/symbolic/models.md#comparison-with-recorded-calls) explains the
comparison. This prints the lines of a view that no recording shows:

```python
import json, time, idc

def ask(text):
    return json.loads(idc.eval_idc(text))

view = ask("chernobog_symbolic_open(%#x)" % idc.here())["view"]
ask("chernobog_symbolic_label(%d)" % view)
while True:
    status = ask("chernobog_symbolic_status(%d)" % view)
    if not status["working"] and not status["labels"]["working"]:
        break
    time.sleep(0.02)
for line in ask("chernobog_symbolic_lines(%d)" % view)["lines"]:
    label = line.get("label", {}).get("label", "recorded")
    if label != "recorded":
        print("%-8s" % label, "".join(token[1] for token in line["tokens"]))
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
