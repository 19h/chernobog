[← Documentation home](../../README.md) · [Scripting guide](../guides/scripting.md) · [Recording functions](idc/recordings.md)

# Python interface for recordings

`chernobog_trace` is a Python package for scripts that run in IDA. `make install` installs it
together with the plugin. It asks the plugin the same questions as the
[IDC functions](idc/recordings.md) and gives the answers as objects with types:

```python
from chernobog_trace import TraceSession

session = TraceSession.current()
recording = session.attach("run.rxt")
for event in recording.events(address=0x401200):
    print(event.sequence, event.changes, event.state().registers["rax"])
```

Only `TraceSession`, the objects that it gives, `ask` and the exceptions are meant for scripts.
The other modules of the package belong to the windows.

## Conventions

- Addresses, sizes and values are `int`, and contents of memory and code are `bytes`. What the
  recording does not have is `None`.
- `address` is where the database has something. `recorded_address` is where the recording has
  it. Arguments follow the same rule.
- A place can be a number, or `range(first, end)` without `end`, or a list of both. An empty
  list is an error, because it would leave out the filter.
- Further keyword arguments are the options of the [IDC function](idc/recordings.md), such as
  `reads=0x404000`, `type="call"`, `changes="rax"`, `window=2` or `events=range(100, 200)`.
- `row` of each object is the answer of the IDC function, which can have more than the members.
- Rows are asked for in parts while a loop goes through them. The loop gets all of them, unless
  `limit` is given.
- Like everything in IDA, this can only be used in the main thread.

## TraceSession

`TraceSession.current()` is about the database that is open. After another one was opened, its
objects raise `NoRecording`.

| Member | Result |
|---|---|
| `attach(path, name=, tags=, temporary=, progress=)` | The `Recording`, when it is loaded |
| `recordings()`, `active` | All that are attached, and the one that windows show |
| `recording(which)` | One of them, by its number, name or tag |
| `find(which)` | A list of them. `which` can also be a list |
| `coverage(recordings, shared=, without=)` | What several of them ran together. All, when `recordings` is missing |
| `compare(a, b)` | A `Comparison`. A side is a recording, a number, a name, a tag for a group, or a list |
| `priority(mode, deterministic=, function=)` | What the solver has [examined](../guides/recordings/order.md). With a mode, changes its order |
| `ask(name, ...)` | The answer of `chernobog_trace_NAME`, as a dictionary |

## Recording

| Member | Result |
|---|---|
| `events(address, ...)` | `Event` for each instruction, in their order. `reversed()` begins with the last one, `count()` only counts |
| `event(number)` | One of them |
| `state_at(number)` | The `State` at an event |
| `coverage(address, ...)` | `ExecutedCode` for each address. `summary()` has the sums, `ranges()` and `functions(unobserved=)` have other rows |
| `values(address, of, ...)` | `ValueCount` for each value of a register or access. `summary()` has the range |
| `value_history(address, of, ...)` | `ValueAt`, the same values in their order |
| `calls(...)` | `Invocation`: `at=` an event, `by=` an invocation, or of the function at `address=`. Its `callees()` are the calls that it made |
| `call_counts(...)`, `function_calls(...)` | How often each instruction or function called which one. `calls()` of the result is the sum |
| `strings(...)`, `allocations(...)`, `code_versions(...)` | [Texts](../guides/recordings/strings.md), [memory](../guides/recordings/state.md) that the program allocated, and [code](../guides/recordings/code.md) that it made or changed |
| `consistency(function, ...)` | `CheckedClaim` for each [conclusion](../guides/recordings/consistency.md) about the program |
| `modules()`, `contexts()`, `spaces()`, `windows()` | What it consists of |
| `name`, `mapping`, `instructions`, `details`, `status()` | Its name, whether its program is that of the database, its length, what was captured, and everything about its state |
| `select(...)`, `describe(...)`, `wait(progress)`, `cancel()`, `detach()` | Change what later questions are about, or its labels; wait for it; stop loading; remove it |

Every result with rows has `first()`, `count()` and `facts()`. The last one is what the answer
tells about all rows.

## State

`recording.state_at(number)` and `event.state()` read only what is used:

```python
state = recording.state_at(104819)
print(state.registers["eax"], state.registers_after["rax"])
print(state.memory(0x404000, 32).data)
print(state.memory(recorded_address=state.registers["rsp"], size=8))
for use in state.uses(0x404000, 4, "write"):
    print(use.event, use.data)
```

| Member | Result |
|---|---|
| `registers`, `registers_after` | A mapping of names to numbers or `None`. Parts such as `eax` work, too |
| `memory(address, size, after=)` | `data` is all bytes, or `None` when some are not known. `bytes_or_none` has one entry for each byte, and `runs` tells where they come from. `is_certain` is `False` when something else can have changed them |
| `uses(address, size, kinds)` | `MemoryUse` for each `read`, `write`, `change` or `gap` in the whole recording |
| `callers()` | The invocations around the event, the innermost one first |

## Comparison

```python
session.attach("good.rxt", name="baseline")
session.attach("bad.rxt", name="alternate")
comparison = session.compare("baseline", "alternate")
print(comparison.coverage_summary())
for place in comparison.code(ranked=True, limit=10):
    print(place.name, hex(place.offset), place.change, place.a["executions"], place.b["executions"])
```

`summary()` counts the differences of every kind. `images`, `code`, `branches`, `calls`,
`functions`, `values`, `memory`, `strings`, `consensus` and `path` are the
[tables](../guides/recordings/compare.md#questions). Their rows are `Difference`; `a` and `b`
have what the row tells about each side.

## Progress and cancelling

`progress` is a function with two arguments: how much is done, and how much there is, or `None`
when that is not known. Loading and all rows take one. When it returns `False`, the work stops
with `TraceCancelled`:

```python
def show(done, total):
    ida_kernwin.replace_wait_box(f"{done} of {total or '?'}")
    return not ida_kernwin.user_cancelled()


for text in recording.strings(least=8, progress=show):
    print(text.text)
```

The function is called after each part with up to 1,000 rows. Leaving the loop also stops it.

## Exceptions

All of them are a `TraceError` with the `code` of the
[IDC functions](idc/recordings.md#conventions):

| Exception | `code` |
|---|---|
| `InvalidQuestion`, also a `ValueError` | `invalid` |
| `NoRecording`, also a `LookupError` | `no-recording` |
| `NotLoaded` | `loading` |
| `TraceCancelled` | `cancelled` |
| `Unavailable` | `unavailable` |
| `NotMapped` | `unmapped`, `ambiguous`, `stale` |
| `DamagedRecording` | `damaged` |
| `PluginMissing` | `missing`: the plugin is not loaded |
| `TraceError` itself | `failed`, `storage`, `internal` |
