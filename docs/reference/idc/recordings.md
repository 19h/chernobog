[← IDC functions](README.md) · [Recordings guide](../../guides/recordings/README.md)

# Recording functions

Questions about execution recordings (`.rxt`) that are attached to the database. The
[guide](../../guides/recordings/README.md) explains the results with examples;
[`chernobog-trace`](../chernobog-trace.md) answers the same questions without IDA, and the
[Python interface](../python.md) turns the answers into objects.

## Conventions

- `recording` is a number from `chernobog_trace_import` or `chernobog_trace_list`. `0` is
  the active recording.
- `options` is JSON text with an object. The argument can be left out. Numbers can also be
  text, such as `"0x401200"`. An unknown option is an error.
- Every answer is JSON with `schema`. It has either `error` with `code` and `message`, or
  the result. `status` and `mapping` come first in a result about one recording.
- A value that the recording does not have is `null`, never zero.
- **Options** for code take addresses of the database, wherever the program was loaded.
  Options for addresses of the recording begin with `recorded_`. `reads`, `writes` and
  `accesses` take addresses of the recording, too.
- **Rows** have the recorded address in `address`, `site` and `target`, and that of the
  database in `database_address`, `database_site` and so on. It is `null` for code and
  memory outside of the program. The rows of `chernobog_trace_coverage` are the exception:
  their `address` is that of the database, unless `recorded` is set.
- `limit` limits the rows: 100 if it is missing, 10000 for coverage, and at most 1000000.
  `next` tells where to go on with `from` or `before`, or is `null`.

| `code` of an error | Meaning |
|---|---|
| `invalid` | An argument or option is wrong |
| `no-recording` | No such recording, or none is active |
| `loading` | It is not loaded yet |
| `cancelled` | Loading or the question was cancelled |
| `failed` | It cannot be loaded |
| `unavailable` | The recording does not have this kind of data |
| `unmapped`, `ambiguous`, `stale` | The question needs the place of the program, below |
| `damaged` | The file is damaged, or not a recording |
| `storage` | A file or the cache cannot be read or written |
| `internal` | Something else went wrong |

| `mapping` | Meaning | What to do |
|---|---|---|
| `verified` | A module has the digest of the input file, or its build ID, UUID or PDB ID | |
| `manual` | You chose the module or its address | |
| `ambiguous` | Several processes or address spaces ran the program | Choose `spaces` or `all_spaces` |
| `unmapped` | No module is the program. A module with the same name is only suggested | Choose `modules` or `base` |
| `stale` | The file has changed since it was attached | Import it again |

`code` in rows compares the bytes that ran with the database: `same`, `relocated` when
only fixups differ, `different` or `unknown`.

## Manage recordings

| Function | Options |
|---|---|
| `chernobog_trace_import(path, options)` | `temporary`: do not remember it for the database |
| `chernobog_trace_status(recording, options)` | `wait`: up to this many milliseconds until it is loaded |
| `chernobog_trace_list()` | |
| `chernobog_trace_select(recording, options)` | Makes it active. `modules`, `base`, `spaces`, `all_spaces`: where the program is; `automatic` drops these. `window`, `lane`, `context`, `events` (`"100:200"`, `"100:"`): limits of later questions; `everything` drops these. `keep_active`: do not make it active |
| `chernobog_trace_describe(recording, options)` | `name`, `tags` (a list), `notes`: change them |
| `chernobog_trace_detach(recording)` | |
| `chernobog_trace_cancel(recording)` | |
| `chernobog_trace_known()` | |
| `chernobog_trace_cache(options)` | `remove` with the `key` of an entry, `remove_stale`, `remove_all`. Recordings are never removed |

`chernobog_trace_import` returns at once and loads in the background. `revision` in
`chernobog_trace_list()` grows when something about the recordings has changed, apart from
the progress of loading. `selection` grows when the answers about events and coverage can
have changed.

## Contents

| Function | Options |
|---|---|
| `chernobog_trace_modules(recording)` | |
| `chernobog_trace_contexts(recording)` | |
| `chernobog_trace_windows(recording)` | |
| `chernobog_trace_events(recording, options)` | Filters, `from` or `before`, `limit`, `count`. Or only `return_of` or `call_of` with an event: the other end of a call |
| `chernobog_trace_coverage(recording, options)` | Filters, `from`, `limit`, `count`. `ranges`; `first`; `recorded`; `functions`, with `unobserved`. Several recordings: `recordings` or `all_recordings`, `without`, `shared`, and `0` as the recording |
| `chernobog_trace_registers(recording, options)` | `event`, `parts` |
| `chernobog_trace_memory(recording, options)` | `event`, and `address`, `recorded_address` or `physical_address`. `size`, `moment` (`"before"` or `"after"`), `pointers` (4 or 8). Or `uses` with `from` or `before`, and `limit` |
| `chernobog_trace_values(recording, options)` | `address` or `recorded_address`, and `of`; or `places`, a list of such pairs. Filters, `from`, `limit`. `history`, with `invocations` |
| `chernobog_trace_calls(recording, options)` | `at`, `by`, `address`, `recorded_address`, `program` or `module`; or `count`, with `functions`, `site`, `recorded_site`, `site_program`, `site_module`. `values`, `from`, `limit` |
| `chernobog_trace_strings(recording, options)` | Filters, or `within` (an invocation) or `function`. `text`, `memory` or `recorded_memory`, `encoding`, `least`, `complete`, `lifetime`, `compare`. `from`, `limit` |
| `chernobog_trace_allocations(recording, options)` | `event` with `owner_of` or `recorded_owner_of`. Or filters for the call, `event`, `memory` or `recorded_memory`, `state`, `function`, `least`, `from`, `limit` |
| `chernobog_trace_code(recording, options)` | Filters, `changed`, `unchanged`, `regions`, `from`, `limit` |

`chernobog_trace_strings` also returns `count` (all texts that fit), `limited` (there were
more texts or invocations than it looks at) and `runs` (invocations of `function`, at most
10000). `chernobog_trace_allocations` also returns `count`, `bytes` (the sum of the known
sizes), `functions` (what was called, and how often), `unplaced` and `limited`.
`chernobog_trace_code` also returns `count` (all rows), `instructions`, `unplaced`,
`has_writes` (without them, only code with several versions is found) and `has_changes`
(without them, code that the system wrote can be missing).

See [timeline](../../guides/recordings/timeline.md),
[coverage](../../guides/recordings/coverage.md), [state](../../guides/recordings/state.md),
[calls](../../guides/recordings/calls.md), [strings](../../guides/recordings/strings.md) and
[code that changes](../../guides/recordings/code.md).

## Filters

| Filter | Executions |
|---|---|
| `address` | At this address, or in `"0x401200:0x401300"` without the last address. A list means any of them |
| `program` | In the program of the database |
| `recorded_address`, `module`, `space` | Anywhere in the recording |
| `changes` | That change a register |
| `reads`, `writes`, `accesses` | That use this memory |
| `type` | Of this [type](../chernobog-trace.md#types) |
| `process`, `window`, `lane`, `context`, `events` | In this part of the recording |
| `everything` | `true`: ignore the limits of `chernobog_trace_select` |

`address` and `program` do not fit together with `recorded_address`, `module` and
`space`. Different filters must all apply.

## Compare recordings

`chernobog_trace_compare(recording, options)` compares side A, which is `recording`, with
side B. The [guide](../../guides/recordings/compare.md) explains the tables.

| Option | Meaning |
|---|---|
| `against` | Side B: a number, a name or a tag, or a list of them. A tag stands for all recordings that have it. Always needed |
| `with` | More recordings for side A |
| `show` | `summary` if it is missing, or `images`, `code`, `branches`, `calls`, `functions`, `values`, `memory`, `strings`, `consensus`, `path` |
| `all`, `ranked`, `ranges` | Also what does not differ; the greatest differences first; neighbours in one row, for `code` |
| `address` | Only at these addresses of the database |
| `image` with `offset` | Only in this image, and at these offsets of it |
| `a_events`, `a_window`, `a_lane`, `a_context` | Only this part of side A. The same with `b_` |
| `a_call`, `b_call` | Only this invocation, with what it called |
| `by_name` | Images with equal file names are the same |
| `everything` | Ignore the limits of `chernobog_trace_select` |
| `from`, `limit` | As for other rows |

The answer has `a_recordings` and `b_recordings`, and the size of both sides in `a` and
`b`. `count` is the number of all rows. `database_address` tells where the database has
the code of a row. With the types of the database, `values` has the real arguments of a
function, with `parameter` and `type`, and a readable `text` for each value.

## Check conclusions

`chernobog_trace_consistency(recording, options)` tells whether a recording agrees with what
the analyses of chernobog and IDA conclude about the program. The
[guide](../../guides/recordings/consistency.md) explains the results and the kinds of claims.

| Option | Meaning |
|---|---|
| `function` | Only claims about these functions: an address or a list. Everything that is known if it is missing |
| `decompile` | First decompile those of them that chernobog has not seen since their code changed |
| `claims` | A list of claims to check instead of those of the database |
| `address`, `kind` | Only claims about these addresses, and of these kinds |
| `result` | Only claims with this result: `corroborated`, `disagreed`, `incomplete`, `incomparable`, or a list |
| `with` | More recordings: numbers, names or tags |
| `events`, `window`, `lane`, `context` | Compare only this part of the recordings |
| `everything` | Ignore the limits of `chernobog_trace_select` |
| `export` | Return the claims with their program, for `chernobog-trace consistency`. Needs no recording |
| `from`, `limit` | As for other rows. The limit is 100 claims if it is missing |

The answer counts the claims with each result. `claims_complete` is false when there were more
claims than chernobog keeps. A row has the claim (`kind`, `says`, `basis`, `source`), the
result with its counts, and the first event that decides it with `recording`, `lane`,
`context`, `window`, `address`, `observed`, and for a calculation `expected` and `inputs`.
No question changes what the analyses do.

## Order of the solver

`chernobog_trace_priority(options)` chooses whether recordings decide what the solver examines
first, and tells what it has examined. The [guide](../../guides/recordings/order.md) explains
the modes, reasons and results. This function has no recording as an argument, because all
that are attached count.

| Option | Meaning |
|---|---|
| `mode` | `off`, `observed` or `disagreements`. It stays as it was if it is missing |
| `deterministic` | Whether the order only depends on the program and its recordings |
| `function` | Only these functions: an address or a list |
| `from`, `limit` | As for other rows. The limit is 100 if it is missing |

The answer has `mode` and `deterministic`, and for the functions that were decompiled with a
mode other than `off`:

| Member | Meaning |
|---|---|
| `functions`, `checks` | How many functions, and expressions in them |
| `prioritized` | Expressions that a recording has given another place in the order |
| `completed`, `unresolved` | Expressions that were examined to the end, and those that were not |
| `elapsed_us` | The time for all of them |
| `complete` | `false` when a function had more than 4096 expressions. The others are not counted |
| `recordings` | The recordings that had a say, with `recording`, `name` and `key` |
| `omitted` | Why others had none |

A row is one expression: `function` and `name`, `order` (its place in this function),
`database_address`, `reason`, `recording`, `event`, `cause_address` and `says` (what the
recording has executed or refuted, and where), `times`, `result` and `elapsed_us`. Functions
are forgotten when their code, their boundaries or the address of the program change.

## Pseudocode and windows

| Function | Options |
|---|---|
| `chernobog_trace_annotations(recording, options)` | `mode`: `minimal`, `standard`, `detailed`, `historical` with `event`, `differential`, or `off`. `filter`: an object with filters. Without options, it tells what is shown |
| `chernobog_trace_notes(recording, options)` | `function`, and the options above. Returns the notes as text |
| `chernobog_trace_variables(recording, options)` | `function` |
| `chernobog_trace_overlay(recording, options)` | `coverage`: an object with options of `chernobog_trace_coverage`. `colors`, `palette`, `opacity`, `unobserved`, `views`, `background`. `off`. Without options, it tells what is shown |
| `chernobog_trace_bookmarks(recording, options)` | `set` with `name`, `note`, `color` and `group`; `remove`; `remove_group`; `export`; `import`, with `replace` |

In the mode `differential`, `recording` is the first one of side A, and `against`, `with`,
`by_name`, `everything` and the parts of both sides mean the same as when you
[compare recordings](#compare-recordings). `against` is needed, and there is no `filter`.
The answers have `a_recordings` and `b_recordings`. Options that are missing stay as they
were, but a `mode` chooses the recordings again: `0` is the active one, also when another
one becomes active later.

See [pseudocode notes](../../guides/recordings/pseudocode-notes.md) and
[coverage colors](../../guides/recordings/coverage.md#colors-in-the-windows-of-ida).

## Where choices are stored

Attached recordings, the choices of `chernobog_trace_select`, names, tags, notes and
bookmarks are stored outside of the database: in the user's data directory, or in the
file that `CHERNOBOG_TRACE_WORKSPACE` names. None of these functions changes the
database.
