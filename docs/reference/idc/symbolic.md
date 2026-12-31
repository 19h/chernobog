[← IDC functions](README.md) · [Steps of a function](../../specifications/symbolic/steps.md)

# Formula functions

Functions that describe what the code of a function does. They change nothing in the
database.

| Function | Returns |
|---|---|
| `chernobog_symbolic_code(ea, options)` | The [steps](../../specifications/symbolic/steps.md) of every machine instruction of the function, as text in JSON |

They need Hex-Rays. Every answer has `schema`, which is `1`, and either the result or
`error` with `code` and `message`. The code is `unavailable` when the function cannot be
translated, and `invalid` for wrong options. The message says why, for example `there is no
function at this address`.

`options` is a JSON object, and can be left out. Its members are for tests. They make
chernobog do what it otherwise does only when Hex-Rays
[refuses](../../specifications/symbolic/steps.md#functions-that-hex-rays-refuses) a function:

| Option | Effect |
|---|---|
| `part_size` | Reads the function in parts of about as many bytes |
| `without_microcode` | `true` translates the instructions without Hex-Rays |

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
