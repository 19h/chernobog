[← Documentation home](../../README.md) · [Execution recordings](recordings/README.md) · [Text of functions](../specifications/symbolic/text.md)

# Z3 pseudocode

The window *Z3 Pseudocode* shows what a function does for every input, as text that is
close to C. With [execution recordings](recordings/README.md), it also shows which parts
of the function ran, and which ones nobody has seen yet.

The text is made from the microcode of Hex-Rays and simplified with Z3. It differs from
the pseudocode of Hex-Rays in three ways:

- Every expression has one exact meaning. Sizes are always visible, such as `u32(x)`.
- Parts that no input can reach are left out only after Z3 has proved it.
- It is not for editing. Names and types come from the database, where you change them.

## Open it

Put the cursor into a function and choose *Chernobog > Show Z3 pseudocode* in the
context menu of the disassembly or the pseudocode. *Chernobog > Z3 Pseudocode* in the
menu bar opens the same window. It needs the Hex-Rays decompiler, but no recording.

This is the function `inspect` of `tests/fixtures/trace/pair.c`, with the recording
`tests/fixtures/trace/pair-a.rxt` attached:

```text
          // Assumed: an address of the program does not point into the frame.
          // Assumed: measure and process change the frame only where they have an address of it.
          // Assumed: called functions keep rbx.
3×        u64 inspect(u64 a1)
          {
              u64 v2, v4;
              u32 v1;
              u8 v3;
3×            v1 = measure(...);
proved        if (v1 >=s 11) {
proved            v2 = 2;
              }
3×            else {
1×                if (v1 <s 1) {
1×                    v2 = 0;
                  }
2×                else {
2×                    v3 = process(a1, v1, ...);
2×                    v2 = (v3 & 1) != 0;
                  }
              }
3×            v4 = &results + 4 * v2;
3×            u32[v4] = u32[v4] + 1;
3×            return v2;
          }
```

The recording has three calls of it. None of them went into the first branch. The label
`proved` says that this branch is not dead code, because there is an input that leads to
it. [Text of functions](../specifications/symbolic/text.md) explains the notation.

## Labels

| Label | Color | Meaning |
|---|---|---|
| `3×` | green | At least one attached recording shows it, with how often. `≥` stands before the number when a recording does not tell it exactly |
| `proved` | blue | No recording shows it, but Z3 has found an input that leads there |
| `unknown` | orange | Nobody knows whether the function comes there |
| `impossible` | gray | No input leads there. This is left out of a complete text |

The line below the text explains the label of the selected line: the first event that
shows it, or the reason for `unknown`. An input for `proved` can need certain results of
called functions. The line says so, because nobody knows whether these functions return
them.

A label never rests on what did *not* happen. Code without a recorded execution stays in
the text.

## Assumptions and contradictions

Some facts cannot be proved from one function alone, for example that a called function
keeps RBX. The text depends on them, and its first lines list them.

Recorded calls are compared with the text: the result, what was written, and the way
through the function. When a recording shows something else, or refutes an assumption,
the window says so above the text with a ⚠ and a link to the event. Do not rely on the
text in this case. The tooltip of the summary tells how many calls were compared, and
what the recordings do not have.

## Work with it

| Part | Does |
|---|---|
| Field at the top | Goes to a function by its name or address. The arrows beside it go back and forward |
| *Follow the cursor* | The window [follows the cursor](recordings/timeline.md#follow-the-cursor) in the code, also without a recording. Without a click in the code, it follows the event of the other windows |
| *More time* | Works four times as long on a function whose text is not complete |
| *Update* | Makes the text again after the database has changed. A text that took less than a second is made again without it |
| *Stop* | Ends the work and keeps what is there |
| *Find in the text* | `Enter` goes to the next line with these words. In the text, `F3` does the same, and `Shift+F3` goes to the line before |
| *Save…* | Writes the whole text to a file |
| Click on a variable | Marks it everywhere. The line below the text tells what it is, and how many lines set and use it |
| Double click | On the name of a function, shows that function here. Anywhere else, goes to the code |
| Context menu | The disassembly, the pseudocode, the first execution, all executions and the values at this line. For a variable, also the lines that set it, and [the values that it had](#values-of-a-variable) |

A function that takes longer than two seconds gets a quick text first. The full one
replaces it. The work goes on in the background, except for the microcode, which
Hex-Rays generates in the main thread of IDA.

After 20 seconds the work ends. A text that is not complete then says so in its first
line. It has the same meaning as a complete one, but it can be longer than necessary,
and it can contain ways that are impossible.

## Values of a variable

*Show observed values of v1* in the context menu opens the window
[*Observed Values*](recordings/state.md#values) with all instructions that give the
variable a value, and the values there in the active recording. When several lines set
the variable, *from this line* leaves only the instructions of the selected line.

A variable is no register. It can be in several of them, or in the frame, so the window
can list places with different registers. Counters of loops and distances to an address
are in no register. The entry is gray for them, and without a recording.
[Where values come from](../specifications/symbolic/text.md#where-values-come-from) has
the rules.

## From a script

`chernobog_symbolic(ea, options)` returns the same text. The
[formula functions](../reference/idc/symbolic.md) also open views in the background and
return the labels and contradictions of each of them.

```python
import json, idc

answer = json.loads(idc.eval_idc("chernobog_symbolic(here())"))
print(answer["text"])
```

## Limits

- Only the text for x86-64 has been compared with recordings. For i386, AArch64, ARM and
  RV64 it is unverified.
- Operations without an exact model, such as floating-point arithmetic, appear under
  their name. The text says where their results go, and not what they calculate.
- A function that Hex-Rays refuses for another reason than its size has no text.
- The result depends on the time that Z3 gets, so a slower computer can show `unknown`
  where a faster one shows `proved`.
- The window changes nothing in the database, except for
  [a note of Hex-Rays](../specifications/symbolic/steps.md) about floating-point
  results.
