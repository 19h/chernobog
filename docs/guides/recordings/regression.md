[← Recordings](README.md) · [Comparing](compare.md) · [chernobog-trace](../../reference/chernobog-trace.md)

# Regression tests

A baseline is a small JSON file that says what a program did: which code ran, which calls it
made, and how its threads and processes ended. Later recordings are checked against it,
without IDA and without the first recording. This fits a script or a CI job.

## Example

```sh
A=tests/fixtures/trace/pair-a.rxt
B=tests/fixtures/trace/pair-b.rxt
chernobog-trace regression $A -o expected.json
chernobog-trace regression $B --baseline expected.json
```

```text
what  result   name  offset  end     instructions  expected              found
end   changed  -     -       -       -             exited 1; guest-exit  exited 4; guest-exit
code  missing  pair  0x1296  0x1298  1             1                     0
code  missing  pair  0x130e  0x1311  1             1                     0
```

The second run ended with another status, and two instructions of the first one never ran.
The exit status of the command is 5 when there is a difference and 0 when there is none.

## Make a baseline

| Option | The baseline has |
|---|---|
| `--program` | Only the program, without its libraries. Useful when a test runs on several systems, whose libraries differ |
| `--module N` | Only these images. `modules` lists them |
| `--window N`, `--lane N`, `--context N`, `--events A:B` | Only this part of the recording. Give the check the same option. Such a baseline does not tell how threads ended |

Offsets count from the first byte of an image, so that it does not matter where it was
loaded. Code outside of images, such as generated code, is not in a baseline.

## Check a recording

| `what` | `result` |
|---|---|
| `code` | `missing`: it did not run. `new`: the baseline does not have it. Neighbours with the same difference are one row |
| `call` | The same for a call from one place to another one |
| `image` | The same for a loaded file, or `changed` for another version of it |
| `end` | `changed`: threads or processes ended in another way |

`undecided` takes the place of the others when the recording that has less left out
instructions, because the rest can have happened there. It does not count as a difference.

`expected` and `found` are how often something happened, and `event` is the first time in this
recording. With `--exact`, it is also a difference (`changed`) when something happened more or
less often. Programs that wait for time, input or other threads rarely pass that.

`--count` only prints how many instructions, calls, images and ends have each result.

## Another version of the program

Offsets of another build mean other code. The check therefore compares only the versions
that a baseline was made for, and reports the image as `changed`. `--by-name` compares them
nevertheless, which only makes sense after a change that moved nothing, such as another text
or number. For anything else, make a new baseline.

To see what differs between two recordings in detail, with values and the first place where
both part, [compare](compare.md) them.
