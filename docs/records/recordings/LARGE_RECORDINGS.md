[← Recordings](README.md)

# Large recordings

How long questions take in recordings of 100 to 500 million instructions, and how much
memory they need. The contract is the page about
[recordings](../../guides/recordings/README.md).

| | |
|---|---|
| Date | 2026-12-31 |
| Plugin and `chernobog-trace` | commit `b2d1b68`, format 0.1 |
| Computer | i9-13900KF, 62 GB of memory, NVMe disk with ext4, Linux. Other programs kept 10 to 50 threads busy, so the times are too long rather than too short |
| Script | `tests/trace_scale_acceptance.py`, 100 rounds with random places for each question |

## Recordings

rax recorded with registers and memory (`standard`), and `openssl` with vector registers
too (`full`). `--record-limit` ended the recordings.

| Name | Program | SHA-256 of the program |
|---|---|---|
| python | Python 3.14, which formats a list as JSON again and again | `6afce98b1e5ce89dc1c5dfca9672276a9486bc318855c7554cbe6da62d073e10` |
| sort | `sort --parallel=1` of 400,000 lines | `e8456d79d40dc71b2237f0ab76a29fb0e57b97e95c66f48ee486a84604783c5b` |
| Linux | A kernel for x86-64 that boots, from `start_kernel` on | `943596b84c8346517ff33772c982048232d4b6ed8bcea6330f66ea84b7c39037` |
| openssl | ChaCha20 of a file with zeros | `08216f958d2cfc91a2cf64cb21c70dbf702d29c4f7771c3f5a8afad52353555d` |

| Size of the file in bytes | 1 million | 10 million | 100 million | 150 million | 500 million |
|---|---|---|---|---|---|
| python | 263,950 | 2,006,405 | 12,463,147 | | 23,829,249 |
| sort | 205,815 | 1,438,003 | 11,008,679 | | 14,439,676 |
| Linux | 75,676 | 407,768 | 5,829,190 | | 54,086,326 |
| openssl | | | | 3,456,345,464 | |

These are 0.23 to 0.87 bits per instruction for 500 million of them. openssl needs 184
bits: encrypted data in wide registers cannot be made smaller.

## Questions in IDA

Medians in milliseconds, for a database to which the recording was just attached. The
last column is the limit of the script.

| Question | python 500 | sort 500 | Linux 500 | openssl 150 | Limit |
|---|---|---|---|---|---|
| Attach and index | 206.6 | 77.3 | 156.8 | 503.9 | 2,000 |
| How often did this address run? | 0.5 | 0.3 | 0.3 | 0.2 | 20 |
| Next time | 2.5 | 0.2 | 4.5 | 6.2 | 50 |
| Previous time | 7.0 | 4.1 | 6.9 | 6.9 | 50 |
| All registers at an event | 5.5 | 3.7 | 5.3 | 9.7 | 250 |
| 256 bytes of memory at an event | 15.9 | 20.4 | 9.8 | 21.3 | 250 |
| Who wrote these 8 bytes last? | 7.6 | 7.0 | 7.5 | 12.0 | 250 |
| Callers at an event | 12.6 | 8.8 | 10.6 | 13.8 | 250 |
| Notes for the pseudocode of a function | 25.8 | 8.0 | 13.0 | 2.7 | 100 |
| Notes for one call of a function | 18.3 | 10.2 | 5.1 | 1.7 | 100 |
| Memory for all of this, in MiB | 260 | 129 | 354 | 336 | 512 |

The recordings of python, sort and Linux with 100 million instructions stayed within the
same limits, too, and needed 125 to 338 MiB.

When the database was opened again, nothing was indexed again. Attaching then took 29 to
283 ms, and the other medians differed by less than 10 ms. In the window with the timeline, a
jump to any place of `sort 500` took 19.2 ms, a step 4.3 ms, and scrolling by a page 4.1 ms.

Three things are slower the first time and are kept afterwards. They run in the background,
and IDA can be used meanwhile:

| First time, in seconds | python 500 | sort 500 | Linux 500 | openssl 150 |
|---|---|---|---|---|
| Find all calls | 4.7 | 3.6 | 5.1 | 2.0 |
| Notes for code that runs all the time, slowest function | 2.2 | 1.8 | 1.9 | 1.9 |

So the limit of 100 ms for notes holds for most functions and for all of them the second
time, but not for the first look at the busiest code. Each value there comes from
every part of the recording.

## Questions in a shell

| `chernobog-trace` | python 500 | sort 500 | Linux 500 | openssl 150 |
|---|---|---|---|---|
| `inspect` | 42 ms | 19 ms | 132 ms | 9 ms |
| `calls --count` | 4.1 s | 3.7 s | 7.5 s | 2.3 s |
| `verify` | 12.7 s | 7.8 s | 14.4 s | 9.2 s |
| Most memory of these, in MiB | 246 | 167 | 413 | 321 |
| `verify`, until Ctrl-C ends it | 15 ms | 15 ms | 31 ms | 7 ms |

## Text traces

rax also writes traces as text. One of `sort` with 60,757,196 instructions has
3,332,887,935 bytes. Attaching it in IDA took 9.7 seconds, or 6.3 million instructions per
second, and 12 ms when it was attached again. It has no registers and names no modules, so
these questions are refused, and the user says where the program was.

## Not measured

- Windows and macOS. Their builds run the tests of the reader, but not this script.
- Recordings from a disk that is slower than NVMe.
- A computer without other work.
