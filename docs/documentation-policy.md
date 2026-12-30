[← Documentation home](../README.md)

# Documentation policy

How this documentation is organized, and what a statement in it must tell the reader.
Read it before you add or change a page.

## Levels

Each level answers one question. A page links down for detail and does not repeat it.

| Level | Question | Place |
|---|---|---|
| 0 | What is it, how do I run it, where next? | [`README.md`](../README.md) |
| 1 | How do I do this task? | `docs/getting-started/`, `docs/guides/` |
| 2 | How does it work, and what may change my database? | `docs/architecture/` |
| 3 | What exactly is this option, function or flag? | `docs/reference/` |
| 4 | When is a rewrite admitted, and what does it prove? | `docs/specifications/` |
| 5 | What was measured, when, and on what? | `docs/records/` |

`docs/development/` is for people who change the source. It follows the same rules.

- The root README is the only index of the whole documentation. There is no
  `docs/README.md`.
- A directory with several chapters has a `README.md` that lists them.
- A fact has one page. Every other page links to it. The default of an option is in
  the option reference, the condition for a rewrite is in its specification.
- Every page outside `docs/records/` can be reached from the root README.

## Page form

- The first line is a link to the parent page: `[← Native x86](README.md)`. Links to
  closely related pages can follow, separated by ` · `.
- The title names the subject. The text below it says in one to three sentences what
  the page covers.
- The reader knows IDA, microcode, assembly and the calling conventions. Do not explain
  those. Do define a term of chernobog where it is first used.
- Write short declarative sentences in the present tense. Name APIs, maturities,
  opcodes, options and files exactly. No slogans, no history, no future plans.
- Use a table when it carries facts that the reader compares. Use prose for reasons.
- Wrap text at 88 columns. Tables may be wider.

## Specification chapters

A chapter in `docs/specifications/` describes the current source. Its sections follow
one order. Leave out a section that has nothing to say.

| Section | Contents |
|---|---|
| Form | What is recognized, as bytes, microcode or ctree |
| Admission | Every condition that must hold |
| Effect | What changes, and in which representation |
| Example | Input and output of a real run |
| Proof and assumptions | What is proved, by which means, and what is taken for granted |
| Limits | Bounds, and the cases in which it does nothing |
| Source and tests | Files, test targets and probes, then the records |

A chapter that covers several forms repeats the sections for each of them where that
is clearer.

## Claims

These words have one meaning in this documentation.

| Word | Meaning |
|---|---|
| proved | Holds for every input under the assumptions that the page names. State the means: solver query, exhaustive enumeration, exact byte decoding, or complete dataflow over an admitted graph |
| observed | Happened in the recorded or emulated runs. Other inputs can differ |
| assumed | Taken for granted and not checked. State what depends on it |
| tested | A test in this repository exercises it. Name the test |
| unverified | Implemented, but no test or measurement covers it |

- "Correct", "complete", "all" and "always" need the scope next to them.
- When the source and a page disagree, the source is right. Fix the page.
- A number from a run (counts, times, rates) belongs in a record or in
  [verification](development/verification.md), with its conditions.
- When nothing is known, say so, and name the check that would tell.

## Examples

- An example comes from a real run. Do not write output by hand.
- Remove what does not matter and mark the place with `…`.
- An example shows how chernobog behaves. It is not a measurement of an IDA release,
  so it does not name one.
- A statement about what IDA or Hex-Rays does by itself needs a release: its release
  notes, or a run in it. For the pseudocode without chernobog, set
  `CHERNOBOG_DISABLE=1`, because the test runner switches on automatic mode.
- Commands use paths relative to the repository and work when they are pasted.

## Sources

This repository is public. Cite released IDA versions, the SDK headers and
documentation that ship with them, processor manuals, public repositories, and the
behaviour of a released build. Do not name internal builds, private source trees,
or anything learned from them. State what can be observed, and the release it
applies to.

## Records

A page in [`docs/records/`](records/README.md) describes one revision and keeps its
results, hashes and manifests. New work gets a new record. A contract that holds
beyond one revision belongs in a specification, with a link to the record.
