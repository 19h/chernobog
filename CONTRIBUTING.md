[← Documentation home](README.md)

# Contributing

Reports, tests and changes are welcome at
[github.com/19h/chernobog](https://github.com/19h/chernobog).

| Read | For |
|---|---|
| [Building](docs/getting-started/building.md) | Tools, presets, pinned sources |
| [Source map](docs/architecture/source-map.md) | Where the code of a feature is, and which parts may use the SDK |
| [Pipeline](docs/architecture/pipeline.md) | The order of the passes |
| [Testing](docs/development/testing.md) | Test programs, probes in IDA |
| [Verification](docs/development/verification.md) | What has been compared with what, and what has not |
| [Documentation policy](docs/documentation-policy.md) | Where a statement belongs, and what the words mean |

## Reporting a wrong result

A replacement that is not equivalent is the most serious kind of bug. Please include:

- the line `[chernobog] build=...` of the Output window;
- the options that are set, from `chernobog_list_options()`;
- the machine code of the function, or a small program that shows it;
- the pseudocode with and without `CHERNOBOG_DISABLE=1`.

[Troubleshooting](docs/guides/troubleshooting.md#the-result-is-wrong) shows how to find the
pass that is responsible.

## Changing a pass

- **Prove or abstain.** A pass changes something only when its conditions hold, and leaves
  the code as it is when a proof fails, runs out of time, or meets an operation that it does
  not model. A pass that needs an assumption about the program is off by default.
- **Check again directly before the change.** Between the analysis and the change, IDA can
  have changed the function.
- **Keep the decision out of the SDK.** A unit without the SDK can be tested without IDA.
- **Test the refusals as well.** Add the case that must change, and one for every condition
  under which it must not.
- **Update the chapter** in `docs/specifications/`: form, admission, effect, limits. The
  default of an option belongs in `docs/reference/options/`.

## Adding an MBA rule

A rule is a pattern and its replacement. This one is in `src/deobf/rules/rules_add.h`:

```cpp
// (x ^ y) + 2*(x & y) -> x + y
class Add_HackersDelightRule_3 : public PatternMatchingRule
{
  public:
    const char *name() const override { return "Add_HackersDelightRule_3"; }

    AstPtr get_pattern() const override
    {
        return add(bxor(x_0(), x_1()), mul(c_2(), band(x_0(), x_1())));
    }

    AstPtr get_replacement() const override { return add(x_0(), x_1()); }
};
```

1. Add the class to the header for its outermost result: `rules_add.h`, `rules_sub.h`,
   `rules_and.h`, `rules_or.h`, `rules_xor.h` or `rules_misc.h`. The macro
   `DEFINE_MBA_RULE` in `pattern_rule.h` is a shorter form of the same.
2. Add `REGISTER_MBA_RULE(Name);` to the `.cpp` file beside it. Without this line the rule
   is never used.
3. Correct the number of rules that `tests/catalog_tests.cpp` and
   `tests/mba_match_replay_tests.py` expect, and run `ctest --test-dir build -R mba_`. Every
   rule is proved at 8, 16, 32 and 64 bits. One that fails is rejected when the plugin
   starts, and the test fails.
4. Add the rule to the [catalog](docs/specifications/mba/rules.md).

[Matching](docs/specifications/mba/matching.md) says which expressions a pattern meets. An
expression that needs more than a pattern belongs in the
[synthesis](docs/specifications/mba/synthesis.md).

## Style

| Language | Formatter | Configuration |
|---|---|---|
| C and C++ | `clang-format` | `.clang-format` |
| Python | `black` | `pyproject.toml` |
| CMake | `cmake-format` | `.cmake-format.json` |
| Makefiles | `mbake` 1.4.6 | `.bake.toml` |

Format what you change. A change of the format alone is a commit of its own.

## Commits

- One topic for each commit, with a subject like `fix(mba): keep reads in their order`.
- The repository is public, and so are its messages and comments. Name only public sources:
  released IDA versions, the SDK headers and their documentation, and behaviour that a
  released build shows.
- Do not edit evidence manifests in `docs/records/`. They describe the revision of their
  time.

CI builds the plugin for Linux, macOS and Windows on x86-64 and ARM64 and runs the test
programs. Probes in IDA are not part of it, so say in the pull request which ones you ran.
