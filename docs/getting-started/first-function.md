[← Documentation home](../../README.md) · [Installation](installation.md)

# First function

One small function from start to end: look at it, deobfuscate it, read the messages, go
back. You need the [installed](installation.md) plugin and a C compiler, or a sample of your
own.

## The program

`check` is written the way flattening leaves a function: a dispatcher loop over constants in
a state variable. The sum of `a` and `b` is an MBA expression.

```c
#include <stdint.h>

__attribute__((noinline)) uint32_t mix(uint32_t x) { return x * 0x9E3779B1u; }

__attribute__((noinline)) uint32_t check(uint32_t a, uint32_t b)
{
    volatile uint32_t state = 0xDEAD1001;
    uint32_t value = 0;
    for (;;)
    {
        uint32_t s = state;
        if (s == 0xDEAD1001)
        {
            value = (a ^ b) + 2 * (a & b);
            state = 0xBEEF2002;
        }
        else if (s == 0xBEEF2002)
        {
            value = mix(value);
            state = 0xCAFE3003;
        }
        else if (s == 0xCAFE3003)
            return value;
    }
}

int main(int argc, char **argv)
{
    (void)argv;
    return (int)check((uint32_t)argc, 7);
}
```

```sh
gcc -O1 -o first first.c
```

The output below is from GCC 15 on x86-64. Another compiler gives other pseudocode.

## Before

Open `first` in IDA and decompile `check` with `F5`. Without
[automatic mode](../reference/options/deobfuscation.md#when-chernobog-runs), chernobog
leaves the function alone:

```c
__int64 __fastcall check(int a1, int a2)
{
  unsigned int v2; // ebx
  __int64 v3; // rdi
  int v5; // [rsp+Ch] [rbp-Ch]

  v5 = -559083519;
  v2 = (a2 ^ a1) + 2 * (a2 & a1);
  v3 = 0;
  while ( 1 )
  {
    while ( v5 == -559083519 )
    {
      v5 = -1091624958;
      v3 = v2;
    }
    if ( v5 != -1091624958 )
      break;
    LODWORD(v3) = mix(v3);
    v5 = -889311229;
  }
  return (unsigned int)v3;
}
```

`Ctrl+Shift+A` prints what the function looks like, without a change:

```text
[chernobog] Analysis of 114B:
  Obfuscation candidates: 0x20
  - Instruction substitution/MBA candidate
```

These are hints from the shape of the microcode. A name in this list is no promise that a
pass will change something, and a missing name does not switch a pass off. Here the
dispatcher is not listed: the detector wants three compared states, and the compiler left
two.

## After

Press `Ctrl+Shift+D`:

```c
__int64 __fastcall check(int a1, int a2)
{
  return 0x9E3779B1 * ((unsigned int)a2 + (unsigned int)a1);
}
```

Three independent steps did this:

| Step | Specification |
|---|---|
| The value of `state` on each path into the dispatcher is known, so each path goes directly to its case. The loop disappears | [Flattening](../specifications/hikari/flattening.md) |
| `(a ^ b) + 2 * (a & b)` matches a rule of the catalog and becomes `a + b` | [MBA rules](../specifications/mba/rules.md) |
| `mix` is small and pure, so its call is replaced by its value | [MBA synthesis](../specifications/mba/synthesis.md#calls) |

## The messages

```text
[chernobog] Obfuscation candidates: 0x20
[chernobog] - Instruction substitution/MBA candidate
[chernobog] Handler pass complete for this IR snapshot: no changes
...
[chernobog] Ctree snapshot 114B generation=6: catalog=1 semantic=1 cleanup=0
```

*Handler pass complete* counts the passes at `MMAT_LOCOPT` only, and none of the three
steps belongs to them. The last line counts replaced expressions: one by the catalog, one
by semantic analysis. For the name of each pass and rule, switch on *Verbose logging* in the
runtime settings, or call `chernobog_set_option("verbose", 1)`:

```text
[chernobog] MBA rule 'Add_HackersDelightRule_3' matched
[dispatcher_thread] Resolved 3 exact dispatcher paths
```

The [pipeline](../architecture/pipeline.md) lists all passes in their order.

## Going back

The request for `check` lasts until the database is closed. Every `F5` runs the passes
again. To see the original pseudocode:

```c
chernobog_clear_all();
```

and decompile again. Nothing else was changed in this example. Some passes write to the
database, for example references, comments and, for encrypted strings, bytes. What they
write stays: [proofs and mutation](../architecture/proofs-and-mutation.md) says what that is
and how to undo it.

## Next

- [Choosing options](../guides/choosing-options.md): what to switch on for a sample that is
  not solved by the defaults.
- [Scripting](../guides/scripting.md): the same for a whole database.
- [Hikari](../specifications/hikari/README.md): from what you see to the pass that handles
  it.
- [Troubleshooting](../guides/troubleshooting.md): when nothing changes.
