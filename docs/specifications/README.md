[← Documentation home](../../README.md) · [Pipeline](../architecture/pipeline.md) · [Records](../records/README.md)

# Specifications

What chernobog recognizes, under which conditions it changes something, what that proves,
and what it assumes. Find your case by its look in the listing or in the pseudocode, or open
a family.

| Family | Subject |
|---|---|
| [Hikari](hikari/README.md) | Flattening, predicates, computed branches and calls, strings and constants |
| [MBA](mba/README.md) | Expressions that mix arithmetic and bitwise operations |
| [Native x86](x86/README.md) | Values, flags and control flow of machine code, before Hex-Rays |
| [ARM64 pointer authentication](arm64/pointer-authentication.md) | `PAC*`, `AUT*`, and authenticated branches and loads |
| [Emulation](emulation/README.md) | Runs of one function, their evidence, strings |
| [Virtualized code](vm/README.md) | Handlers of virtual machines, captures, WARBIRD |
| [Steps of a function](symbolic/steps.md) | What every instruction does, for formulas of whole functions. It changes nothing |
| [Terms](symbolic/terms.md) | What a function calculates, for every input, and questions about it for Z3 |
| [Models of functions](symbolic/models.md) | A whole function as terms, with its ways, loops, calls and memory |
| [Text of functions](symbolic/text.md) | A model as text that is close to C, and has the same meaning for every input |

Every chapter uses the words *proved*, *observed*, *assumed* and *unverified* in the sense
of the [documentation policy](../documentation-policy.md#claims).

## In the pseudocode

### Control flow

| You see | Chapter |
|---|---|
| `while ( 1 )` around comparisons of one variable with large constants | [Flattening](hikari/flattening.md), [dispatcher paths](hikari/select-chains.md#dispatcher-paths) |
| `while ( 1 )` around a `switch` that decodes its variable first | [Recurrent switch](hikari/cross-function-dispatch.md#recurrent-switch) |
| `if ( x * (x + 1) % 2 )`, `if ( dword_… < 10 \|\| … )`, a branch that no input takes | [Predicates](hikari/predicates.md) |
| More than a thousand `?:` in a row, or no pseudocode and `too complex function` | [Select chains](hikari/select-chains.md#select-chains) |
| `__asm { jmp rax }`, `JUMPOUT`, a function that ends too early | [Indirect branches](hikari/indirect-control.md#branches), [finite dispatch on AMD64](x86/finite-dispatch.md) |
| `return ((__int64 (*)(void))(table[…] - 0x1C4E5))()` | [Indirect calls](hikari/indirect-control.md#indirect-calls) |
| An ARM64 function of a few lines that only calls a computed address | [Dispatch between functions](hikari/cross-function-dispatch.md) |
| A short loop whose number of rounds is constant | [Loops with a constant course](mba/synthesis.md#loops-with-a-constant-course) |

### Values

| You see | Chapter |
|---|---|
| `(a ^ b) + 2 * (a & b)` | [Rules](mba/rules.md), [synthesis](mba/synthesis.md) |
| An expression that is still long | [Nothing happened](mba/README.md#nothing-happened) |
| `((unsigned int)&savedregs - 8) & 0xB315F90B` | [Addresses as numbers](mba/address-values.md#addresses-as-numbers) |
| `dword_… ^ 0x2DC63C20` | [Constants](hikari/data.md#constants), [writable constants](hikari/data.md#writable-constants) |
| Bytes that are written with XOR one after the other | [XOR initializers](hikari/data.md#xor-initializers) |
| Characters that are stored one after the other | [Stack strings](hikari/data.md#stack-strings), [character stores](x86/early-hexrays.md#character-stores) |
| A loop with a rotation, an addition and an XOR over a buffer | [Rotate and XOR loops](hikari/data.md#rotate-and-xor-loops) |
| A buffer that is only readable at run time | [Strings from emulation](emulation/strings.md) |
| `__arm64e_autia(…)`, `__arm64e_auth_branch_ia(…)` | [Pointer authentication](arm64/pointer-authentication.md) |
| `__chernobog_read_u32(…)` | [Known `CMOVcc`](x86/early-hexrays.md#known-setcc-and-cmovcc) |
| `mba_load0 = …; mba_load1 = …;` | [Ordered memory reads](mba/synthesis.md#ordered-memory-reads) |
| A call returns `unsigned __int128` | [Paired returns](x86/early-hexrays.md#paired-returns) |

### Calls

| You see | Chapter |
|---|---|
| A function that only calls another one with the same arguments | [Forwarding functions](hikari/calls.md#forwarding-functions) |
| `HikariFunctionWrapper…` | [Outlined wrappers](x86/control-flow-repair.md#outlined-wrappers), [comments at calls](hikari/calls.md#comments-at-calls) |
| A small arithmetic function that is called with constants | [Calls in synthesis](mba/synthesis.md#calls) |
| An argument that is computed from tables | [Constant table arguments](hikari/calls.md#constant-table-arguments) |

## In the listing

| You see | Chapter |
|---|---|
| `call $+5` and `pop`, a call into the middle of the next instructions | [Get-PC gadgets](x86/get-pc.md) |
| `push` and `retn` in place of a jump | [PUSH and RET](x86/stack-transfers.md#push-and-ret) |
| Two `push`, pairs of `lea`, and `retn 4` or `xchg [esp], reg` with `retn`, in 32-bit code | [Stack stubs](x86/stack-transfers.md#stack-stubs) |
| `jz` and `jnz` to the same address, bytes that make no sense behind them | [Opposite branches](x86/control-flow-repair.md#opposite-branches) |
| `db` between a jump and its target | [Jump gaps](x86/control-flow-repair.md#jump-gaps) |
| `rep` or `repne` as an instruction of its own | [Redundant prefixes](x86/control-flow-repair.md#redundant-prefixes) |
| `[chernobog][ida-analysis] always taken` or `never taken` | [Known conditions](x86/control-flow-repair.md#known-conditions), [flags](x86/flags.md) |
| A comment with `known=` and `value=` | [Reading the numbers](x86/flags.md#reading-the-numbers) |
| `jnz short near ptr loc_113C+2` | [Competing instruction streams](x86/finite-dispatch.md#competing-instruction-streams) |
| `BR X8` behind `LDR` and `ADD` | [Indirect branches](hikari/indirect-control.md#branches), [dispatch between functions](hikari/cross-function-dispatch.md) |
| `DEOBF: …` | [Indirect control flow](hikari/indirect-control.md), [strings and constants](hikari/data.md) |
| `[chernobog][rax-analysis] …` | [Evidence](emulation/evidence.md#what-is-written-to-the-database) |
| Handlers that read, decode and jump through a table | [VM regions](vm/regions.md) |

## Questions about a result

| Question | Page |
|---|---|
| May I trust it? | [Proofs and mutation](../architecture/proofs-and-mutation.md) |
| When does this pass run? | [Pipeline](../architecture/pipeline.md) |
| How do I turn it off? | [Options](../reference/options/README.md) |
| Has anybody measured it? | [Verification](../development/verification.md) |
