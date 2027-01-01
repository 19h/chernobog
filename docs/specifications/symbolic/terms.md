[← Specifications](../README.md) · [Steps of a function](steps.md) · [Models of functions](models.md) · [Text of functions](text.md) · [Records](../../records/symbolic/README.md)

# Terms

What a function calculates, for every input. A term is a number, an input, or an operation
with other terms. The [steps](steps.md) of a function become terms when they are executed
with inputs instead of numbers. This part uses neither IDA nor recordings.

## Form

| Term | Meaning |
|---|---|
| Number, and the operations of [steps](steps.md#form) | 1 to 512 bits. `add`, `multiply`, `and`, `or`, `xor` and `join` have two operands or more |
| `input` | Anything that is given, such as a register at the start of the function. The same name is the same value |
| `named` | A calculation of which only the name is known. Equal operands give the same result |
| `memory`, `store` | All of memory at some time, and after a store |
| `load` | A value from one of these |

Equal terms are one object. A term with the same operation and operands exists only once, so
comparing two terms is comparing two addresses.

A division by zero has the quotient 0, and the remainder is the first operand. The processor
does not go on there, so nothing may follow from these values alone.

## Rules

A term is made in its simplest form at once, by the first rule for its operation that fits.
Every rule has a name, and replaces a term by one that is equal for every input.

| Kind | Examples |
|---|---|
| Sums | `a + b - b` is `a`. A sum has every term once, with a factor. `~x` counts as `-x - 1` |
| Bits | The bits of a term that are always 0 or always 1 are known. `x & 0xff` are 8 bits of `x` |
| Parts | A part of a joined value, of an extension, or of memory is taken from there. Bytes next to each other are joined again |
| Comparisons | Numbers are on the right. `x + 3 == 5` is `x == 2`. `x == y` or `x < y` is not `y < x` |
| Flags | The overflow of a comparison is "the sign of `a - b` is not `a < b`". So SF != OF becomes `a < b` |
| Choices | `c ? x + 4 : x` is `x + (c ? 4 : 0)` |
| Memory | Below |

## Memory

A load goes back from store to store. When the distance between two addresses is a number, the
rules know whether the store has all bytes, some of them, or none. An address at an unknown
distance ends the search, unless the user of the terms gives a reason why the two places are
apart. The load then stays, with all stores that it can depend on. Nothing is forgotten, and
nothing is guessed.

A store that a later one covers disappears, and so does one that stores what is there already.

Where ways meet, memory is a choice between the states that they have left. A load from it is a
choice between two values, unless both are still loads from the same address. Then it stays one
load from the memory of that place: the function has loaded it at once. When everything that the
ways have stored is somewhere else, the load goes back to the last state before them.

### Places that are apart

| Reason | Example | Assumption |
|---|---|---|
| The distance is in a range that leaves room for both | `sp - 8`, and `sp - 0x200 + i` with an `i` of 8 bits | None |
| One is in an object that belongs to the function, and the other has another origin | The frame, and a pointer that the function was given | **outside**: the pointer does not point into the object |
| The same, and a number without a limit is added to the address of the object | `sp - 0x200 + 8 * i` | Also **inside**: this address stays in the object |

Objects are the frame of the function with the return address, and memory that it allocates.
The frame of its caller is none. The origin of a term are all objects from whose address it is
calculated. A value from memory has the origin of everything that can have been stored there,
so a pointer to the frame that was stored and loaded again keeps its origin.

Each assumption has the exact conditions for which it was used: two places have no byte in
common. A recording can refute them. Where neither a range nor an assumption helps, the places
can be the same, and the load stays as it is.

## Questions

Z3 answers whether conditions can hold together:

| Answer | Meaning |
|---|---|
| impossible | Proved |
| possible | There is a solution. It was calculated again without Z3, so it is right |
| unknown | A limit was reached, or the solution was wrong. The reason is kept |

Every question has its own context, and limits for steps, memory and time. The limit for steps
does not depend on the computer. Z3 counts the memory of all questions together, so the limit
for one begins at what the others have at that time.

All terms of a function can have a deadline together. A question gets no more time than what is
left of it. New terms are refused after it, which ends the work wherever it is at that moment.
Another thread can end it earlier, also while Z3 works on a question. The terms that are there
stay right.

Z3 does not get the stores. A byte that several of them can have written is a choice between
their values, by the distance of the addresses. Z3 answers more questions that way. Above
20,000 choices, it gets the stores after all. It then compares each store with each address,
and does not look at its limits meanwhile. With more than 30,000 of these pairs, the answer is
unknown.

Most questions have many solutions, and a search finds one without Z3. It begins with the
numbers of the last solution, takes a condition that does not hold, and goes backwards from
there: which operand has to change, and to which number? This ends at an input or at bytes in
memory. A change after which fewer conditions hold is mostly taken back. The search stops after
200,000 calculated terms, and proves nothing. Each solution is calculated again.

## Proof and assumptions

**Proved:** each use of a rule in the test, by Z3, with terms of 8, 16, 32 and 64 bits. Every
rule has at least one proof for each size.

**Tested:** random programs are executed with numbers, with terms, with terms without rules,
and by Z3, with the same results. For random stores and loads with pointers that often meet,
all values are right whenever the conditions of all assumptions hold. Questions with known
answers and too little memory or steps never get a wrong answer, and solutions that are changed
on purpose are noticed. The search finds 95 % or more of the solutions for each operation, and
99 % for up to 10 random conditions at once.

**Assumed:** what the list of assumptions says, and nothing else about the program. Addresses
wrap around at the end of memory.

## Limits

- What is known about bits covers terms with up to 64 bits.
- Rules that go into operands stop at a depth of 400 operations. The term stays right, but is
  not the shortest one.

## Source and tests

| | |
|---|---|
| Terms and rules | `src/symbolic/terms/` |
| Rules for memory | `src/symbolic/memory/` |
| Questions | `src/symbolic/prove/` |
| Tests | `chernobog.symbolic_terms`, `chernobog.symbolic_memory`. The option `--long` makes about ten times as many proofs. For the first one, `--verbose` lists them for each rule |
