#!/usr/bin/env python3
"""Compare what the analyses conclude about a program with a recording of it.

    python3 tests/trace_claims_acceptance.py --rax DIRECTORY --tool chernobog-trace
        --idat FILE --plugin FILE

The arguments are those of trace_acceptance.py. The script makes a small x86-64 program with
obfuscated code, of which it knows each instruction that runs and what each function
calculates. IDA decompiles it with the plugin, and must tell for each conclusion whether the
recording agrees with it.

claims   Rewritten expressions, a condition that is always false, an indirect jump, code that
         did not run, and a variable that only seems to be constant.
proofs   The rewritten expressions are the same as the code for many other values, too.
tool     chernobog-trace gives the same results for the claims that IDA has exported.
changes  Patches, undo, another base and other boundaries of functions in the database.
"""

import argparse
import json
import os
import random
import tempfile
from pathlib import Path

from trace_acceptance import PAGE, Lab, Program, Run, equal, number, require, run_ida

# The bytes of each instruction and its text. Execution begins with the first one, which reads
# the number of arguments.
VEILED_CODE = (
    ("8b1c24", "start: mov ebx, [rsp]"),
    ("4531e4", "xor r12d, r12d"),
    ("4489e7", "again: mov edi, r12d"),
    ("438d3464", "lea esi, [r12 + r12 * 2]"),
    ("e858000000", "call sum"),
    ("4489e7", "mov edi, r12d"),
    ("89c6", "mov esi, eax"),
    ("e858000000", "call mask"),
    ("4489e7", "mov edi, r12d"),
    ("e85e000000", "call guard"),
    ("4489e7", "mov edi, r12d"),
    ("e868000000", "call limit"),
    ("4489e7", "mov edi, r12d"),
    ("e869000000", "call jump"),
    ("4489e7", "mov edi, r12d"),
    ("89de", "mov esi, ebx"),
    ("e86c000000", "call mixed"),
    # A write of the variable that does not look like one.
    ("488d0dfb0f0000", "lea rcx, [variable + 48]"),
    ("48c7c2d0ffffff", "mov rdx, -48"),
    ("4183fc01", "cmp r12d, 1"),
    ("7507", "jne skip"),
    ("c7040a09000000", "mov dword ptr [rdx + rcx], 9"),
    ("41ffc4", "skip: inc r12d"),
    ("4139dc", "cmp r12d, ebx"),
    ("72a5", "jb again"),
    ("31ff", "xor edi, edi"),
    ("b83c000000", "mov eax, 60"),
    ("0f05", "syscall"),
    ("89f0", "sum: mov eax, esi"),
    ("31f8", "xor eax, edi"),
    ("21fe", "and esi, edi"),
    ("8d0470", "lea eax, [rax + rsi * 2]"),
    ("c3", "ret"),
    ("89f0", "mask: mov eax, esi"),
    ("09f8", "or eax, edi"),
    ("21fe", "and esi, edi"),
    ("29f0", "sub eax, esi"),
    ("35d1c3175a", "xor eax, 0x5a17c3d1"),
    ("c3", "ret"),
    ("8d4701", "guard: lea eax, [rdi + 1]"),
    ("0fafc7", "imul eax, edi"),
    ("a801", "test al, 1"),
    ("7504", "jne never"),
    ("8d4703", "lea eax, [rdi + 3]"),
    ("c3", "ret"),
    ("8d04bf", "never: lea eax, [rdi + rdi * 4]"),
    ("c3", "ret"),
    ("8b05760f0000", "limit: mov eax, [variable]"),
    ("01f8", "add eax, edi"),
    ("c3", "ret"),
    ("488d0502000000", "jump: lea rax, [twice]"),
    ("ffe0", "jmp rax"),
    ("8d043f", "twice: lea eax, [rdi + rdi]"),
    ("c3", "ret"),
    ("85ff", "mixed: test edi, edi"),
    ("780a", "js rare"),
    ("89f0", "mov eax, esi"),
    ("31f8", "xor eax, edi"),
    ("21fe", "and esi, edi"),
    ("8d0470", "lea eax, [rax + rsi * 2]"),
    ("c3", "ret"),
    # The same with more instructions. It does not run.
    ("89f0", "rare: mov eax, esi"),
    ("09f8", "or eax, edi"),
    ("89f1", "mov ecx, esi"),
    ("21f9", "and ecx, edi"),
    ("29c8", "sub eax, ecx"),
    ("21fe", "and esi, edi"),
    ("8d0470", "lea eax, [rax + rsi * 2]"),
    ("c3", "ret"),
)
VARIABLE = PAGE + 0x10
# What the variable has at first, and what is written into it. The first one must not look like
# an address of the program.
FIRST, OTHER = 0x51423324, 9
KEY = 0x5A17C3D1
ARGUMENTS = ("one", "two", "three")
FUNCTIONS = ("sum", "mask", "guard", "limit", "jump", "mixed")
MASK = 0xFFFFFFFF
# The expressions that must have been simplified: the function, the instruction in it that
# has the result, and what this is.
EXPRESSIONS = {
    ("sum", 3): lambda x, y: x + y,
    ("mask", 4): lambda x, y: x ^ y ^ KEY,
    ("mixed", 5): lambda x, y: x + y,
    ("rare", 4): lambda x, y: x ^ y,
}


def run_veiled(program, starts):
    turn = [at for at in starts if program.offsets["again"] <= at < program.offsets["sum"]]
    calls = [turn[at] for at in (2, 5, 7, 9, 11, 14)]
    bodies = {
        "sum": program.body("sum", 5),
        "mask": program.body("mask", 6),
        "guard": program.body("guard", 6),
        "limit": program.body("limit", 3),
        "jump": program.body("jump", 2) + program.body("twice", 2),
        "mixed": program.body("mixed", 7),
    }
    write = program.body("skip", 1)[0] - 7
    steps = starts[:2]
    for count in range(len(program.arguments) + 1):
        for at in turn[:-3]:
            if at != write or count == 1:
                steps.append(at)
            if at in calls:
                steps += bodies[FUNCTIONS[calls.index(at)]]
    return steps + turn[-3:]


# ---- Terms ----


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def calculate(term, inputs):
    """The value of a term as docs/guides/recordings/consistency.md describes it."""
    bits, operation = term["bits"], term["op"]
    if operation == "number":
        return int(str(term["value"]), 0) & ((1 << bits) - 1)
    if operation == "input":
        return inputs[term["input"]] & ((1 << bits) - 1)
    values = [calculate(part, inputs) for part in term["operands"]]
    size = term["operands"][0]["bits"]
    first = values[0]
    second = values[1] if len(values) > 1 else 0
    results = {
        "add": first + second,
        "subtract": first - second,
        "multiply": first * second,
        "and": first & second,
        "or": first | second,
        "xor": first ^ second,
        "not": ~first,
        "negate": -first,
        "zero-extend": first,
        "sign-extend": signed(first, size),
        "low": first,
        "high": first >> max(size - bits, 0),
    }
    require(operation in results, "this script does not know the operation " + operation)
    return results[operation] & ((1 << bits) - 1)


# ---- Checks ----


class Results:
    """The answers of IDA, whose rows are found by a label and an instruction after it."""

    def __init__(self, program, answers):
        self.program = program
        self.checked, self.everything, self.exported = answers
        # The image begins one page before the code.
        self.base = number(self.exported["program"]["base"]) + PAGE

    def find(self, answer, label, instruction, kind, source=None):
        at = self.base + self.program.body(label, instruction + 1)[-1]
        return self.at(answer, at, kind, source)

    @staticmethod
    def at(answer, address, kind, source=None):
        found = [
            row
            for row in answer["rows"]
            if number(row["database_address"]) == address
            and row["kind"] == kind
            and source in (None, row["source"])
        ]
        equal(len(found), 1, "claims of the kind %s at %#x" % (kind, address))
        return found[0]


def ask_ida(lab, run):
    program = run.program
    # From the first byte of the image, as the probe reads them.
    functions = ["@%#x" % (PAGE + program.offsets[name]) for name in FUNCTIONS]
    order, answers = lab.place / "claims-order.json", lab.place / "claims-answers.json"
    order.write_text(
        json.dumps(
            {
                "recordings": [str(run.path)],
                "questions": [
                    ["consistency", [1], {"function": functions, "decompile": True}],
                    ["consistency", [1], {}],
                    ["consistency", [1], {"export": True}],
                ],
                "answers": str(answers),
            }
        )
    )
    # Without this option, no analysis takes the variable for a constant.
    run_ida(
        lab,
        program,
        "ida_trace_questions_probe.py",
        order,
        "claims",
        {"CHERNOBOG_WRITABLE_CONST": "1"},
    )
    return Results(program, json.loads(answers.read_text()))


def check_claims(run, results):
    """Each claim has the result that follows from the steps of the program."""
    turns = len(run.program.arguments) + 1
    answer = results.checked
    require(answer["claims_complete"], "all claims")
    observed = ("corroborated", "observed", turns, 0)
    proven = ("corroborated", "proven", turns, 0)
    wanted = (
        ("sum", 3, "equal", None, proven),
        ("mask", 4, "equal", None, proven),
        ("mixed", 5, "equal", None, proven),
        ("rare", 4, "equal", None, ("incomplete", "proven", 0, 0)),
        ("guard", 3, "flow", "bogus control flow", observed),
        ("jump", 1, "flow", "references", observed),
    )
    names = ("result", "standing", "agreeing", "disagreeing")
    for label, instruction, kind, source, result in wanted:
        row = results.find(answer, label, instruction, kind, source)
        found = tuple(row[name] for name in names)
        equal(found, result, "the claim about %s: %s" % (label, row["says"]))
        events = run.find(label, instruction)
        equal(row["event"], events[0] if events else None, "the event for " + label)
        equal(bool(row["reason"]), not events, "why nothing is known about " + label)

    # The variable is written in the second turn, after its second use.
    row = results.at(answer, results.base + VARIABLE, "memory")
    reads = run.find("limit")
    found = tuple(row[name] for name in names)
    equal(found, ("disagreed", "contradicted", 2, turns - 2), "the claim about the variable")
    known = (row["event"], number(row["address"]) - run.base, number(row["observed"]))
    equal(known, (reads[2], run.program.offsets["limit"], OTHER), "what refutes it")
    require(FIRST.to_bytes(4, "little").hex() in row["says"], "what it says: " + row["says"])
    equal((row["basis"], row["source"]), ("analysis", "global constants"), "who says it")
    for name in ("recording", "lane", "context", "window"):
        require(row[name] is not None, "the evidence has no " + name)

    # The same claims are there without asking for these functions.
    everything = {
        (row["database_address"], row["kind"], row["source"]): row["result"]
        for row in results.everything["rows"]
    }
    for row in answer["rows"]:
        key = row["database_address"], row["kind"], row["source"]
        equal(everything.get(key), row["result"], "the claim %s among all claims" % (key,))


def check_proofs(results):
    """What replaces an expression has the same value for inputs that never occurred."""
    source = random.Random(1)
    edges = (0, 1, 2, 0x7FFFFFFF, 0x80000000, MASK)
    claims = {
        (number(claim["address"]), claim["source"]): claim
        for claim in results.exported["claims"]
        if claim["kind"] == "equal"
    }
    for (label, instruction), formula in EXPRESSIONS.items():
        at = results.base + results.program.body(label, instruction + 1)[-1]
        claim = claims[at, "expression rewriting"]
        equal(claim["basis"], "proof", "the basis of the expression in " + label)
        names = [entry["name"][-2:] for entry in claim["inputs"]]
        equal(sorted(names), ["di", "si"], "the inputs of the expression in " + label)
        pairs = [(x, y) for x in edges for y in edges]
        pairs += [(source.getrandbits(32), source.getrandbits(32)) for _ in range(1000)]
        for x, y in pairs:
            values = [{"di": x, "si": y}[name] for name in names]
            found = calculate(claim["term"], values) & MASK
            wanted = formula(x, y) & MASK
            equal(found, wanted, "the expression in %s for %#x and %#x" % (label, x, y))


def check_changes(lab, run):
    """No claim survives a change of what it is about."""
    program = run.program
    places = {name: program.offsets[name] for name in ("sum", "guard", "jump")}
    places["result"] = program.body("sum", 4)[-1]
    places["condition"] = program.body("guard", 4)[-1]
    places["transfer"], places["target"] = program.body("jump", 2)[-1], program.offsets["twice"]
    order = {name: PAGE + at for name, at in places.items()}
    path = lab.place / "changes-order.json"
    path.write_text(json.dumps({"recording": str(run.path), **order}))
    run_ida(lab, program, "ida_trace_claims_probe.py", path, "changes")


def check_tool(lab, run, results):
    """The tool needs no database, only the exported claims."""
    path = lab.place / "claims.json"
    path.write_text(json.dumps(results.exported))
    options = ("--claims", path, "--limit", "1000")
    answer = lab.ask("consistency", run.path, *options, status=5)
    # Only the database has these.
    ignored = {"database_address", "function", "database_observed", "says", "recording"}
    rows = [
        {name: value for name, value in row.items() if name not in ignored}
        for row in answer["rows"]
    ]
    others = [{name: row[name] for name in rows[0]} for row in results.everything["rows"]]
    equal(rows, others, "the results of the tool")
    for name in ("corroborated", "disagreed", "incomplete", "incomparable"):
        equal(answer[name], results.everything[name], "how many claims are " + name)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--rax", type=Path, required=True, metavar="DIRECTORY")
    parser.add_argument("--tool", type=Path, required=True, metavar="FILE")
    parser.add_argument("--idat", type=Path, required=True, metavar="FILE")
    parser.add_argument("--plugin", type=Path, required=True, metavar="FILE")
    parser.add_argument(
        "--output", type=Path, metavar="DIRECTORY", help="keep the files in this new directory"
    )
    arguments = parser.parse_args()
    if arguments.output:
        if arguments.output.exists():
            parser.error("%s already exists" % arguments.output)
        arguments.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temporary:
        place = Path(arguments.output or temporary).resolve()
        lab = Lab(arguments, place)
        data = bytes(0x10) + FIRST.to_bytes(4, "little") + bytes(0x40)
        program = Program(
            place / "veiled.elf", VEILED_CODE, run_veiled, data=data, arguments=ARGUMENTS
        )
        run = Run(lab, program)
        results = ask_ida(lab, run)
        check_claims(run, results)
        print("claims: PASS")
        check_proofs(results)
        print("proofs: PASS")
        check_tool(lab, run, results)
        print("tool: PASS")
        check_changes(lab, run)
        print("changes: PASS")


if __name__ == "__main__":
    os.umask(0o022)
    main()
