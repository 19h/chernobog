#!/usr/bin/env python3
"""Build and record the programs with functions of known meaning.

    python3 tests/symbolic_corpus.py --rax DIRECTORY --tool chernobog-trace --output DIRECTORY
        [--compiler gcc]

--rax is a directory with `rax-user`. For each program, the output directory gets the program,
its recordings, and in corpus.json the functions of the program that the recordings called: the
address, the name, and how often each recording called it.

The programs run without environment variables. Which functions the C library calls depends on
them, and a recording contains them.
"""

import argparse
import collections
import hashlib
import json
import subprocess
from pathlib import Path

from trace_acceptance import require

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "symbolic"
FLAGS = ["-O0", "-static", "-no-pie", "-fno-stack-protector", "-fcf-protection=none"]
# The arguments of each run. The results of mixed, digest and flat follow from them.
RUNS = {
    "obfuscated": {
        "a": (9, 4, 7, 16),
        "b": (100, 30, 3, 5),
        "c": (5, 2000, 8, 40, 77),
        "d": (123456, 99999, 11, 0),
    }
}
MASK = 0xFFFFFFFF
FUNCTION_TYPES = "tTwWi"


def run(*command, **options):
    parts = [str(part) for part in command]
    result = subprocess.run(parts, capture_output=True, text=True, timeout=300, **options)
    require(result.returncode == 0, " ".join(parts) + "\n" + result.stderr)
    return result.stdout


def calculate(a, b, kind, size, bias=0):
    """What the functions of obfuscated.c must return, from the meaning that is written there."""
    if kind == 0xFFFFFF97:
        mixed = a + b
    elif kind | 0x80000000 == 0xDEADBEEF:
        mixed = 3 * a + 2 - 2 * (a & 1)
    else:
        mixed = (a ^ b) + bias
    digest = 2166136261
    for place in range(size):
        digest = (digest ^ ((place * 7 + a) & 0xFF)) * 16777619 & MASK
    flat = (a - b if a > b else 2 * b) + 5
    return [mixed & MASK, digest, flat & MASK]


def read_functions(program):
    """The name of each address with a function. Of several names, the first one is used."""
    names = {}
    for line in run("nm", program).splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in FUNCTION_TYPES:
            names.setdefault(int(parts[0], 16), parts[2])
    return names


def count_calls(tool, recording):
    counts = collections.Counter()
    start = 0
    while start is not None:
        options = ["--count", "--limit", 100000, "--from", start, "--format", "json"]
        table = json.loads(run(tool, "calls", recording, *options))
        for row in table["rows"]:
            counts[int(row["address"], 16)] += row["count"]
        start = table["next"]
    return counts


def make(arguments, name):
    program = arguments.output / name
    run(arguments.compiler, *FLAGS, "-o", program, FIXTURES / (name + ".c"))
    names = read_functions(program)
    calls = collections.defaultdict(dict)
    for label, inputs in RUNS[name].items():
        recording = arguments.output / ("%s-%s.rxt" % (name, label))
        recorder = (arguments.rax / "rax-user").resolve()
        text = run(recorder, "--record", recording, program, *inputs, env={})
        printed = [int(word) for word in text.split()]
        require(printed == calculate(*inputs), "%s %s printed %s" % (name, inputs, text))
        for address, count in count_calls(arguments.tool, recording).items():
            if address in names:
                calls[address][label] = count
    return {
        "program": name,
        "sha256": hashlib.sha256(program.read_bytes()).hexdigest(),
        "runs": RUNS[name],
        "functions": [
            {"address": "%#x" % address, "name": names[address], "calls": calls[address]}
            for address in sorted(calls)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rax", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", default="gcc")
    arguments = parser.parse_args()
    arguments.output.mkdir(parents=True, exist_ok=True)
    corpus = [make(arguments, name) for name in RUNS]
    (arguments.output / "corpus.json").write_text(json.dumps(corpus, indent=1) + "\n")
    for entry in corpus:
        found = entry["functions"]
        shared = sum(len(function["calls"]) == len(entry["runs"]) for function in found)
        print("%s: %d functions, %d in every run" % (entry["program"], len(found), shared))


if __name__ == "__main__":
    main()
