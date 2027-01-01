#!/usr/bin/env python3
"""Make the recordings in tests/fixtures/trace again, and compare them with the files there.

    python3 tests/trace_corpus.py --rax DIRECTORY --build build-trace [--rax-source DIRECTORY]

compiled  Three programs are compiled and recorded with `rax-user`, which is in the directory
          that --rax names. The new recordings have other process numbers, so chernobog-trace
          compares them. Another compiler can make another program, which is an error here.
written   The tests in the directory that --build names write three more recordings. They must
          be equal byte by byte.
shared    With --rax-source, the other files must be those of the source of rax.

tests/fixtures/trace/README.md tells what each file is for.
"""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from trace_acceptance import equal, require

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "trace"
FLAGS = ["--target=x86_64-linux-gnu", "-O1", "-ffreestanding", "-fno-stack-protector"]
FLAGS += ["-nostdlib", "-static", "-fuse-ld=lld"]
# The kind of build ID of each program.
PROGRAMS = {"heap": "none", "pair": "sha1", "unpack": "none"}
# The exit status of each recorded run, the program and its arguments.
COMPILED = {
    "heap": (0, "heap"),
    "pair-a": (1, "pair", "first text", "abc", ""),
    "pair-b": (4, "pair", "another text", "abc", "de", "fgh"),
    "pair-part": (4, "pair", "another text", "abc", "de", "fgh"),
    "unpack": (28, "unpack"),
}
# What is recorded when it is not everything.
RANGES = {"pair-part": ("0x2011d8:0x2011e0", "0x201200:0x201340")}
WRITTEN = {
    "chernobog_trace_call_report_tests": ("calls.rxt",),
    "chernobog_trace_text_report_tests": ("strings.rxt", "strings-other.rxt"),
}
TABLES = ("code", "branches", "calls", "functions", "values", "memory", "strings")
DIFFERENCES = ("varies", "more", "less", "only_a", "only_b", "other")


def run(*command, status=0, **options):
    parts = [str(part) for part in command]
    result = subprocess.run(parts, capture_output=True, timeout=120, **options)
    message = "%s\n%s" % (" ".join(parts), result.stderr.decode(errors="replace"))
    equal(result.returncode, status, "the status of " + message)
    return result.stdout


def digest(tool, recording):
    rows = json.loads(run(tool, "modules", recording, "--format", "json"))["rows"]
    return rows[0]["digest"]


def check_compiled(arguments, tool, place):
    for program, identity in PROGRAMS.items():
        source = FIXTURES / (program + ".c")
        options = [*FLAGS, "-Wl,--build-id=" + identity, "-o", place / program, source]
        run(arguments.clang, *options)
    for name, (status, *command) in COMPILED.items():
        file = name + ".rxt"
        options = [part for each in RANGES.get(name, ()) for part in ("--record-range", each)]
        command = [arguments.rax / "rax-user", "--record", file, *options, *command]
        run(*command, status=status, cwd=place, env={})
        old, new = FIXTURES / file, place / file
        same = digest(tool, old) == digest(tool, new)
        require(same, file + ": this compiler makes another program")
        found = json.loads(run(tool, "compare", old, new, "--format", "json"))
        equal(found["b"], found["a"], file + ": what was recorded")
        for table in TABLES:
            wrong = {kind: found[table][kind] for kind in DIFFERENCES if found[table][kind]}
            equal(wrong, {}, "%s: differences of %s" % (file, table))
        equal(found["path"]["same"], found["a"]["instructions"], file + ": the same path")
        print("%s: the same %d instructions" % (file, found["a"]["instructions"]))


def check_written(arguments, place):
    for test, files in WRITTEN.items():
        run(arguments.build / test, "--write", place / files[0] if len(files) == 1 else place)
        for file in files:
            check_equal(file, place / file)


def check_equal(file, other):
    require(other.read_bytes() == (FIXTURES / file).read_bytes(), "%s is another file" % file)
    print("%s: equal" % file)


def check_shared(arguments):
    made = {name + ".rxt" for name in COMPILED} | {name for row in WRITTEN.values() for name in row}
    for path in sorted([*FIXTURES.glob("*.rxt"), FIXTURES / "vectors.txt"]):
        if path.name not in made:
            check_equal(path.name, arguments.rax_source / "tests/fixtures/record" / path.name)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--rax", type=Path, required=True, metavar="DIRECTORY")
    parser.add_argument("--build", type=Path, required=True, metavar="DIRECTORY")
    parser.add_argument("--rax-source", type=Path, metavar="DIRECTORY")
    parser.add_argument("--clang", default="clang", metavar="FILE")
    arguments = parser.parse_args()
    arguments.rax, arguments.build = arguments.rax.resolve(), arguments.build.resolve()
    with tempfile.TemporaryDirectory() as temporary:
        place = Path(temporary).resolve()
        check_compiled(arguments, arguments.build / "chernobog-trace", place)
        check_written(arguments, place)
    if arguments.rax_source:
        check_shared(arguments)
    print("PASS")


if __name__ == "__main__":
    main()
