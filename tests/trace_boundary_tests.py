#!/usr/bin/env python3
"""Recordings cannot reach the code that decides what is proven.

What a recording has may be compared with conclusions, and may tell which place an analysis
looks at first. It must not be a reason for a change of the program. So the code that proves
something does not include anything of src/trace, also not through other files, and the handlers
that change the microcode can only write down conclusions and ask for an order.

Formulas of functions (src/symbolic) are for reading, too. Nothing that changes the program uses
them. They come from the code, and only src/symbolic/recordings compares them with recordings.

The headers of the reader of recordings can be used together with those of IDA on every system.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ROOT / "src"
TRACE = SOURCES / "trace"
SYMBOLIC = SOURCES / "symbolic"
INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.MULTILINE)
# Everything here decides, or collects what decisions are based on.
PROVERS = ("common", "deobf/analysis", "hybrid", "ida_analysis", "vm")
# What the rest of the analyses may use.
ALLOWED = {
    # Writes down what was concluded.
    "ida/conclusions.hpp",
    # Gives an order to the only analysis that has one.
    "priorities.hpp",
    "ida/scheduler.hpp",
}
ORDERED = {"deobf/handlers/mba_smt.cpp", "deobf/deobf_main.cpp"}
# Functions of conclusions.hpp that tell what was written down.
READERS = re.compile(r"\bconclusions::(find|has)\b")


def find_file(including, name):
    for place in (including.parent / name, SOURCES / name):
        if place.is_file():
            return place.resolve()
    return None


def includes(path):
    text = path.read_text(encoding="utf-8", errors="replace")
    return [found for name in INCLUDE.findall(text) if (found := find_file(path, name))]


def find_way(path, directory):
    """The files through which one includes something of a directory, or nothing."""
    ways, seen = [[path]], {path}
    while ways:
        way = ways.pop()
        for found in includes(way[-1]):
            if directory in found.parents:
                return way + [found]
            if found not in seen:
                seen.add(found)
                ways.append(way + [found])
    return None


def code_files(directory):
    return sorted(
        path for path in directory.rglob("*") if path.suffix in (".cpp", ".cc", ".h", ".hpp")
    )


def main():
    failures = []
    provers = [path for name in PROVERS for path in code_files(SOURCES / name)]
    # Otherwise the directories have other names now, and nothing would be checked.
    for name in ("deobf/analysis/mba_smt.cpp", "deobf/analysis/opaque_eval.cpp"):
        if SOURCES / name not in provers:
            failures.append("%s is not checked" % name)
    if not any(SOURCES / "hybrid" in path.parents for path in provers):
        failures.append("the emulation is not checked")

    def describe(way):
        return " > ".join(str(part.relative_to(SOURCES)) for part in way)

    for path in provers:
        if way := find_way(path, TRACE):
            failures.append("a proof can depend on recordings: " + describe(way))

    handlers = code_files(SOURCES / "deobf")
    for path in sorted(set(provers) | set(handlers)):
        if way := find_way(path, SYMBOLIC):
            failures.append("a change can depend on formulas: " + describe(way))
    formulas = code_files(SYMBOLIC)
    if not any(SYMBOLIC / "ida" in path.parents for path in formulas):
        failures.append("the formulas are not checked")
    for path in formulas:
        if SYMBOLIC / "recordings" in path.parents:
            continue
        if way := find_way(path, TRACE):
            failures.append("a formula can depend on recordings: " + describe(way))
    for path in code_files(TRACE):
        if way := find_way(path, SYMBOLIC):
            failures.append("the reader of recordings depends on formulas: " + describe(way))
        if re.search(r"#\s*include\s*[<\"]z3", path.read_text(encoding="utf-8")):
            failures.append("%s uses Z3" % path.relative_to(SOURCES))

    for path in handlers:
        name = path.relative_to(SOURCES).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for found in includes(path):
            if TRACE not in found.parents:
                continue
            used = found.relative_to(TRACE).as_posix()
            if used not in ALLOWED or (used != "ida/conclusions.hpp" and name not in ORDERED):
                failures.append("%s uses %s" % (name, used))
        if READERS.search(text):
            failures.append(name + " reads conclusions that recordings are compared with")

    # The headers of IDA give the functions for files of C other names. On macOS and Windows,
    # <fstream> uses these functions, so it cannot be included after them.
    for path in code_files(TRACE):
        if path.suffix == ".hpp" and "#include <fstream>" in path.read_text(encoding="utf-8"):
            failures.append("%s includes <fstream>" % path.relative_to(SOURCES))

    for failure in failures:
        print("FAIL: " + failure, file=sys.stderr)
    if not failures:
        print(
            "%d files that prove something use no recordings, and %d files with formulas are apart"
            % (len(provers), len(formulas))
        )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
