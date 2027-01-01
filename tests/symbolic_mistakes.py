#!/usr/bin/env python3
"""Plants mistakes in src/symbolic and checks that a test finds each one.

A mistake is a small change of one source file. The changed source goes to the compiler through
a pipe, so no file of the repository is written. The object is linked in front of the library
that has the original, or instead of it, and the test has to fail. CTest tells how each test is
started. First, all of them have to pass without a mistake.

The tests have to be built, with compile_commands.json in the build directory:

    tests/symbolic_mistakes.py build [--jobs 8] [--only TEXT]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MISTAKES = ROOT / "tests" / "fixtures" / "symbolic" / "mistakes.json"
# Longer than each test needs. A mistake that makes it run without an end counts as found.
SECONDS = 180


class Test:
    """An executable that CTest knows."""

    def __init__(self, build: Path, entry: dict):
        self.name = Path(entry["command"][0]).name
        self.program = entry["command"][0]
        self.arguments = entry["command"][1:]
        self.environment = dict(os.environ)
        for each in entry.get("properties", []):
            if each["name"] == "ENVIRONMENT":
                self.environment.update(row.split("=", 1) for row in each["value"])
        self.link = read_link(build, self.name)

    def run(self, program: str) -> str:
        """What is wrong, or nothing when the test passes."""
        try:
            result = subprocess.run(
                [program, *self.arguments],
                capture_output=True,
                text=True,
                timeout=SECONDS,
                cwd=ROOT,
                env=self.environment,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return f"{self.name}: no end"
        if not result.returncode:
            return ""
        lines = [line for line in result.stderr.splitlines() if "FAIL" in line]
        reason = lines[0] if lines else f"exit code {result.returncode}"
        return f"{self.name}: {reason[:150]}"


def read_tests(build: Path, wanted: set[str]) -> dict[str, Test]:
    command = ["ctest", "--test-dir", str(build), "--show-only=json-v1"]
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    entries = [each for each in json.loads(result.stdout)["tests"] if "command" in each]
    return {
        name: Test(build, entry)
        for entry in entries
        if (name := Path(entry["command"][0]).name) in wanted
    }


def read_commands(build: Path) -> dict[Path, list[dict]]:
    commands: dict[Path, list[dict]] = {}
    for entry in json.loads((build / "compile_commands.json").read_text()):
        commands.setdefault(Path(entry["file"]).resolve(), []).append(entry)
    return commands


def read_link(build: Path, target: str) -> list[str]:
    """The arguments of the command that links a test."""
    lines = subprocess.run(
        ["ninja", "-C", str(build), "-t", "commands", target],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    parts = shlex.split(lines[-1])
    return [part for part in parts[2:-2] if "dependency-file" not in part and part != "-Xlinker"]


def compile_change(entry: dict, source: Path, text: str, output: Path) -> str:
    parts = shlex.split(entry["command"])
    command = []
    skip = False
    for part in parts:
        if skip or part in ("-MD", "-c") or part == entry["file"]:
            skip = False
            continue
        if part in ("-MT", "-MF", "-o"):
            skip = True
            continue
        command.append(part)
    # Files next to the source are found as before.
    command += ["-iquote", str(source.parent), "-w", "-x", "c++", "-c", "-", "-o", str(output)]
    result = subprocess.run(
        command, input=text, cwd=entry["directory"], capture_output=True, text=True, check=False
    )
    return result.stderr if result.returncode else ""


def run(mistake: dict, build: Path, commands: dict, tests: dict) -> tuple[bool, str]:
    source = ROOT / mistake["file"]
    text = source.read_text()
    if text.count(mistake["old"]) != 1:
        return False, f"the text occurs {text.count(mistake['old'])} times"
    text = text.replace(mistake["old"], mistake["new"])
    with tempfile.TemporaryDirectory(prefix="symbolic-mistake-") as directory:
        changed = Path(directory) / "changed.o"
        program = Path(directory) / "test"
        for test in (tests[name] for name in mistake["tests"]):
            link = list(test.link)
            link[link.index("-o") + 1] = str(program)
            # The test has the source itself, or a library has it.
            objects = {str((build / part).resolve()): at for at, part in enumerate(link)}
            own = [each for each in commands[source] if each.get("output") in objects]
            entry = own[0] if own else commands[source][0]
            problem = compile_change(entry, source, text, changed)
            if problem:
                return False, "it does not compile: " + problem.splitlines()[0]
            if own:
                link[objects[entry["output"]]] = str(changed)
            else:
                first = next(at for at, part in enumerate(link) if part.endswith(".a"))
                link.insert(first, str(changed))
            subprocess.run(link, cwd=build, check=True, capture_output=True)
            reason = test.run(str(program))
            if reason:
                return True, reason
    return False, "no test fails"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("build", type=Path)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--only", default="", help="mistakes whose file or name has this text")
    options = parser.parse_args()
    build = options.build.resolve()
    mistakes = [
        each
        for each in json.loads(MISTAKES.read_text())
        if re.search(re.escape(options.only), each["file"] + " " + each["name"])
    ]
    commands = read_commands(build)
    tests = read_tests(build, {test for each in mistakes for test in each["tests"]})
    missed = 0
    start = time.monotonic()
    with ThreadPoolExecutor(options.jobs) as pool:
        for problem in pool.map(lambda test: test.run(test.program), tests.values()):
            if problem:
                sys.exit("without a mistake, " + problem)
        results = pool.map(lambda each: run(each, build, commands, tests), mistakes)
        for mistake, (is_found, reason) in zip(mistakes, results):
            missed += not is_found
            print(f"{'found ' if is_found else 'MISSED'} {mistake['name']}: {reason}", flush=True)
    print(
        f"{len(mistakes) - missed} of {len(mistakes)} mistakes found in "
        f"{time.monotonic() - start:.0f} s"
    )
    return 1 if missed or not mistakes else 0


if __name__ == "__main__":
    sys.exit(main())
