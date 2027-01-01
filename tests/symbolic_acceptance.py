#!/usr/bin/env python3
"""Compare the steps of all functions of a program with recordings of it.

    python3 tests/symbolic_acceptance.py --idat IDAT --plugin PLUGIN
        --check chernobog_symbolic_check --output DIRECTORY [--corpus corpus.json]
        [--options JSON] [--timeout SECONDS] [--calls COUNT] PROGRAM RECORDING...

IDA translates each function into steps, and the check executes them with the recorded values,
one instruction after the other. Then it makes a model of each function that was called, and
follows recorded calls through it. It fails when a function cannot be translated, when a result
differs from the recorded one, or when the database or the pseudocode has changed.

--calls is the number of calls of each function in a recording, which is 16 when nobody tells
it. They are spread over the recording. With 0, there are no models.

--corpus is the file of symbolic_corpus.py. Then only the functions in it are used.

--options are those of chernobog_symbolic_code. With '{"part_size": 4096}', the functions are
translated in parts, and with '{"without_microcode": true}' from the instructions alone, as
chernobog does it when Hex-Rays refuses a function.
"""

import argparse
import collections
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from trace_acceptance import require

TESTS = Path(__file__).resolve().parent


def translate(arguments, functions):
    """Runs IDA, which writes the steps into a directory, and returns what it says about them."""
    functions.mkdir(parents=True, exist_ok=True)
    for old in functions.glob("*.code"):
        old.unlink()
    with tempfile.TemporaryDirectory() as place:
        output = Path(place) / "run"
        command = [sys.executable, "-B", TESTS / "run_ida_smoke.py"]
        command += ["--ida", arguments.idat, "--plugin", arguments.plugin]
        command += ["--output-dir", output, "--set", "CHERNOBOG_SYMBOLIC_OUT=%s" % functions]
        if arguments.corpus:
            command += ["--set", "CHERNOBOG_SYMBOLIC_CORPUS=%s" % arguments.corpus.resolve()]
        command += ["--set", "CHERNOBOG_SYMBOLIC_TEXTS=%d" % arguments.texts]
        if arguments.options:
            command += ["--set", "CHERNOBOG_SYMBOLIC_OPTIONS=%s" % arguments.options]
        command += [arguments.program, TESTS / "ida_symbolic_code.py"]
        result = subprocess.run(
            [str(part) for part in command],
            capture_output=True,
            text=True,
            timeout=arguments.timeout,
        )
        log = output / "ida.log"
        lines = log.read_text(errors="replace").splitlines() if log.exists() else []
        found = [line for line in lines if "[symbolic]" in line or "Error" in line]
    require(result.returncode == 0, "\n".join(["IDA failed", *found, result.stderr]))
    return json.loads((functions / "functions.json").read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--idat", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--check", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--options")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--calls", type=int, default=16)
    parser.add_argument("--texts", type=int, default=0)
    parser.add_argument("program", type=Path)
    parser.add_argument("recordings", type=Path, nargs="+")
    arguments = parser.parse_args()
    functions = (arguments.output / "functions").resolve()
    facts = translate(arguments, functions)
    times = sorted(facts["microseconds"].values())
    print(
        "%d functions, %d instructions with an own rule, %.2f ms for the median, %.0f ms at most"
        % (facts["functions"], facts["own_rules"], times[len(times) // 2] / 1000, times[-1] / 1000)
    )
    for name, entry in facts["parts"].items() if not arguments.options else ():
        alone = sum(not part["has_microcode"] for part in entry["parts"])
        print(
            "%s: %d parts, %d of them without microcode: %s"
            % (name, len(entry["parts"]), alone, entry["reason"])
        )
    unknown = collections.Counter(
        entry["name"] for entries in facts["unknown"].values() for entry in entries
    )
    print("without a translation: %s" % (dict(unknown) or "nothing"))

    command = [arguments.check, "--program", arguments.program, "--functions", functions]
    command += ["--recording", *arguments.recordings]
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    require(result.returncode in (0, 1), result.stderr)
    (arguments.output / "check.json").write_text(result.stdout)
    checked, lost = set(), set()
    for recording in json.loads(result.stdout)["recordings"]:
        rows = recording["instructions"]
        wrong = [row for row in rows if row["wrong"]]
        checked.update(row["address"] for row in rows)
        lost.update(row["address"] for row in rows if "next instruction" in row["unknown"])
        print(
            "%s: %d instructions, %d executions compared, %d with a difference, "
            "%d with a result that is not known"
            % (
                recording["recording"],
                len(rows),
                sum(row["compared"] for row in rows),
                len(wrong),
                sum(bool(row["unknown"]) for row in rows),
            )
        )
        for row in wrong[:20]:
            print("  %s: %s" % (row["address"], row["problems"][:3]))
    print("%d different instructions were compared" % len(checked))
    require(result.returncode == 0, "the steps differ from a recording")
    # LOOP and JRCXZ have no rule of their own.
    if not json.loads(arguments.options or "{}").get("without_microcode"):
        require(not lost, "nobody knows where these instructions lead: %s" % sorted(lost)[:20])
    if arguments.calls:
        compare_models(arguments, command)


def compare_models(arguments, command):
    """Compares what whole functions do with their recorded calls."""
    command = [*command, "--models", "--calls", arguments.calls]
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    require(result.returncode in (0, 1), result.stderr)
    (arguments.output / "models.json").write_text(result.stdout)
    functions = json.loads(result.stdout)["functions"]
    total, ends, unknown = (collections.Counter() for _ in range(3))
    problems, wrong = [], 0
    for function in functions:
        wrong += any(found["wrong"] for found in function["recordings"].values())
        for recording, found in function["recordings"].items():
            total.update({name: found[name] for name in ("followed", "equal")})
            ends.update(found["ends"])
            unknown.update(row["reason"] for row in found["unknown"])
            problems += [
                "%s %s, %s: %s" % (function["name"], function["address"], recording, problem)
                for problem in found["problems"]
            ]
    print(
        "%d functions, %d calls followed, %d values equal, %d functions with a contradiction"
        % (len(functions), total["followed"], total["equal"], wrong)
    )
    print("how the calls ended: %s" % dict(ends.most_common()))
    print("what is not known: %s" % (dict(unknown.most_common(8)) or "nothing"))
    for problem in problems[:20]:
        print("  " + problem)
    require(result.returncode == 0, "a model contradicts a recorded call")


if __name__ == "__main__":
    main()
