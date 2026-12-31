#!/usr/bin/env python3
"""Open a long recording in IDA, open the database again, and measure questions about it.

    python3 tests/trace_scale_acceptance.py --tool chernobog-trace --idat FILE --plugin FILE
        [--base ADDRESS] PROGRAM RECORDING

The first time, the recording is attached to a new database of PROGRAM. The second time, the
saved database has to find it again without building anything in the cache once more. Both times,
the same random places are asked about. The script fails when the median of a question is above
its limit, when questions need too much memory, or when chernobog-trace does not end soon after
an interruption.

--base is where the first byte of the program was in the recording, when nothing in it tells. All
address spaces are then used. This is needed for a kernel that was recorded without its file.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from trace_acceptance import equal, require

# Milliseconds, for a computer that has nothing else to do.
LIMITS = {
    "open": 2000,
    "count": 20,
    "next": 50,
    "previous": 50,
    "notes, standard": 100,
    "notes, historical": 100,
    "pseudocode of busiest code": 100,
    "registers": 250,
    "memory": 250,
    "last write": 250,
    "callers": 250,
}
CANCEL_LIMIT = 250
MEMORY_LIMIT = 512 * 1024  # kilobytes
INTERRUPTED = 130
TESTS = Path(__file__).resolve().parent


# ---- chernobog-trace ----


def run_tool(arguments, command, *options):
    """Milliseconds and kilobytes of memory of a command. Its answer is not used."""
    parts = [arguments.tool, command, arguments.recording, *options, "--no-cache"]
    start = time.perf_counter()
    process = subprocess.Popen([str(part) for part in parts], stdout=subprocess.DEVNULL)
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    equal(process.returncode, 0, "the status of " + command)
    return 1000 * (time.perf_counter() - start), usage.ru_maxrss


def cancel_tool(arguments):
    """Milliseconds until a long command ends after an interruption, or None if it was faster."""
    parts = [arguments.tool, "verify", arguments.recording, "--no-cache"]
    process = subprocess.Popen([str(part) for part in parts], stdout=subprocess.DEVNULL)
    time.sleep(0.3)
    start = time.perf_counter()
    process.send_signal(signal.SIGINT)
    status = process.wait(60)
    if status == 0:
        return None
    equal(status, INTERRUPTED, "the status after an interruption")
    return 1000 * (time.perf_counter() - start)


def measure_tool(arguments):
    commands = [("inspect",), ("coverage", "--limit", 1000), ("calls", "--count"), ("verify",)]
    for command in commands:
        needed, size = run_tool(arguments, *command)
        print("  %-28s %10.1f ms %8.0f MiB" % (" ".join(map(str, command)), needed, size / 1024))
    stopped = [cancel_tool(arguments) for _ in range(5)]
    stopped = sorted(value for value in stopped if value is not None)
    if stopped:
        print("  %-28s %10.1f ms" % ("verify, interrupted", stopped[len(stopped) // 2]))
        require(stopped[len(stopped) // 2] < CANCEL_LIMIT, "an interruption takes too long")


# ---- IDA ----


def environment(place, order):
    return {
        "CHERNOBOG_TRACE_PROBE": order,
        "CHERNOBOG_TRACE_CACHE": place / "cache",
        "CHERNOBOG_TRACE_WORKSPACE": place / "traces.sqlite",
    }


def import_into(arguments, place, order):
    """Makes a database, with the settings that the runner for probes uses."""
    command = [sys.executable, "-B", TESTS / "run_ida_smoke.py", "--ida", arguments.idat]
    command += ["--plugin", arguments.plugin, "--output-dir", place / "ida"]
    for variable in environment(place, order).items():
        command += ["--set", "%s=%s" % variable]
    command += [arguments.program, TESTS / "ida_trace_scale_probe.py"]
    command = [str(part) for part in command]
    result = subprocess.run(command, capture_output=True, timeout=arguments.timeout)
    log = place / "ida" / "ida.log"
    check_log(result, log, result.stderr.decode())


def open_again(arguments, place, order, database):
    """Opens the database with the same IDA, plugin and settings."""
    values = {name: text for name, text in os.environ.items() if not name.startswith("CHERNOBOG_")}
    user = place / "ida" / "idauser"
    values.update({name: str(value) for name, value in environment(place, order).items()})
    values.update({"IDAUSR": str(user), "IDADIR": str(arguments.idat.parent)})
    values.update({"CHERNOBOG_AUTO": "1", "CHERNOBOG_VERBOSE": "0"})
    log = place / "again.log"
    probe = place / "ida" / "probe" / "ida_trace_scale_probe.py"
    command = [arguments.idat, "-A", "-L%s" % log, "-S%s" % probe, database]
    command = [str(part) for part in command]
    result = subprocess.run(command, capture_output=True, env=values, timeout=arguments.timeout)
    check_log(result, log, "")


def check_log(result, log, other):
    text = log.read_text(errors="replace") if log.exists() else other
    lines = [line for line in text.splitlines() if "[trace]" in line or "Error" in line]
    equal(result.returncode, 0, "\n".join(["IDA", *lines, other]))


def cached(place):
    """The files with derived data. The list of them is written whenever one is used."""
    return {
        str(path.relative_to(place)): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in (place / "cache").rglob("*")
        if path.is_file() and ".sqlite" not in path.name
    }


def report(title, results):
    print("%s: %d functions have run" % (title, results["functions"]))
    print("  %-34s %13s %13s %13s" % ("", "median", "95 of 100", "worst"))
    slow = []
    for name, times in results["times"].items():
        times = sorted(times)
        middle, most = times[len(times) // 2], times[len(times) * 95 // 100]
        limit = LIMITS.get(name)
        note = "" if limit is None else "  limit %d ms" % limit
        print("  %-34s %10.1f ms %10.1f ms %10.1f ms%s" % (name, middle, most, times[-1], note))
        if limit is not None and middle > limit:
            slow.append("%s takes %.1f ms" % (name, middle))
    grown = 0
    for name, size in results["after"].items():
        own = size - results["before"][name] - results["decompiler"][name]
        print("  %-34s %10.0f MiB" % ("memory, " + name, own / 1024))
        grown += own
    require(not slow, "; ".join(slow))
    require(grown < MEMORY_LIMIT, "the recording needs %d MiB of memory" % (grown // 1024))


def measure_ida(arguments, place):
    answers = place / "answers.json"
    order = {
        "recording": str(arguments.recording),
        "select": None,
        "rounds": arguments.rounds,
        "functions": 60,
        "busiest": 20,
        "save": True,
        "answers": str(answers),
    }
    if arguments.base is not None:
        order["select"] = {"base": "%#x" % arguments.base, "all_spaces": True}
    first, second = place / "first.json", place / "second.json"
    first.write_text(json.dumps(order))
    second.write_text(json.dumps({**order, "recording": None, "select": None, "save": False}))
    import_into(arguments, place, first)
    results = json.loads(answers.read_text())
    report("a new database", results)
    answers.unlink()
    before = cached(place)
    open_again(arguments, place, second, results["database"])
    report("the database again", json.loads(answers.read_text()))
    equal(cached(place), before, "files in the cache")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("program", type=Path, metavar="PROGRAM")
    parser.add_argument("recording", type=Path, metavar="RECORDING")
    for name in ("--tool", "--idat", "--plugin"):
        parser.add_argument(name, type=Path, required=True, metavar="FILE")
    parser.add_argument("--base", type=lambda text: int(text, 0), metavar="ADDRESS")
    parser.add_argument("--rounds", type=int, default=100, help="random places for each question")
    parser.add_argument("--timeout", type=int, default=600, help="seconds for each run of IDA")
    parser.add_argument(
        "--output", type=Path, metavar="DIRECTORY", help="keep the files in this new directory"
    )
    arguments = parser.parse_args()
    for name in ("program", "recording", "tool", "idat", "plugin"):
        setattr(arguments, name, getattr(arguments, name).resolve())
    if arguments.output:
        if arguments.output.exists():
            parser.error("%s already exists" % arguments.output)
        arguments.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temporary:
        place = Path(arguments.output or temporary).resolve()
        print("%s: %d bytes" % (arguments.recording.name, arguments.recording.stat().st_size))
        measure_tool(arguments)
        measure_ida(arguments, place)
        print("PASS")


if __name__ == "__main__":
    main()
