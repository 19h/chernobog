#!/usr/bin/env python3
"""Record programs with RAX, and check what chernobog-trace tells about them.

    python3 tests/trace_acceptance.py --rax DIRECTORY --tool chernobog-trace
        [--rax-with-trace FILE] [--idat FILE --plugin FILE]

DIRECTORY has `rax` and `rax-user`, which can record. The script makes two small x86-64
programs, one for an emulated operating system and one that runs on a bare machine. It
knows each instruction that they execute, so that nothing in the results is compared with
other results of the same tools only.

ranges   Recordings that begin at an offset in a module, end at an address or after a number
         of instructions, and repeat: which instructions they have, and why they ended.
machine  A part of the run of a machine: address spaces, an exception, the return from it.
older    Logs of programs and machines: the same coverage, and nothing that they do not have.
         The log of a machine needs a build of `rax` with the feature `trace`, which
         --rax-with-trace names when it is not the one in DIRECTORY.
ida      With --idat and --plugin, the recordings are also attached to these programs in IDA.
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

# The bytes of each instruction and its text. Execution begins with the first one.
USER_CODE = (
    ("bf05000000", "mov edi, 5"),
    ("e80d000000", "again: call work"),
    ("ffcf", "dec edi"),
    ("75f7", "jne again"),
    ("31ff", "xor edi, edi"),
    ("b83c000000", "mov eax, 60"),
    ("0f05", "syscall"),
    ("488d05e20f0000", "work: lea rax, [counter]"),
    ("48ff00", "inc qword ptr [rax]"),
    ("c3", "ret"),
)
MACHINE_CODE = (
    ("488d25f93f0000", "lea rsp, [stack]"),
    # The second address space has the first entry of the first one, which is all there is.
    ("0f20d8", "mov rax, cr3"),
    ("488b00", "mov rax, [rax]"),
    ("488d1dec1f0000", "lea rbx, [tables]"),
    ("488903", "mov [rbx], rax"),
    # A gate for the breakpoint exception.
    ("488d0564000000", "lea rax, [handler]"),
    ("488d3ddb2f0000", "lea rdi, [vectors]"),
    ("66894730", "mov [rdi + 48], ax"),
    ("8c4f32", "mov [rdi + 50], cs"),
    ("66c74734008e", "mov word ptr [rdi + 52], 0x8e00"),
    ("48c1e810", "shr rax, 16"),
    ("66894736", "mov [rdi + 54], ax"),
    ("488d35c70f0000", "lea rsi, [limits]"),
    ("66c706ff0f", "mov word ptr [rsi], 0xfff"),
    ("48897e02", "mov [rsi + 2], rdi"),
    ("0f011e", "lidt [rsi]"),
    ("bd03000000", "mov ebp, 3"),
    ("e820000000", "first: call work"),
    ("ffcd", "dec ebp"),
    ("75f7", "jne first"),
    ("0f22db", "mov cr3, rbx"),
    ("bd02000000", "mov ebp, 2"),
    ("e80f000000", "second: call work"),
    ("ffcd", "dec ebp"),
    ("75f7", "jne second"),
    ("cc", "int3"),
    # This turns the machine off.
    ("66ba0406", "mov dx, 0x604"),
    ("66b80020", "mov ax, 0x2000"),
    ("66ef", "out dx, ax"),
    ("488d05820f0000", "work: lea rax, [counter]"),
    ("48ff00", "inc qword ptr [rax]"),
    ("c3", "ret"),
    ("48cf", "handler: iretq"),
)
# Where the code is in the image, and `counter` after it.
PAGE = 0x1000
MACHINE_BASE = 0x1000000


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def equal(found, wanted, message):
    require(found == wanted, "%s: %s instead of %s" % (message, found, wanted))


# ---- Programs ----


class Program:
    """An ELF file, and the offsets of the instructions that it executes, in their order."""

    def __init__(self, path, code, run, address=None):
        self.path = path
        self.offsets, self.bytes, at = {}, {}, 0
        for data, text in code:
            label, colon, _ = text.partition(": ")
            if colon:
                self.offsets[label] = at
            self.bytes[at] = data
            at += len(data) // 2
        starts = list(self.bytes)
        self.steps = run(self, starts)
        # The image of a program begins with the header of the file, one page before the code.
        self.is_machine = address is not None
        self.distance = 0 if self.is_machine else PAGE
        base = address - PAGE if self.is_machine else 0
        data = bytes.fromhex("".join(self.bytes.values()))
        first = PAGE if self.is_machine else 0
        size = PAGE + len(data) - first
        segments = (
            (1, 5, first, base + first, base + first, size, size, PAGE),
            (1, 6, 2 * PAGE, base + 2 * PAGE, base + 2 * PAGE, 8, 4 * PAGE, PAGE),
            # The stack is not executable.
            (0x6474E551, 6, 0, 0, 0, 0, 0, 16),
        )
        magic = b"\x7fELF\x02\x01\x01"
        kind = 2 if self.is_machine else 3
        header = struct.pack(
            "<16sHHIQQQIHHHHHH", magic, kind, 62, 1, base + PAGE, 64, 0, 0, 64, 56, 3, 0, 0, 0
        )
        header += b"".join(struct.pack("<IIQQQQQQ", *segment) for segment in segments)
        image = (header.ljust(PAGE, b"\0") + data).ljust(2 * PAGE + 8, b"\0")
        path.write_bytes(image)
        path.chmod(0o755)

    def after(self, offset):
        """The offset of the next instruction in the file."""
        return offset + len(self.bytes[offset]) // 2

    def body(self, label, count):
        """The offsets of `count` instructions from a label on."""
        found = [self.offsets[label]]
        while len(found) < count:
            found.append(self.after(found[-1]))
        return found

    def loop(self, label, rounds):
        """A loop of a call of `work`, a decrement and a jump."""
        call, *rest = self.body(label, 3)
        return [call, *self.body("work", 3), *rest] * rounds


def run_user(program, starts):
    return starts[:1] + program.loop("again", 5) + program.body("again", 6)[3:]


def run_machine(program, starts):
    first, second = program.offsets["first"], program.offsets["second"]
    steps = [at for at in starts if at < first] + program.loop("first", 3)
    steps += [at for at in starts if program.after(program.body("first", 3)[2]) <= at < second]
    steps += program.loop("second", 2)
    trap, *rest = program.body("second", 7)[3:]
    return steps + [trap, program.offsets["handler"], *rest]


def windows_of(steps, start=None, after=0, end=None, limit=None, repeat=False, most=None):
    """Numbers of the steps in each window, why the recording ended, and how many are missing.

    This is what the documentation of the options says, for steps that all complete.
    """
    windows, current = [], None
    for number, at in enumerate(steps):
        if current is not None and at == end:
            current = None
            if not repeat:
                return windows, "end-address", number
            if len(windows) == most:
                return windows, "window-limit", number
        if current is None and number >= after and at == (start if start is not None else at):
            current = []
            windows.append(current)
        if current is None:
            continue
        current.append(number)
        if len(current) == limit:
            current = None
            if not repeat:
                return windows, "instruction-limit", number + 1
            if len(windows) == most:
                return windows, "window-limit", number + 1
    return windows, "guest-exit" if windows else "never-triggered", len(steps)


# ---- Tools ----


class Lab:
    def __init__(self, arguments, place):
        self.arguments = arguments
        self.place = place
        self.count = 0
        self.user = Program(place / "user.elf", USER_CODE, run_user)
        self.machine = Program(place / "machine.elf", MACHINE_CODE, run_machine, MACHINE_BASE)

    def run(self, program, *options, rax=None):
        """Runs a program. `options` are those of RAX."""
        if program.is_machine:
            command = [rax or self.arguments.rax / "rax", "--backend", "emulator"]
            command += ["--arch", "x86-64", "--memory", "128M", "--kernel", program.path]
            command += options
        else:
            command = [self.arguments.rax / "rax-user", *options, program.path]
        result = subprocess.run(
            [str(part) for part in command],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=60,
        )
        return result.returncode, result.stdout.decode(errors="replace")

    def record(self, program, *options):
        self.count += 1
        path = self.place / ("%d.rxt" % self.count)
        status, output = self.run(program, "--record", path, *options)
        equal(status, 0, "the status of the guest with %s\n%s" % (options, output))
        return path

    def ask(self, command, path, *options, status=0):
        """The answer of chernobog-trace, or its message for another status than 0."""
        parts = [self.arguments.tool, command, path, "--format", "json", "--no-cache", *options]
        result = subprocess.run([str(part) for part in parts], capture_output=True, timeout=60)
        name = " ".join([command, *map(str, options)])
        message = result.stderr.decode()
        equal(result.returncode, status, "the status of %s\n%s" % (name, message))
        if status:
            require(not result.stdout, "an answer without what it needs: " + name)
            return message
        return json.loads(result.stdout)

    def events(self, path, *options):
        return self.ask("events", path, "--limit", "100000", *options)["rows"]


def number(text):
    return int(text, 16)


# ---- Scenarios ----


def check_events(program, rows, wanted, base, message, has_bytes=True):
    """Rows are the instructions with these numbers of a whole run."""
    found = [number(row["address"]) - base for row in rows]
    equal(found, [program.steps[at] for at in wanted], message)
    for row, at in zip(rows, found):
        # Nothing stands for what is not known.
        equal(row["bytes"], program.bytes[at] if has_bytes else None, "bytes at %#x" % at)


def check_ranges(lab, program):
    """Windows have exactly the instructions that they should have."""
    whole = lab.record(program)
    base = number(lab.events(whole)[0]["address"])
    call = program.offsets["first" if program.is_machine else "again"]
    work, back = program.offsets["work"], program.after(call)
    count = len(program.steps)
    cases = (
        {},
        {"start": work, "end": back},
        {"start": work, "end": back, "repeat": True},
        {"start": work, "end": back, "repeat": True, "most": 2},
        {"start": work, "limit": 1},
        {"start": work, "limit": 2, "repeat": True},
        {"start": work, "limit": 2, "repeat": True, "most": 3},
        # A window ends when the program reaches its start again.
        {"start": call, "end": call},
        {"start": call, "end": call, "repeat": True},
        {"limit": 7},
        {"limit": count},
        {"limit": count + 1},
        {"after": 10, "limit": 4},
        {"after": count - 1},
        {"after": 9, "start": work, "end": back},
        # The end is only reached before the start.
        {"start": work, "end": 0},
        # No instruction begins there, and none is left.
        {"start": program.after(work) - 1},
        {"after": count},
    )
    names = {"after": "start-after", "limit": "limit", "most": "max-windows"}
    for case in cases:
        for is_offset in (True, False):
            options = []
            for name, value in case.items():
                if name in ("start", "end"):
                    place = value + program.distance if is_offset else base + value
                    text = "--record-%s-offset" if is_offset else "--record-%s"
                    options += [text % name, "%#x" % place]
                elif name == "repeat":
                    options.append("--record-repeat")
                else:
                    options += ["--record-" + names[name], str(value)]
            if program.is_machine:
                options += ["--record-module", program.path]
            check_range(lab, program, options, windows_of(program.steps, **case), base)
    check_parts(lab, program, base)
    return whole, base


def check_range(lab, program, options, wanted, base):
    windows, reason, seen = wanted
    name = " ".join(map(str, options)) or "everything"
    path = lab.record(program, *options)
    recorded = [at for window in windows for at in window]
    about = lab.ask("inspect", path)
    equal(about["instructions"], len(recorded), name + ": instructions")
    equal(about["omitted"], seen - len(recorded), name + ": omitted instructions")
    require(about["complete"] and about["closed"], name + ": it is complete")
    ends = {lane["end"] for lane in about["lanes"]}
    equal(ends, {reason}, name + ": why it ended")
    rows = lab.events(path)
    check_events(program, rows, recorded, base, name)
    counts = [window["instructions"] for window in lab.ask("windows", path)["rows"]]
    equal(counts, [len(window) for window in windows], name + ": windows")
    for at, window in enumerate(windows):
        shown = lab.events(path, "--window", str(at))
        check_events(program, shown, window, base, "%s: window %d" % (name, at))
    # Instructions can be missing between windows, and nowhere else.
    starts = [
        row["event"]
        for row in rows
        if any(happened["kind"] == "window" for happened in row["before"])
    ]
    equal(starts, [sum(counts[:at]) for at in range(1, len(counts))], name + ": new windows")
    require(not any(row["after_gap"] for row in rows), name + ": there is no gap")
    lab.ask("verify", path)
    check_coverage(lab, program, path, recorded, base)


def check_parts(lab, program, base):
    """Only some addresses are recorded. This leaves gaps, and each of them is shown."""
    begin = program.offsets["work"]
    end = program.after(program.after(begin))
    recorded = [at for at, step in enumerate(program.steps) if begin <= step < end]
    shift = program.distance
    options = ["--record-range", "+%#x:+%#x" % (begin + shift, end + shift)]
    if program.is_machine:
        options += ["--record-module", program.path]
    path = lab.record(program, *options)
    rows = lab.events(path)
    check_events(program, rows, recorded, base, "a range of addresses")
    about = lab.ask("inspect", path)
    equal(about["omitted"], len(program.steps) - len(recorded), "omitted instructions")
    gaps = [row["after_gap"] for row in rows]
    wanted = [at - 1 not in recorded for at in recorded]
    equal(gaps[1:], wanted[1:], "gaps")
    equal(lab.events(path, "--type", "gap")[-1], rows[-2], "the last gap")
    check_coverage(lab, program, path, recorded, base)


def check_coverage(lab, program, path, recorded, base):
    found = {
        number(row["address"]) - base: row["executions"]
        for row in lab.ask("coverage", path)["rows"]
    }
    equal(found, Counter(program.steps[at] for at in recorded), "coverage")


def check_machine(lab):
    """An interval of a machine has its address spaces, and what happened between them."""
    program = lab.machine
    first, second = program.offsets["first"], program.offsets["second"]
    start = program.steps.index(first)
    path = lab.record(
        program,
        "--record-module",
        program.path,
        "--record-start-offset",
        "%#x" % first,
        "--record-limit",
        str(len(program.steps) - start - 1),
    )
    rows = lab.events(path)
    check_events(program, rows, range(start, len(program.steps) - 1), MACHINE_BASE, "machine")
    equal({row["module"] for row in rows}, {0}, "the module of the code")

    # The instruction that switches still runs in the first address space.
    change = program.steps.index(program.after(program.after(program.after(first)))) - start
    spaces = lab.ask("spaces", path)["rows"]
    equal([row["space"] for row in spaces], [0, 1], "address spaces")
    for space, wanted in ((0, rows[: change + 1]), (1, rows[change + 1 :])):
        equal(lab.events(path, "--space", str(space)), wanted, "address space %d" % space)
    entry = rows[change + 1]["before"]
    require([change["kind"] for change in entry] == ["translation"], "a translation: %s" % entry)
    equal(number(entry[0]["root"]), MACHINE_BASE + 2 * PAGE, "the root of the new tables")

    # The breakpoint runs, then its handler, then what comes after it.
    trap = program.after(program.after(program.after(second)))
    found = lab.events(path, "--type", "exception")
    handler, back = (
        next(row for row in rows if place(row) == at)
        for at in (program.offsets["handler"], program.after(trap))
    )
    require(handler in found, "the exception is before its handler")
    happened = [entry for entry in handler["before"] if entry["kind"] == "exception"]
    require(len(happened) == 1 and happened[0]["number"] == 3, "the breakpoint: %s" % happened)
    require(back in lab.events(path, "--type", "resumed"), "the return from the exception")
    return path


def place(row):
    return number(row["address"]) - MACHINE_BASE


def check_older(lab, whole, base):
    """Older logs have the same coverage, and tell what they do not have."""
    program = lab.user
    everything = range(len(program.steps))
    text, memory = lab.place / "user.txt", lab.place / "user.map"
    equal(lab.run(program, "--trace", text)[0], 0, "a log of the program")
    equal(lab.run(program, "--mem-trace", memory)[0], 0, "a log of its memory")
    for path in (text, memory):
        rows = lab.events(path)
        start = number(rows[0]["address"])
        check_events(program, rows, everything, start, path.name, has_bytes=path == text)
        check_coverage(lab, program, path, everything, start)
        about = lab.ask("inspect", path)
        for name in ("exceptions", "outcomes", "transitions", "modules"):
            require(name in about["unavailable"], "%s has %s" % (path.name, name))
            require(name not in about["available"], "%s has no %s" % (path.name, name))
        # No answer at all, and not an empty one.
        for options in (("--type", "faulted"), ("--type", "exception"), ("--module", "0")):
            lab.ask("events", path, *options, status=4)
        lab.ask("modules", path, status=4)
    counter = number(lab.events(memory)[0]["address"]) + PAGE
    writes = lab.events(memory, "--writes", "%#x" % counter)
    inside = program.after(program.offsets["work"])
    equal([row["event"] for row in writes], find(program.steps, inside), "writes of the counter")
    values = [
        int(access["value"], 0) if isinstance(access["value"], str) else access["value"]
        for row in writes
        for access in row["accesses"]
        if access["kind"] == "write"
    ]
    equal(values, [1, 2, 3, 4, 5], "values of the counter")
    # Neither the log of instructions nor the recording has memory.
    for path in (text, whole):
        lab.ask("events", path, "--writes", "%#x" % counter, status=4)
    return check_older_machine(lab)


def find(steps, wanted):
    return [number for number, at in enumerate(steps) if at == wanted]


def check_older_machine(lab):
    program = lab.machine
    path = lab.place / "machine.txt"
    chosen = lab.arguments.rax_with_trace
    status, output = lab.run(program, "--trace", path, rax=chosen)
    if status and "features trace" in output and not chosen:
        return False
    equal(status, 0, "a log of the machine\n" + output)
    check_events(program, lab.events(path), range(len(program.steps)), MACHINE_BASE, path.name)
    check_coverage(lab, program, path, range(len(program.steps)), MACHINE_BASE)
    about = lab.ask("inspect", path)
    equal(about["mode"], "system", "the log is about a machine")
    for name in ("reads", "writes", "exceptions", "domains", "modules"):
        require(name in about["unavailable"], "the log of the machine has " + name)
    require("registers" in about["available"], "registers of the machine")
    for options in (("--writes", "0:0x2000"), ("--type", "exception"), ("--space", "0")):
        lab.ask("events", path, *options, status=4)
    # The power is turned off through a port, whose number is in a register.
    port = program.steps.index(program.after(program.body("second", 4)[3]))
    changes = lab.events(path, "--changes", "rdx")
    equal([row["event"] for row in changes], [port], "changes of a register")
    return True


def check_ida(lab, recordings):
    """The recordings fit the programs in IDA."""
    tests = Path(__file__).resolve().parent
    for program, recording in recordings:
        output = lab.place / ("ida-" + program.path.stem)
        command = [sys.executable, "-B", tests / "run_ida_smoke.py"]
        command += ["--ida", lab.arguments.idat, "--plugin", lab.arguments.plugin]
        command += ["--output-dir", output, "--set", "CHERNOBOG_TRACE_PROBE=%s" % recording]
        command += [program.path, tests / "ida_trace_probe.py"]
        result = subprocess.run([str(part) for part in command], capture_output=True, timeout=300)
        log = output / "ida.log"
        text = log.read_text(errors="replace") if log.exists() else result.stderr.decode()
        lines = [line for line in text.splitlines() if "[trace]" in line or "Error" in line]
        equal(result.returncode, 0, "\n".join(["IDA with " + program.path.name, *lines]))
        print("ida: " + lines[-1])


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--rax", type=Path, required=True, metavar="DIRECTORY")
    parser.add_argument("--tool", type=Path, required=True, metavar="FILE")
    parser.add_argument("--rax-with-trace", type=Path, metavar="FILE")
    parser.add_argument("--idat", type=Path, metavar="FILE")
    parser.add_argument("--plugin", type=Path, metavar="FILE")
    parser.add_argument(
        "--output", type=Path, metavar="DIRECTORY", help="keep the files in this new directory"
    )
    arguments = parser.parse_args()
    if bool(arguments.idat) != bool(arguments.plugin):
        parser.error("--idat and --plugin belong together")
    if arguments.output:
        if arguments.output.exists():
            parser.error("%s already exists" % arguments.output)
        arguments.output.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as temporary:
        place = Path(arguments.output or temporary).resolve()
        lab = Lab(arguments, place)
        whole, base = check_ranges(lab, lab.user)
        check_ranges(lab, lab.machine)
        print("ranges: PASS, %d recordings" % lab.count)
        interval = check_machine(lab)
        print("machine: PASS")
        has_machine = check_older(lab, whole, base)
        print("older: PASS" + ("" if has_machine else ", but without the log of a machine"))
        if arguments.idat:
            check_ida(lab, ((lab.user, whole), (lab.machine, interval)))
            print("ida: PASS")


if __name__ == "__main__":
    # Files of the guest do not depend on the settings of the user.
    os.umask(0o022)
    main()
