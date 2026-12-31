#!/usr/bin/env python3
"""Record programs with RAX, and check what chernobog-trace tells about them.

    python3 tests/trace_acceptance.py --rax DIRECTORY --tool chernobog-trace
        [--rax-with-trace FILE] [--idat FILE --plugin FILE]

DIRECTORY has `rax` and `rax-user`, which can record. The script makes three small x86-64
programs, two for an emulated operating system and one that runs on a bare machine. It
knows each instruction that they execute, so that nothing in the results is compared with
other results of the same tools only.

ranges   Recordings that begin at an offset in a module, end at an address or after a number
         of instructions, and repeat: which instructions they have, and why they ended.
machine  A part of the run of a machine: address spaces, an exception, the return from it.
older    Logs of programs and machines: the same coverage, and nothing that they do not have.
         The log of a machine needs a build of `rax` with the feature `trace`, which
         --rax-with-trace names when it is not the one in DIRECTORY.
compare  Two runs of a program with different arguments: registers and memory at events,
         invocations, a text that the program decodes, and everything that differs.
ida      With --idat and --plugin, the recordings are also attached to these programs in IDA,
         where the comparison is also shown in the pseudocode.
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
# Writes four letters of a text for each of its arguments, the first of which is its name.
REVEAL_CODE = (
    ("8b1c24", "start: mov ebx, [rsp]"),
    ("c1e302", "shl ebx, 2"),
    ("4531e4", "xor r12d, r12d"),
    ("488d3d10100000", "again: lea rdi, [text]"),
    ("4489e6", "mov esi, r12d"),
    ("e81d000000", "call reveal"),
    ("41ffc4", "inc r12d"),
    ("4139dc", "cmp r12d, ebx"),
    ("72e9", "jb again"),
    ("83fb08", "cmp ebx, 8"),
    ("7607", "jbe leave"),
    ("89df", "mov edi, ebx"),
    ("e81d000000", "call finish"),
    ("31ff", "leave: xor edi, edi"),
    ("b83c000000", "mov eax, 60"),
    ("0f05", "syscall"),
    ("89f1", "reveal: mov ecx, esi"),
    ("488d05c20f0000", "lea rax, [secret]"),
    ("0fb60408", "movzx eax, byte ptr [rax + rcx]"),
    ("83f05a", "xor eax, 0x5a"),
    ("88040f", "mov [rdi + rcx], al"),
    ("c3", "ret"),
    ("8d043f", "finish: lea eax, [rdi + rdi]"),
    ("c3", "ret"),
)
REVEALED = "recorded message"
SECRET = bytes(ord(letter) ^ 0x5A for letter in REVEALED)
# Where the code is in the image, and the data after it: `counter`, or `secret` and `text`.
PAGE = 0x1000
TEXT = PAGE + 0x20
MACHINE_BASE = 0x1000000


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def equal(found, wanted, message):
    require(found == wanted, "%s: %s instead of %s" % (message, found, wanted))


# ---- Programs ----


class Program:
    """An ELF file, and the offsets of the instructions that it executes, in their order."""

    def __init__(self, path, code, run, address=None, data=bytes(8), arguments=()):
        self.path = path
        self.arguments = arguments
        self.offsets, self.bytes, at = {}, {}, 0
        for coded, text in code:
            label, colon, _ = text.partition(": ")
            if colon:
                self.offsets[label] = at
            self.bytes[at] = coded
            at += len(coded) // 2
        starts = list(self.bytes)
        self.steps = run(self, starts)
        # The image of a program begins with the header of the file, one page before the code.
        self.is_machine = address is not None
        self.distance = 0 if self.is_machine else PAGE
        base = address - PAGE if self.is_machine else 0
        encoded = bytes.fromhex("".join(self.bytes.values()))
        first = PAGE if self.is_machine else 0
        size = PAGE + len(encoded) - first
        segments = (
            (1, 5, first, base + first, base + first, size, size, PAGE),
            (1, 6, 2 * PAGE, base + 2 * PAGE, base + 2 * PAGE, len(data), 4 * PAGE, PAGE),
            # The stack is not executable.
            (0x6474E551, 6, 0, 0, 0, 0, 0, 16),
        )
        magic = b"\x7fELF\x02\x01\x01"
        kind = 2 if self.is_machine else 3
        header = struct.pack(
            "<16sHHIQQQIHHHHHH", magic, kind, 62, 1, base + PAGE, 64, 0, 0, 64, 56, 3, 0, 0, 0
        )
        header += b"".join(struct.pack("<IIQQQQQQ", *segment) for segment in segments)
        path.write_bytes((header.ljust(PAGE, b"\0") + encoded).ljust(2 * PAGE, b"\0") + data)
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


def run_reveal(program, starts):
    count = 4 * (len(program.arguments) + 1)
    turn = program.body("again", 10)
    steps = program.body("start", 3)
    steps += (turn[:3] + program.body("reveal", 6) + turn[3:6]) * count + turn[6:8]
    if count > 8:
        steps += turn[8:] + program.body("finish", 2)
    return steps + program.body("leave", 3)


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
        # Two runs of the same program.
        self.reveals = [
            Program(place / "reveal.elf", REVEAL_CODE, run_reveal, data=SECRET, arguments=words)
            for words in (("one",), ("one", "two", "three"))
        ]

    def run(self, program, *options, rax=None):
        """Runs a program. `options` are those of RAX."""
        if program.is_machine:
            command = [rax or self.arguments.rax / "rax", "--backend", "emulator"]
            command += ["--arch", "x86-64", "--memory", "128M", "--kernel", program.path]
            command += options
        else:
            command = [self.arguments.rax / "rax-user", *options, program.path, *program.arguments]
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
        """The answer of chernobog-trace, or its message when there is none.

        With the status 5, the answer is that a claim is wrong.
        """
        parts = [self.arguments.tool, command, path, "--format", "json", "--no-cache", *options]
        result = subprocess.run([str(part) for part in parts], capture_output=True, timeout=60)
        name = " ".join([command, *map(str, options)])
        message = result.stderr.decode()
        equal(result.returncode, status, "the status of %s\n%s" % (name, message))
        if status not in (0, 5):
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
    changes = [change["kind"] for change in entry if change["kind"] != "page"]
    require(changes == ["translation"], "a translation: %s" % entry)
    equal(number(entry[0]["root"]), MACHINE_BASE + 2 * PAGE, "the root of the new tables")
    # Recorders can also tell where the code is then, which is the same place.
    for page in entry[1:]:
        equal(page["physical_address"], page["address"], "the page of the code")
        equal(number(page["address"]), MACHINE_BASE, "the address of the page")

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
    inside = program.after(program.offsets["work"])
    for path in (memory, whole):
        counter = number(lab.events(path)[0]["address"]) + PAGE
        writes = lab.events(path, "--writes", "%#x" % counter)
        events = [row["event"] for row in writes]
        equal(events, find(program.steps, inside), "writes of the counter: " + path.name)
        values = [
            int(access["value"], 0) if isinstance(access["value"], str) else access["value"]
            for row in writes
            for access in row["accesses"]
            if access["kind"] == "write"
        ]
        equal(values, [1, 2, 3, 4, 5], "values of the counter: " + path.name)
    # The log of instructions has no memory, and neither has a recording without it.
    lean = lab.record(program, "--record-profile", "instructions")
    for path in (text, lean):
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


class Run:
    """What a program did, with the recording of it."""

    def __init__(self, lab, program):
        self.program = program
        self.path = lab.record(program)
        rows = lab.events(self.path)
        everything = range(len(program.steps))
        self.base = number(rows[0]["address"])
        check_events(program, rows, everything, self.base, "a run")
        check_coverage(lab, program, self.path, everything, self.base)
        self.counts = Counter(program.steps)

    def find(self, label, instruction=0):
        """The events of an instruction after a label."""
        return find(self.program.steps, self.program.body(label, instruction + 1)[-1])

    def taken(self, label, instruction):
        """How often a conditional jump was taken, and how often not."""
        after = self.program.after(self.program.body(label, instruction + 1)[-1])
        steps = self.program.steps
        passed = sum(steps[event + 1] == after for event in self.find(label, instruction))
        return len(self.find(label, instruction)) - passed, passed


def check_comparison(lab):
    """What two runs of a program knew at each point, and what differs between them."""
    first, second = runs = [Run(lab, program) for program in lab.reveals]
    for run in runs:
        check_letters(lab, run)
    # The same once more is another recording, in which nothing is different.
    again = Run(lab, first.program)
    everything = lab.ask("compare", first.path, again.path)
    for name, found in everything.items():
        if isinstance(found, dict) and "same" in found and name != "path":
            others = {change: count for change, count in found.items() if change != "same"}
            others = {change: count for change, count in others.items() if "outside" not in change}
            require(not any(others.values()), "the same run twice: %s %s" % (name, found))
    path = everything["path"]
    equal((path["same"], path["differences"]), (len(first.program.steps), 0), "the same path")
    equal(path["divergence"], None, "the place where the same run differs")

    def rows(table, *options):
        return lab.ask("compare", first.path, second.path, "--show", table, "--all", *options)[
            "rows"
        ]

    code = {number(row["offset"]) - PAGE: row for row in rows("code")}
    equal(set(code), set(second.counts), "compared code")
    for at, row in code.items():
        counts = first.counts[at], second.counts[at]
        equal((row["a_executions"], row["b_executions"]), counts, "executions at %#x" % at)
        change = "same" if counts[0] == counts[1] else "more" if counts[0] else "only-b"
        equal((row["change"], row["certain"]), (change, True), "the change at %#x" % at)
    branches = [
        (row["a_taken"], row["a_passed"], row["b_taken"], row["b_passed"])
        for row in rows("branches")
    ]
    wanted = [(*first.taken("again", at), *second.taken("again", at)) for at in (5, 7)]
    equal(branches, wanted, "branches")
    functions = {
        number(row["offset"]) - PAGE: (row["a_calls"], row["b_calls"]) for row in rows("functions")
    }
    wanted = {
        first.program.offsets[name]: (len(first.find(name)), len(second.find(name)))
        for name in ("reveal", "finish")
    }
    equal(functions, wanted, "calls of functions")
    values = next(row for row in rows("values") if row["place"] == "rsi")["values"]
    found = {number(row["value"]): (row["a_event"], row["b_event"]) for row in values}
    calls = [run.find("reveal") for run in runs]
    wanted = {at: (dict(enumerate(calls[0])).get(at), event) for at, event in enumerate(calls[1])}
    equal(found, wanted, "the values of an argument")
    texts = {row["text"]: row["change"] for row in rows("strings")}
    equal(texts, {text_of(first): "only-a", text_of(second): "only-b"}, "compared texts")

    # One run goes on with the loop when the other one leaves it. The end is the same again.
    steps = [run.program.steps for run in runs]
    same = next(at for at, (one, other) in enumerate(zip(*steps)) if one != other)
    end = len(first.program.body("leave", 3))
    wanted = [
        ("same", 0, 0, same, same),
        ("changed", same, same, len(steps[0]) - same - end, len(steps[1]) - same - end),
        ("same", len(steps[0]) - end, len(steps[1]) - end, end, end),
    ]
    names = ("kind", "a_event", "b_event", "a_count", "b_count")
    equal([tuple(row[name] for name in names) for row in rows("path")], wanted, "the path")
    return runs


def text_of(run):
    return REVEALED[: len(run.find("reveal"))]


def check_letters(lab, run):
    """Each invocation of a function writes one letter of a text."""
    entries, text = run.find("reveal"), run.base + TEXT
    calls = lab.ask(
        "calls", run.path, "--address", "%#x" % (run.base + run.program.offsets["reveal"])
    )
    found = [(row["first"], row["last"], row["end"], row["certain"]) for row in calls["rows"]]
    equal(found, [(at, at + 5, "returned", True) for at in entries], "invocations")

    def registers(event, moment):
        rows = lab.ask("registers", run.path, "--event", str(event))["rows"]
        return {row["register"]: row[moment] for row in rows}

    for turn, entry in enumerate(entries):
        known = registers(entry, "before")
        wanted = (text, turn, len(entries))
        found = tuple(number(known[name]) for name in ("rdi", "rsi", "rbx"))
        equal(found, wanted, "registers at the event %d" % entry)
        letter = registers(entry + 3, "after")["rax"]
        equal(number(letter), ord(REVEALED[turn]), "the letter %d" % turn)
        options = ("--event", str(entry), "--address", "%#x:%#x" % (text, text + len(REVEALED)))
        parts = lab.ask("memory", run.path, *options)["rows"]
        known = b"".join(bytes.fromhex(part["bytes"]) for part in parts if part["bytes"])
        equal(known.decode(), REVEALED[:turn], "the text at the event %d" % entry)
        missing = {part["missing"] for part in parts if not part["bytes"]}
        equal(missing, {"unseen"}, "what is behind the text at the event %d" % entry)
    invocations = [row["invocation"] for row in calls["rows"]]
    written = [(text_of(run), entries[-1] + 4)]
    for options, wanted in (((), written), (("--within", str(invocations[-1])), written)):
        rows = lab.ask("strings", run.path, *options)["rows"]
        equal([(row["text"], row["first"]) for row in rows], wanted, "texts %s" % (options,))
    for call in run.find("finish"):
        inside = lab.ask("calls", run.path, "--at", str(call))["rows"][0]["invocation"]
        equal(lab.ask("strings", run.path, "--within", str(inside))["rows"], [], "no texts")


def run_ida(lab, program, probe, setting, name, variables=None):
    """Runs a probe in IDA with a program. `variables` are more of the environment."""
    tests = Path(__file__).resolve().parent
    output = lab.place / ("ida-" + name)
    command = [sys.executable, "-B", tests / "run_ida_smoke.py"]
    command += ["--ida", lab.arguments.idat, "--plugin", lab.arguments.plugin]
    command += ["--output-dir", output, "--set", "CHERNOBOG_TRACE_PROBE=%s" % setting]
    for variable in (variables or {}).items():
        command += ["--set", "%s=%s" % variable]
    command += [program.path, tests / probe]
    result = subprocess.run([str(part) for part in command], capture_output=True, timeout=300)
    log = output / "ida.log"
    text = log.read_text(errors="replace") if log.exists() else result.stderr.decode()
    lines = [line for line in text.splitlines() if "[trace]" in line or "Error" in line]
    equal(result.returncode, 0, "\n".join(["IDA with " + program.path.name, *lines]))
    print("ida: " + lines[-1])


def check_ida(lab, recordings, runs):
    """The recordings fit the programs in IDA, which gives the same answers about them."""
    for program, recording in recordings:
        run_ida(lab, program, "ida_trace_probe.py", recording, program.path.stem)
    first, second = runs
    program, entries = second.program, second.find("reveal")
    places = {name: "@%#x" % (PAGE + at) for name, at in program.offsets.items()}
    compared = {"against": 2, "limit": 1000}
    questions = [
        ("list", [], {}),
        ("coverage", [2], {"limit": 1000}),
        ("registers", [2], {"event": entries[-1]}),
        ("calls", [2], {"at": entries[-1]}),
        ("strings", [2], {}),
        ("compare", [1], compared),
        *(("compare", [1], {"show": table, **compared}) for table in ("code", "branches", "path")),
        *(
            ("notes", [1], {"function": places[name], "mode": "differential", "against": 2})
            for name in ("start", "reveal", "finish")
        ),
    ]
    order, answers = lab.place / "questions.json", lab.place / "answers.json"
    files = [str(run.path) for run in runs]
    order.write_text(
        json.dumps({"recordings": files, "questions": questions, "answers": str(answers)})
    )
    run_ida(lab, program, "ida_trace_questions_probe.py", order, "questions")
    answers = json.loads(answers.read_text())
    listed, coverage, registers, calls, texts, summary, code, branches, path, *notes = answers
    states = [row["mapping"] for row in listed["rows"]]
    equal(states, ["verified", "verified"], "the program of the recordings")
    found = Counter({row["address"]: row["executions"] for row in coverage["rows"]})
    base = number(min(found, key=number)) - program.offsets["start"]
    equal({number(at) - base: count for at, count in found.items()}, second.counts, "coverage")
    known = {row["register"]: row["before"] for row in registers["rows"]}
    found = number(known["rsi"]), number(known["rbx"])
    equal(found, (len(entries) - 1, len(entries)), "registers in IDA")
    equal(calls["rows"][0]["first"], entries[-1], "the invocation in IDA")
    equal([row["text"] for row in texts["rows"]], [text_of(second)], "texts in IDA")

    # The tool gives the same rows, only without what the database knows about them.
    for table, answer in (("code", code), ("branches", branches), ("path", path)):
        wanted = lab.ask("compare", first.path, second.path, "--show", table)["rows"]
        found = [{name: row[name] for name in wanted[0]} for row in answer["rows"]]
        equal(found, wanted, "the table %s in IDA" % table)
    wanted = lab.ask("compare", first.path, second.path)
    place = summary["path"]["divergence"].pop("database_address")
    equal(number(place) - base, first.program.body("again", 6)[-1], "where both part, in IDA")
    # IDA counts the arguments that functions have, instead of the first four registers.
    for name in set(wanted) - {"values", "consensus"}:
        equal(summary[name], wanted[name], "the summary in IDA: " + name)
    check_notes(first, second, notes)


def check_notes(first, second, answers):
    """The notes of the three functions, whose texts do not depend on names."""
    runs = first, second
    calls = [len(run.find("reveal")) for run in runs]
    start, reveal, finish = (
        "\n".join(line["text"] for line in answer["lines"]) for answer in answers
    )
    numbers = "A 0–%d · B 0–%d" % tuple(count - 1 for count in calls)
    require("A %d calls · B %d calls" % tuple(calls) in start, "notes of calls:\n" + start)
    require(numbers in start, "notes of an argument:\n" + start)
    shares = [100 * run.taken("again", 5)[0] / count for run, count in zip(runs, calls)]
    require("A %.1f%% true · B %.1f%% true" % tuple(shares) in start, "the loop:\n" + start)
    always = "A 0% true · B 100% true", "A 100% true · B 0% true"
    require(any(text in start for text in always), "notes of a condition:\n" + start)
    require("only in B: 1 execution" in start, "a line of one side:\n" + start)
    entered = "A entered %d times · B %d times" % tuple(calls)
    require(entered in reveal and numbers in reveal, "notes of a function:\n" + reveal)
    require("only in B: entered 1 time" in finish, "a function of one side:\n" + finish)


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
        runs = check_comparison(lab)
        print("compare: PASS")
        if arguments.idat:
            check_ida(lab, ((lab.user, whole), (lab.machine, interval)), runs)
            print("ida: PASS")


if __name__ == "__main__":
    # Files of the guest do not depend on the settings of the user.
    os.umask(0o022)
    main()
