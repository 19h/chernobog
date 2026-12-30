"""Texts for what recordings tell. Nothing here needs IDA or a window."""

# ---- Numbers and names ----


def size_text(size):
    for unit in ("bytes", "KiB", "MiB"):
        if size < 1024:
            return "%d %s" % (size, unit) if unit == "bytes" else "%.1f %s" % (size, unit)
        size /= 1024
    return "%.1f GiB" % size


def number_text(number):
    return "" if number is None else f"{number:,}"


def count_text(count, what):
    return "%s %s%s" % (number_text(count), what, "" if count == 1 else "s")


def value_text(value):
    """A value of the recording: decimal when it is small. Digits can be unknown."""
    if value is None:
        return "?"
    if "?" in value:
        return value
    number = int(value, 16)
    return str(number) if number < 1000 else hex(number)


def sentence(text):
    """A message of the plugin as a sentence."""
    return "%s%s." % (text[:1].upper(), text[1:])


def context_name(mode, context):
    if context is None:
        return "Unknown"
    return "%s %d" % ("CPU" if mode == "system" else "Thread", context)


def space_name(row):
    """An address space of a machine is not a process of its operating system."""
    if row["space"] is None:
        return "Whole recording"
    if row["process"] is not None:
        return "Process %d" % row["process"]
    return "Address space %d" % row["space"]


def file_name(path):
    """The last part of a path, which can come from another system."""
    return path.replace("\\", "/").rstrip("/").rpartition("/")[2] or path


# ---- What happened ----

# Types of events for the filter, as the plugin knows them and for people.
INSTRUCTION_TYPES = (
    ("call", "Calls"),
    ("indirect-call", "Indirect calls"),
    ("return", "Returns"),
    ("jump", "Jumps"),
    ("indirect-jump", "Indirect jumps"),
    ("conditional-jump", "Conditional jumps"),
    ("system", "Instructions that call the system"),
)
OUTCOME_TYPES = (
    ("faulted", "Faulted"),
    ("partial", "Completed only in part"),
    ("emulated", "Done by the recorder's system"),
    ("rewound", "Undone"),
)
HAPPENING_TYPES = (
    ("system-call", "System calls"),
    ("system-return", "Returns of system calls"),
    ("exception", "Exceptions, interrupts and signals"),
    ("resumed", "Ends of exceptions"),
    ("switch", "Switches to another thread or CPU"),
    ("process", "Switches to another process"),
    ("translation", "Switches of the address space"),
    ("privilege", "Changes of the privilege"),
    ("thread-started", "Starts of threads"),
    ("thread-ended", "Ends of threads"),
    ("process-ended", "Ends of processes"),
    ("cpu-started", "Starts of CPUs"),
    ("cpu-stopped", "Stops of CPUs"),
    ("cpu-reset", "Resets of CPUs"),
    ("cpu-saved", "Snapshots of CPUs"),
    ("loaded", "Loaded modules"),
    ("unloaded", "Unloaded modules"),
    ("mapped", "Mapped memory"),
    ("unmapped", "Unmapped memory"),
    ("protected", "Changed protections"),
    ("registers", "Registers changed from outside"),
    ("memory", "Memory changed from outside"),
    ("stored", "Physical memory changed from outside"),
    ("page", "New places of pages in physical memory"),
    ("contents", "Recorded contents of memory"),
    ("system-registers", "Recorded system registers"),
    ("window", "Starts of recording windows"),
    ("gap", "Missing instructions"),
)
EVENT_TYPES = INSTRUCTION_TYPES + OUTCOME_TYPES + HAPPENING_TYPES

OUTCOMES = {
    "faulted": "Faulted",
    "partial": "Completed only in part",
    "emulated": "Done by the recorder's system",
    "rewound": "Undone",
}
PRIVILEGES = {
    "x86-64": {0: "ring 0", 1: "ring 1", 2: "ring 2", 3: "ring 3"},
    "aarch64": {0: "EL0", 1: "EL1", 2: "EL2", 3: "EL3"},
    "aarch32": {
        0x10: "User mode",
        0x11: "FIQ mode",
        0x12: "IRQ mode",
        0x13: "Supervisor mode",
        0x16: "Monitor mode",
        0x17: "Abort mode",
        0x1A: "Hyp mode",
        0x1B: "Undefined mode",
        0x1F: "System mode",
    },
    "cortex-m": {0: "unprivileged thread", 1: "privileged thread", 2: "handler"},
    "riscv64": {0: "user", 1: "supervisor", 3: "machine"},
    "hexagon": {0: "user", 1: "guest", 2: "monitor"},
}


def privilege_name(architecture, level):
    names = PRIVILEGES.get(architecture, {})
    return names.get(level, "level %d" % level)


def list_registers(registers):
    return ", ".join("%s = %s" % (name, value_text(value)) for name, value in registers.items())


def call_name(happening):
    if happening["name"]:
        return happening["name"]
    number = happening["number"]
    return "System call" if number is None else "System call %d" % number


def exception_text(happening):
    name = happening["name"] or str(happening["number"])
    kind = {"signal": "Signal", "interrupt": "Interrupt"}.get(happening["cause"], "Exception")
    text = "%s %s" % (kind, name)
    if happening["address"] is not None:
        text += " for address %s" % happening["address"]
    if int(happening["detail"], 16):
        text += ", detail %s" % happening["detail"]
    return "%s, at %s" % (text, happening["source"])


def ending_text(happening):
    if happening.get("end") is None:
        return "ended"
    if happening["end"] == "killed":
        return "was killed by signal %d" % happening["status"]
    return "ended with status %d" % happening["status"]


def range_text(happening):
    return "%s, %s bytes" % (happening["address"], happening["size"])


def happening_text(happening, mode, architecture):
    """One line about something that happened between two instructions."""
    kind = happening["kind"]
    if kind == "gap":
        count = happening["instructions"]
        if count is None:
            return "Instructions are missing here"
        verb = "was" if count == 1 else "were"
        return "%s %s not recorded" % (count_text(count, "instruction"), verb)
    if kind == "window":
        return "Recording window %d starts" % happening["window"]
    if kind == "registers":
        return "Changed from outside: %s" % list_registers(happening["registers"])
    if kind == "memory":
        known = "" if happening["known"] else ", unknown contents"
        return "Memory changed from outside: %s%s" % (range_text(happening), known)
    if kind == "stored":
        known = "" if happening["known"] else ", unknown contents"
        place = "%s, %s bytes" % (happening["physical_address"], happening["size"])
        return "Physical memory changed from outside: %s%s" % (place, known)
    if kind == "contents":
        address = happening.get("address") or happening["physical_address"]
        what = "Memory" if "address" in happening else "Physical memory"
        return "%s was recorded: %s, %s bytes" % (what, address, happening["size"])
    if kind == "system-registers":
        name = context_name(mode, happening["context"])
        return "System registers of %s: %s" % (name, list_registers(happening["registers"]))
    if kind == "page":
        if happening["physical_address"] is None:
            return "Page %s is not mapped any more" % happening["address"]
        what = "a device" if happening["device"] else "physical memory"
        place = (happening["address"], what, happening["physical_address"])
        return "Page %s is %s at %s" % place
    if kind == "process":
        return "Process %d goes on" % happening["process"]
    if kind == "translation":
        if not happening["translation"]:
            return "Address translation is off"
        return "Address space with the translation tables at %s" % happening["root"]
    if kind == "privilege":
        return "Privilege: %s" % privilege_name(architecture, happening["privilege"])
    if kind in ("loaded", "unloaded"):
        text = "%s %s" % (kind.capitalize(), happening["path"] or "a module without a name")
        return text if happening["base"] is None else "%s at %s" % (text, happening["base"])
    if kind in ("mapped", "unmapped", "protected"):
        text = "%s memory: %s" % (kind.capitalize(), range_text(happening))
        if "access" in happening:
            text += ", %s" % happening["access"]
        return "%s, %s" % (text, happening["name"]) if happening.get("name") else text
    if kind == "system-call":
        arguments = ", ".join(value_text(value) for value in happening["arguments"])
        return "%s(%s)" % (call_name(happening), arguments)
    if kind == "system-return":
        verb = "failed with" if happening["failed"] else "returned"
        return "%s %s %s" % (call_name(happening), verb, value_text(happening["value"]))
    if kind == "exception":
        return exception_text(happening)
    if kind == "process-ended":
        return "Process %d %s" % (happening["process"], ending_text(happening))
    name = context_name(mode, happening.get("context"))
    if happening.get("context") is None:
        name = "An unknown CPU" if mode == "system" else "An unknown thread"
    if kind == "switch":
        return "%s goes on" % name
    if kind == "resumed":
        return "%s goes on after an exception" % name
    if kind == "thread-ended":
        return "%s %s" % (name, ending_text(happening))
    texts = {
        "thread-started": "%s starts",
        "cpu-started": "%s starts",
        "cpu-stopped": "%s stops",
        "cpu-reset": "%s is reset",
        "cpu-saved": "The state of %s was saved",
    }
    # A later version of the plugin can know more.
    return texts.get(kind, kind.capitalize() + ": %s") % name


def access_text(access):
    size = access["size"]
    if access["kind"] == "write":
        return "[%s] = %s" % (access["address"], value_text(access["value"]))
    if access["value"] is None:
        return "reads %s at %s" % (count_text(size, "byte"), access["address"])
    return "[%s] is %s" % (access["address"], value_text(access["value"]))


def observation_text(event, target_name=None):
    """What an instruction did. `target_name` tells where it went, if that is of interest."""
    texts = []
    if event["outcome"] not in (None, "retired"):
        texts.append(OUTCOMES.get(event["outcome"], event["outcome"]))
    if event["taken"] is not None:
        texts.append("Taken" if event["taken"] else "Not taken")
    if target_name:
        texts.append("to %s" % target_name)
    if event["registers"]:
        texts.append(list_registers(event["registers"]))
    texts += [access_text(access) for access in event["accesses"] or ()]
    return ", ".join(texts)


# ---- Rows of answers ----


def join_windows(rows):
    """One row for each window, which can have a part in every process."""
    windows = {}
    for row in rows:
        window = windows.setdefault(row["window"], dict(row, lanes=0))
        window["lanes"] += 1
        if window["lanes"] > 1:
            window["instructions"] += row["instructions"]
            window["first"] = min(window["first"], row["first"])
            window["last"] = max(window["last"], row["last"])
    return [windows[number] for number in sorted(windows, key=lambda n: (n is None, n))]
