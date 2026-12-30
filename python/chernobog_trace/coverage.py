"""Which coverage is shown, and how it looks. Nothing here needs IDA or a window."""

import math

from .texts import count_text, number_text

# Whose executions count.
SOURCES = (
    ("active", "The active recording"),
    ("interval", "A part of the active recording"),
    ("context", "One process, thread or CPU of it"),
    ("any", "Any of the checked recordings"),
    ("every", "Each of the checked recordings"),
    ("only", "Only the checked recordings"),
)
# Those that need checked recordings.
SEVERAL = ("any", "every", "only")
COLORS = (
    ("observed", "Whether it ran"),
    ("frequency", "How often it ran"),
    ("first", "When it ran first"),
)
USABLE = ("verified", "manual")


def read_event(text):
    """The number of an event that somebody has typed, or nothing."""
    digits = text.replace(",", "").strip()
    if not digits:
        return None
    if not (digits.isascii() and digits.isdigit()):
        raise ValueError('"%s" is not the number of an event' % text.strip())
    return int(digits)


class Choice:
    """The executions that the user wants to see."""

    def __init__(self):
        self.source = "active"
        # An interval of events as text, and options for a window.
        self.first = ""
        self.end = ""
        self.window = {}
        # Options for a process, a thread or a CPU.
        self.context = {}
        # Numbers of recordings that are checked, and of the others.
        self.checked = []
        self.others = []

    def is_single(self):
        """Whether the executions are those of one recording, so that they have an order."""
        return self.source not in SEVERAL or len(self.checked) == 1

    def question(self):
        """The recording and the options for "coverage".

        Throws ValueError with what the user still has to do.
        """
        if self.source == "interval":
            options = dict(self.window)
            first, end = read_event(self.first), read_event(self.end)
            if first is not None and end is not None and first >= end:
                raise ValueError("the end is not after the first event")
            if first is not None or end is not None:
                numbers = ("" if number is None else number for number in (first, end))
                options["events"] = "%s:%s" % tuple(numbers)
            if not options:
                raise ValueError("choose a window, or the first or the last event")
            return 0, options
        if self.source == "context":
            if not self.context:
                raise ValueError("choose a process, a thread or a CPU")
            return 0, dict(self.context)
        if self.source in SEVERAL:
            return self.question_about_several()
        return 0, {}

    def question_about_several(self):
        if not self.checked:
            raise ValueError("check at least one recording")
        options = {}
        if self.source == "only":
            if not self.others:
                raise ValueError("leave the recordings unchecked that must not have the code")
            options["without"] = list(self.others)
        if len(self.checked) == 1:
            return self.checked[0], options
        if self.source == "every":
            options["shared"] = True
        return 0, dict(options, recordings=list(self.checked))


# ---- Functions ----


def share(row):
    return row["covered"] / row["size"] if row["size"] else 0


def percent_text(part):
    """All and nothing are only what is really all and nothing."""
    if part <= 0:
        return "0 %"
    if part >= 1:
        return "100 %"
    return "%.1f %%" % (max(1, math.floor(part * 1000)) / 10)


class Column:
    """How a row of functions has something. Without a number, it comes last."""

    def __init__(self, title, key, text=None, tip=""):
        self.title = title
        self.key = key
        self.text = text or (lambda row: number_text(key(row)))
        self.tip = tip


def make_columns(name_of):
    """`name_of` tells the name of the function in a row."""
    return (
        Column("Function", name_of, name_of),
        Column("Address", lambda row: int(row["address"], 16), lambda row: row["address"]),
        Column(
            "Covered",
            share,
            lambda row: percent_text(share(row)),
            "How much of its bytes ran",
        ),
        Column("Bytes", lambda row: row["covered"], tip="Bytes of instructions that ran"),
        Column("Size", lambda row: row["size"]),
        Column("Entered", lambda row: row["entries"], tip="How often its first instruction ran"),
        Column("Executions", lambda row: row["executions"], tip="Of all its instructions"),
        Column(
            "Completed",
            lambda row: row["retired"],
            tip="Executions that did not fault or stop halfway",
        ),
        Column("First event", lambda row: row.get("first"), tip="When it ran first"),
        Column(
            "Other code",
            lambda row: row["different"],
            tip="Addresses where something else ran than the database shows",
        ),
    )


def sort_rows(rows, column, is_descending):
    known = [row for row in rows if column.key(row) is not None]
    unknown = [row for row in rows if column.key(row) is None]
    known.sort(key=column.key, reverse=is_descending)
    return known + unknown


def summary(counts, functions, observed):
    """One line about the counts of "coverage" and the number of functions that ran."""
    executions = count_text(counts["executions"], "time")
    text = "%s ran %s, in %s of %s" % (
        count_text(counts["addresses"], "instruction"),
        executions,
        number_text(observed),
        count_text(functions, "function"),
    )
    if counts["retired"] is not None and counts["retired"] != counts["executions"]:
        failed = counts["executions"] - counts["retired"]
        text += " · %s not completed" % number_text(failed)
    code = counts.get("code") or {}
    if code.get("different"):
        text += " · %s where the database has other code" % number_text(code["different"])
    if code.get("unknown"):
        text += " · %s that cannot be compared" % number_text(code["unknown"])
    return text


# ---- Colors ----


def parse_color(text):
    return tuple(int(text[at : at + 2], 16) for at in (1, 3, 5))


def blend(color, background, opacity):
    """What can be seen when a color lies over another one."""
    parts = zip(parse_color(color), parse_color(background))
    return "#%02x%02x%02x" % tuple(
        int(below + (above - below) * opacity / 100 + 0.5) for above, below in parts
    )


def legend(answer):
    """What the scale is about, and texts with their colors for the answer of "overlay"."""
    look, meaning = answer["look"], answer["meaning"]
    entries = []
    if look["colors"] == "observed":
        title = ""
        entries.append(("Ran", meaning["observed"]))
        if look["unobserved"]:
            entries.append(("Not observed", meaning["unobserved"]))
    else:
        title = "Executions" if look["colors"] == "frequency" else "First event"
        entries += [(number_text(row["value"]), row["color"]) for row in answer["scale"] or ()]
    coverage = answer["coverage"]
    if coverage and coverage["retired"] is not None:
        entries.append(("Never completed", meaning["attempted"]))
    entries.append(("Other code ran", meaning["different"]))
    return title, entries
