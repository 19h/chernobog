"""Differences between recordings: questions and texts. Nothing here needs IDA or a window."""

from .texts import count_text, file_name, number_text, sentence, value_text

SIDES = ("a", "b")
# Parts of a recording that a side can be, with what they need.
PARTS = (
    ("", "everything", ""),
    ("events", "only the events", "A:B; one of them can be left out"),
    ("window", "only the window", "Number of the window"),
    ("context", "only the thread", "Number of the thread or CPU"),
    ("call", "only the invocation", "Number of the invocation"),
)
OVERVIEW = "summary"
# Tables of the plugin with their titles, and what a row of the overview counts.
TABLES = (
    (OVERVIEW, "Overview", ""),
    ("code", "Code", "Instructions that ran"),
    ("branches", "Branches", "Conditional jumps that both ran"),
    ("calls", "Calls", "Calls of one place by one instruction"),
    ("functions", "Functions", "Called functions"),
    ("values", "Values", "Arguments and results"),
    ("memory", "Memory", "Memory of the program and its libraries"),
    ("strings", "Strings", "Texts that instructions used"),
    ("path", "Path", "Places where the order of the instructions differs"),
    ("consensus", "Agreement", "What all recordings tell alike"),
    ("images", "Images", "Files with code"),
)
# Those that can be asked about some addresses only.
WITH_PLACES = ("code", "branches", "calls", "functions", "values", "memory", "consensus")
COLUMNS = {
    OVERVIEW: ("What", "Different", "Only A", "Only B", "B more", "B less", "Other", "Same"),
    "code": ("Code", "Instructions", "Change", "Runs in A", "Runs in B"),
    "branches": ("Jump", "Change", "Taken in A", "Taken in B"),
    "calls": ("Caller", "Called", "Change", "Calls in A", "Calls in B"),
    "functions": (
        "Function",
        "Change",
        "Calls in A",
        "Calls in B",
        "Instructions in A",
        "Instructions in B",
    ),
    "values": ("Function", "Value of", "Change", "In A", "In B"),
    "memory": ("Memory", "Bytes", "Change", "In A", "In B"),
    "strings": ("Text", "Change", "In A", "In B"),
    "path": ("What", "After", "Event in A", "Instructions", "Event in B", "Instructions"),
    "consensus": ("Place", "What", "Agreement", "Agree", "Tell nothing", "Values"),
    "images": ("Image", "In A", "In B", "The same because of", "Path"),
}
# Columns with numbers, which are aligned to the right.
NUMBERS = {
    OVERVIEW: range(1, 8),
    "code": (1, 3, 4),
    "branches": (2, 3),
    "calls": (3, 4),
    "functions": range(2, 6),
    "memory": (1,),
    "strings": (2, 3),
    "path": range(2, 6),
    "consensus": (3, 4),
}
CHANGES = {
    "same": "Same",
    "varies": "Within the range of A",
    "more": "B more",
    "less": "B less",
    "only-a": "Only A",
    "only-b": "Only B",
    "other": "Different",
    "shares": "Same, other shares",
}
STANDINGS = {
    "unknown": "Nothing is known",
    "observed": "Only one tells it",
    "consensus": "All agree",
    "variable": "They differ",
}
MATCHES = {"digest": "Digest", "identity": "Build ID", "name": "File name"}
# Of values that a cell lists.
MOST_VALUES = 4


# ---- Questions ----


def usable(rows):
    """Those of the recordings that can be asked about."""
    return [row for row in rows if row["status"] in ("ready", "partial")]


def default_sides(rows, active):
    """The recordings to compare when nobody has chosen any: the active one and the next one.

    The second one is nothing when there is no other.
    """
    others = [row["recording"] for row in usable(rows) if row["recording"] != active]
    return active, others[0] if others else None


def choices(rows):
    """Texts and options of what a side can be: a recording, or all with the same tag.

    `rows` are those of the answer about all recordings.
    """
    entries = [(row["name"], {"recording": row["recording"]}) for row in usable(rows)]
    tags = {}
    for row in usable(rows):
        for tag in row["tags"]:
            tags.setdefault(tag, []).append(row["recording"])
    if tags:
        # A line between them.
        entries.append(("", None))
    for tag, numbers in tags.items():
        text = "%s (%s)" % (tag, count_text(len(numbers), "recording"))
        entries.append((text, {"tag": tag}))
    return entries


def recordings_of(choice, rows):
    """The numbers of the recordings that a choice stands for."""
    if "recording" in choice:
        return [choice["recording"]]
    return [row["recording"] for row in usable(rows) if choice.get("tag") in row["tags"]]


def part_options(side, kind, text):
    """Options for a part of a side. Throws ValueError when the text does not fit."""
    if not kind:
        return {}
    text = text.strip()
    if not text:
        wanted = next(entry[1] for entry in PARTS if entry[0] == kind)
        raise ValueError("choose %s of %s" % (wanted.replace("only ", ""), side.upper()))
    if kind != "events":
        try:
            text = int(text.replace(",", ""), 0)
        except ValueError:
            raise ValueError("%s is not a number" % text) from None
    return {"%s_%s" % (side, kind): text}


def make_question(sides, parts):
    """The recording and the options of a comparison.

    `sides` has the numbers of the recordings of both, and `parts` the options for their
    parts.
    """
    options = {"against": sides[1]}
    if len(sides[0]) > 1:
        options["with"] = sides[0][1:]
    for part in parts:
        options.update(part)
    return sides[0][0], options


# ---- Places and values ----


def place_text(row, prefix, locate):
    """Where something is: a name of the database, a place in another image, or an address."""
    known = row.get("database_target" if prefix else "database_address")
    if known is not None:
        return locate(int(known, 16)) or known
    offset, name = row[prefix + "offset"], row[prefix + "name"]
    if offset is None or row[prefix + "image"] is None:
        return offset or ""
    return "%s+%s" % (name or "image %d" % row[prefix + "image"], offset)


def short_value(value):
    """A number as elsewhere, or a place in an image as it is."""
    return value_text(value) if value.startswith("0x") else value


def one_value_text(entry, locate):
    """A value as people read its type, when the database knows that."""
    if entry.get("text") is not None:
        return entry["text"]
    known = entry.get("database_address")
    if known is not None:
        return locate(int(known, 16)) or known
    return short_value(entry["value"])


def values_text(row, side, locate):
    """The different values that something had, such as "{0, 1}"."""
    if row[side + "_different"] is None:
        lowest, highest = row[side + "_lowest"], row[side + "_highest"]
        if lowest is None:
            return "many"
        return "many, %s – %s" % (value_text(lowest), value_text(highest))
    found = [entry for entry in row["values"] if entry[side]]
    # In the order of how often they occurred.
    found.sort(key=lambda entry: -entry[side])
    texts = [one_value_text(entry, locate) for entry in found[:MOST_VALUES]]
    if len(found) > MOST_VALUES:
        texts.append("…")
    if row[side + "_unknown"]:
        texts.append("%s unknown" % number_text(row[side + "_unknown"]))
    return "{%s}" % ", ".join(texts) if texts else ""


def parameter_text(row):
    """Which argument it is, or that it is the result."""
    if row["what"] == "result":
        return "result"
    if row["what"] != "argument":
        return {"branch": "Taken", "target": "Destinations"}[row["what"]]
    name = row.get("parameter")
    return name or "argument %d (%s)" % (row["number"], row["place"])


# ---- Rows ----


def change_text(row):
    """What B has against A. What is not certain has a question mark."""
    return CHANGES.get(row["change"], row["change"]) + ("" if row["certain"] else "?")


def times_text(row, side, name):
    """How often something happened: a number, or the range of the recordings of a group."""
    prefix = side + "_"
    if prefix + "parts" not in row:
        return number_text(row[prefix + name])
    if not row[prefix + "parts"]:
        return "0"
    least, most = number_text(row[prefix + "least"]), number_text(row[prefix + "most"])
    return least if least == most else "%s – %s" % (least, most)


def percentage(part, whole):
    return "%.1f%%" % (100 * part / whole) if whole else ""


def branch_text(row, side):
    taken, passed = row[side + "_taken"], row[side + "_passed"]
    return "%s of %s" % (percentage(taken, taken + passed), number_text(taken + passed))


def call_text(row, side):
    """How often a place was called, and its part of the calls of an instruction."""
    text, share = times_text(row, side, "calls"), row[side + "_share"]
    # Without other destinations, this says nothing.
    if share in (None, 0) or share >= 1:
        return text
    return "%s, %.1f%%" % (text, 100 * share)


def path_kind(row):
    """What happened where two executions part."""
    if row["kind"] == "added":
        return "Only in A" if row["a_count"] else "Only in B"
    if row["kind"] == "unpaired":
        return "Thread only in %s" % ("A" if row["a_context"] is not None else "B")
    return {
        "same": "Same",
        "changed": "Different",
        "unmatched": "Nothing corresponds",
        "interrupted": "Interrupted",
    }.get(row["kind"], row["kind"])


def yes_text(is_there):
    return "Yes" if is_there else "No"


def match_text(row):
    """Why the copies of an image are the same file."""
    if not (row["a"] and row["b"]):
        return ""
    if row["match"] is None and row["program"]:
        return "This database"
    return MATCHES.get(row["match"], row["match"] or "")


def one_line(text):
    """A text in one line, whatever it has."""
    return "".join(
        character if character.isprintable() else ascii(character)[1:-1] for character in text
    )


def row_texts(table, row, locate):
    """The cells of a row. `locate` finds the name of an address of the database."""
    if table == "images":
        path = row["path"] or ""
        return (
            row["name"] or file_name(path) or "Program",
            yes_text(row["a"]),
            yes_text(row["b"]),
            match_text(row),
            path,
        )
    if table == "path":
        return (
            path_kind(row),
            place_text(row, "", locate),
            number_text(row["a_event"]),
            number_text(row["a_count"]),
            number_text(row["b_event"]),
            number_text(row["b_count"]),
        )
    if table == "strings":
        text = one_line(row["text"])
        return (text, change_text(row), *(times_text(row, side, "texts") for side in SIDES))
    place = place_text(row, "", locate)
    if table == "consensus":
        values = row["values"]
        return (
            place,
            parameter_text(row),
            STANDINGS[row["standing"]],
            "%d of %d" % (row["agreeing"], row["applicable"]),
            number_text(row["missing"]),
            "many" if values is None else ", ".join(map(short_value, values)),
        )
    if table == "code":
        cells = (place, number_text(row["instructions"]))
        counts = [times_text(row, side, "executions") for side in SIDES]
    elif table == "branches":
        cells, counts = (place,), [branch_text(row, side) for side in SIDES]
    elif table == "calls":
        cells = (place, place_text(row, "target_", locate))
        counts = [call_text(row, side) for side in SIDES]
    elif table == "functions":
        cells, counts = (place,), [times_text(row, side, "calls") for side in SIDES]
        counts += [number_text(row[side + "_instructions"]) for side in SIDES]
    else:
        what = parameter_text(row) if table == "values" else number_text(row["size"])
        cells, counts = (place, what), [values_text(row, side, locate) for side in SIDES]
    return (*cells, change_text(row), *counts)


def value_rows(table, row, locate):
    """Cells and entries for the values of a row, which are below it."""
    if table not in ("values", "memory"):
        return []
    rows = []
    for entry in row["values"]:
        counts = ["many" if entry[side] is None else number_text(entry[side]) for side in SIDES]
        rows.append((("", one_value_text(entry, locate), "", *counts), entry))
    return rows


def explain(table, row):
    """More about a row in some sentences."""
    lines = []
    if table in ("values", "memory", "code", "branches", "calls", "functions", "strings"):
        if row["change"] == "varies":
            lines.append("Each recording of B is within the range of those of A, or the other way.")
        if not row["certain"]:
            lines.append(
                "The recordings do not prove this difference: one of them ended early, "
                "left something out or does not tell a value."
            )
    if table == "values" and row.get("type"):
        lines.append("Its type is %s." % row["type"])
    if table == "calls" and row["indirect"]:
        lines.append("The program computes what it calls here.")
    if table == "consensus":
        lines.append(
            "%s of %s that tell something agree."
            % (number_text(row["agreeing"]), count_text(row["applicable"], "recording"))
        )
        lines.append("That is no proof: another execution can differ.")
    if table == "path" and row["kind"] == "unmatched":
        lines.append("Nothing tells which instructions correspond to each other here.")
    return " ".join(lines)


# ---- The whole ----


def side_text(side, facts):
    """How large a side is."""
    parts = facts["parts"]
    text = "%s: %s" % (side.upper(), count_text(facts["instructions"], "instruction"))
    if parts > 1:
        text += " in %s" % count_text(parts, "recording")
    return text if facts["complete"] else text + " (not everything that ran)"


def overview_rows(summary):
    """The name of each table, its cells and why it has none."""
    rows = []
    for name, _title, what in TABLES[1:-1]:
        counts = summary[name]
        if "unavailable" in counts:
            rows.append((name, (what,), sentence(counts["unavailable"].rstrip("."))))
            continue
        if name == "path":
            different = counts["differences"] + counts["unpaired_a"] + counts["unpaired_b"]
            cells = (different, counts["unpaired_a"], counts["unpaired_b"])
        elif name == "consensus":
            cells = (counts["variable"],) + (None,) * 5 + (counts["consensus"],)
        else:
            names = ("only_a", "only_b", "more", "less", "other")
            found = [counts[change] for change in names]
            found[-1] += counts.get("shares", 0)
            cells = (sum(found), *found, counts["same"] + counts["varies"])
        rows.append((name, (what, *(number_text(cell) for cell in cells)), ""))
    return rows


def divergence_text(summary, locate):
    """Where both executions part for the first time, or that they do not."""
    path = summary["path"]
    if "unavailable" in path:
        return ""
    divergence = path["divergence"]
    if divergence is None:
        both = "Both sides ran the same instructions in the same order"
        return "%s." % both if path["pairs"] else "No thread of A corresponds to one of B."
    place = place_text(divergence, "", locate)
    events = [
        "event %s of %s" % (number_text(divergence[side + "_event"]), side.upper())
        for side in SIDES
        if divergence[side + "_event"] is not None
    ]
    after = "after %s" % place if place else "at the beginning"
    return "They part for the first time %s: %s." % (after, ", ".join(events))


def count_summary(answer, shown):
    """How many rows there are, and how many of them are listed."""
    count = answer.get("count", shown)
    text = count_text(count, "row")
    return text if shown >= count else "%s · %s are listed" % (text, number_text(shown))
