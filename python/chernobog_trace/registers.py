"""The registers at an event, ready for a table. Nothing here needs IDA or a window."""

from .texts import value_text
from .units import KINDS, bytes_of, units_text

# How the parts of vectors can be shown. The first one is for none.
LANES = [(None, "As a whole")] + [
    ((kind, size), "%s, %d bits" % (title, 8 * size))
    for kind, title, sizes in KINDS
    if kind in ("hex", "signed", "unsigned", "float")
    for size in sizes
]


class Line:
    """A register or something in it."""

    __slots__ = ("name", "title", "before", "after", "tip")

    def __init__(self, name, title, before, after, tip=""):
        self.name = name
        self.title = title
        # Texts of values. A value that is not known has question marks.
        self.before = before
        self.after = after
        self.tip = tip

    def is_changed(self):
        """Whether the value is another one now, as far as the recording tells."""
        return self.before != self.after


class Entry(Line):
    """A register with its parts."""

    __slots__ = ("kind", "is_set", "parts", "places")

    def __init__(self, row, lanes):
        usual = row["usual"]
        title = "%s (%s)" % (usual, row["register"]) if usual else row["register"]
        super().__init__(row["register"], title, *(shown(row[side]) for side in SIDES))
        # "scalar", "flags" or "vector".
        self.kind = row["class"]
        # Whether the instruction has set it, even if to the same value.
        self.is_set = row["set"]
        self.parts = [
            Line(part["register"], part["register"], *(shown(part[side]) for side in SIDES))
            for part in row["parts"]
        ]
        self.parts += [field_line(field) for field in row["fields"]]
        if lanes and self.kind == "vector":
            self.parts.append(lanes_line(row, *lanes))
        # Where it points to in the database, before and after.
        self.places = [
            None if row[name] is None else int(row[name], 16)
            for name in ("database_before", "database_after")
        ]
        self.tip = "The instruction has set it" if self.is_set else ""

    def names(self):
        return [self.name, self.title] + [part.name for part in self.parts]


SIDES = ("before", "after")


def shown(value):
    return "?" if value is None else value


def field_line(field):
    values = (value_text(None if field[side] is None else hex(field[side])) for side in SIDES)
    return Line(field["name"], field["name"], *values, field["meaning"].capitalize())


def size_of(row):
    """The bytes of a vector, whose digits are always all there."""
    known = row["before"] or row["after"]
    return (len(known) - 2 + 1) // 2 if known else 0


def lanes_line(row, kind, size):
    title = dict((lanes, text) for lanes, text in LANES)[(kind, size)]
    width = size_of(row)
    texts = (units_text(bytes_of(row[side], width), kind, size) or "?" for side in SIDES)
    return Line("", title, *texts, "The lowest part first")


def entries_of(answer, lanes=None):
    """The registers of an answer, which was asked for their parts."""
    return [Entry(row, lanes) for row in answer["rows"]]


def is_wanted(entry, text, only_set, has_vectors):
    """Whether a register shall be shown."""
    if only_set and not entry.is_set:
        return False
    text = text.strip().lower()
    if text:
        return any(text in name.lower() for name in entry.names())
    return has_vectors or entry.kind != "vector"


def values_by_name(answer, side):
    """The values of all registers and their parts "before" or "after" the event.

    Those that are not known are None.
    """
    values = {}
    for row in answer["rows"]:
        named = [(row["register"], row[side]), (row["usual"], row[side])]
        named += [(part["register"], part[side]) for part in row["parts"]]
        for name, value in named:
            if name:
                values[name] = None if value is None or "?" in value else int(value, 16)
    return values
