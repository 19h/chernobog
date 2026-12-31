"""Which values are wanted, and how they are shown. Nothing here needs IDA or a window."""

from .texts import count_text, number_text, value_text
from .units import bytes_of, float_text, number_of, signed

# How values can be shown.
FORMATS = (
    ("automatic", "Automatic"),
    ("hex", "Hexadecimal"),
    ("signed", "Signed"),
    ("unsigned", "Unsigned"),
    ("float", "Floating point"),
    ("character", "Characters"),
)
# The executions that count.
SCOPES = (
    ("all", "All executions"),
    ("thread", "Only this thread"),
    ("before", "Until the current event"),
    ("after", "From the current event on"),
    # `calls.scope_of` has the options for it.
    ("invocation", "Only this call of its function"),
)
STATES = {
    "unknown": "Not recorded",
    "absent": "Nothing: the instruction did not do it",
    "different": "Other code ran there",
}


class Source:
    """What has the values: places with an address and `of`, as the plugin knows them."""

    def __init__(self, title, places, look="automatic", variable=None):
        self.title = title
        self.places = places
        # How its values are shown unless somebody wants something else.
        self.look = look
        # The row of a variable, or nothing for a single instruction.
        self.variable = variable

    def options(self):
        return self.places[0] if len(self.places) == 1 else {"places": self.places}


def next_what(what, register):
    """What has the value when the cursor moves on: `what` until now, and a register under it.

    Whoever looks at destinations or at memory still wants these, and the moment stays.
    """
    if not register or what.startswith(("next", "read", "write")):
        return what
    _, mark, moment = what.partition(":")
    return register + mark + moment


def variable_look(variable):
    """How a variable is shown because of its type."""
    if variable["look"] == "number":
        return "signed" if variable["signed"] else "unsigned"
    return {"character": "character", "address": "hex", "floating": "float"}[variable["look"]]


def variable_source(variable):
    """All places where a variable gets a value that the recording can tell.

    They can be none. Throws no error then, because the reasons are in the variable.
    """
    places = [
        {"address": definition["address"], "of": definition["of"]}
        for definition in variable["definitions"]
        if definition["problem"] is None
    ]
    return Source(variable["name"], places, variable_look(variable), variable)


def filter_options(scope, event):
    """Options that choose executions, seen from an event."""
    if scope == "thread":
        names = ("lane", "context")
        return {name: event[name] for name in names if event[name] is not None}
    if scope == "before":
        return {"events": ":%d" % (event["event"] + 1)}
    if scope == "after":
        return {"events": "%d:" % event["event"]}
    return {}


def group_by_call(rows):
    """Observations of the same invocation together: pairs of its number and the rows.

    The invocation with the earliest one comes first. The number can be missing.
    """
    groups = {}
    for row in rows:
        groups.setdefault(row["invocation"], []).append(row)
    return list(groups.items())


def format_value(value, size, look):
    """A value of an answer, such as "0x61", in the wanted way."""
    if value is None:
        return "?"
    if look == "automatic" or size not in (1, 2, 4, 8):
        return value_text(value)
    number = number_of(bytes_of(value, size))
    if number is None:
        return value
    if look == "hex":
        return "%#x" % number
    if look == "signed":
        return str(signed(number, size))
    if look == "unsigned":
        return str(number)
    if look == "float":
        return float_text(number, size) if size > 1 else value_text(value)
    is_visible = 0x20 <= number < 0x7F
    return "'%c' (%d)" % (number, number) if is_visible else str(number)


def range_text(answer, look):
    """The lowest and the highest value, or nothing when they have no order."""
    if answer["lowest"] is None or look == "float":
        return ""
    end = "_signed" if look == "signed" else ""
    # One of 16 bytes has no sign.
    names = [
        name + end if answer[name + end] is not None else name for name in ("lowest", "highest")
    ]
    lowest, highest = (format_value(answer[name], answer["size"], look) for name in names)
    return "always %s" % lowest if lowest == highest else "from %s to %s" % (lowest, highest)


def summary_text(answer, look):
    """How often there was a value, and which ones."""
    total = sum(answer[name] for name in ("known", "unknown", "absent", "different"))
    if not total:
        return "This did not run."
    parts = ["Observed %s" % count_text(answer["known"], "time")]
    if answer["known"]:
        distinct = answer["distinct"]
        parts.append(
            "too many different values to list them"
            if distinct is None
            else count_text(distinct, "different value")
        )
        parts.append(range_text(answer, look))
    for name, text in (
        ("unknown", "not recorded %s"),
        ("absent", "nothing to observe %s"),
        ("different", "%s with other code than in the database"),
    ):
        if answer[name]:
            parts.append(text % count_text(answer[name], "time"))
    return " · ".join(part for part in parts if part)


def missing_text(answer):
    """What is not in the list of values."""
    if answer["next"] is None or answer["distinct"] is None:
        return ""
    return "%s less frequent values are not listed." % number_text(
        answer["distinct"] - len(answer["rows"])
    )
