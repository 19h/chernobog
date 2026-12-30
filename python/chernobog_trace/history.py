"""Lists of what happened to something, around one event. Nothing here needs IDA or a window."""

from .texts import value_text

USES = {
    "read": "Read",
    "write": "Written",
    "change": "Changed from outside",
    "gap": "Instructions were left out",
}
# What the recording has to have for a use.
NEEDS = {"read": "reads", "write": "writes"}


class Around:
    """The rows of an answer up to an event, and those behind it.

    `ask` gets options that choose a part of the list. `events` is the number of events in
    the recording.
    """

    def __init__(self, ask, event, events, limit):
        before = ask(before=event + 1, limit=limit)
        self.earlier = before["rows"]
        self.has_earlier = before["next"] is not None
        # The last event also has what happened behind it.
        after = {"rows": [], "next": None}
        if event + 1 < events:
            after = ask(limit=limit, **{"from": event + 1})
        self.later = after["rows"]
        self.has_later = after["next"] is not None

    def rows(self):
        return self.earlier + self.later


def possible_uses(available, only_changes=False):
    """The kinds of uses that a recording can tell."""
    return [
        kind
        for kind in USES
        if NEEDS.get(kind, "") in ("", *available) and not (only_changes and kind == "read")
    ]


def stored_value(data):
    """Bytes of an answer as one number if there are not too many."""
    if data is None:
        return "?"
    if len(data) > 16:
        return " ".join(data[at : at + 2] for at in range(0, len(data), 2))
    return value_text("0x" + bytes.fromhex(data)[::-1].hex())
