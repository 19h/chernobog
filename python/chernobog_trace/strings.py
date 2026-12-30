"""Texts that a recorded program used, for people. Nothing here needs IDA or a window."""

from .texts import count_text, number_text

ENCODINGS = {"utf-8": "UTF-8", "utf-16le": "UTF-16LE", "utf-16be": "UTF-16BE"}
# Whose texts are shown.
SCOPES = (
    ("all", "All code"),
    ("thread", "This thread"),
    ("function", "The function of the current event"),
    ("invocation", "This call of it"),
)
# What another recording has.
AGREEMENTS = {
    "same": "the same",
    "different": "a different text",
    "elsewhere": "at another place",
    "missing": "nothing like it",
    "unknown": "no memory recorded",
}
CHANGES = {
    "write": "Written over by event %s",
    "change": "Changed from outside before event %s",
    "gap": "Not known after event %s, where instructions were left out",
}
ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def shown_text(row):
    """A text in one line. A mark shows that the recording does not have its end."""
    text = "".join(
        ESCAPES.get(letter, letter if letter.isprintable() else "\\x%02x" % ord(letter))
        for letter in row["text"]
    )
    return text if row["complete"] and not row["cut"] else text + " …"


def end_text(row):
    """Why a text is marked, or nothing."""
    if row["cut"]:
        return "Only the first part of %s is shown" % count_text(row["size"], "byte")
    if row["complete"]:
        return ""
    if row["end"] == "other":
        return "Incomplete: something that is no text follows it"
    return "Incomplete: nothing in the recording used what follows it"


def use_text(row):
    """Who wrote a text, and whether somebody read it."""
    parts = []
    if row["written"]:
        parts.append("stored from outside" if row["outside"] else "written")
    if row["read"]:
        parts.append("read")
    return ", ".join(parts).capitalize() or "Used in parts"


def change_text(row):
    """What became of the memory. The row was asked for with `lifetime`."""
    if row["changed"] is None:
        return "Never changed in the recording"
    return CHANGES[row["changed_by"]] % number_text(row["changed"])


def agreement_text(others, names):
    """What other recordings have. `names` are those of the recordings by their numbers."""
    return "; ".join(
        "%s: %s" % (names.get(other["recording"], other["recording"]), AGREEMENTS[other["state"]])
        for other in others or ()
    )


def evidence_rows(answer):
    """Texts that a function used, like the strings that emulated runs of it have shown.

    `site` is an instruction of the function, or zero if the database does not have it.
    """
    rows = []
    for row in answer["rows"]:
        state = "" if row["complete"] and not row["cut"] else " / incomplete"
        rows.append(
            {
                "kind": "recorded-string",
                "value": shown_text(row),
                "run": "recording %s" % answer["recording"],
                "seed": "event %s" % number_text(row["event"]),
                "producer": "recorded: %s%s" % (use_text(row).lower(), state),
                "site": row["database_call"] or row["database_site"] or "0x0",
                "address": row["database_address"] or row["address"],
                "observation": row,
            }
        )
    return rows


def interval_text(row):
    first, last = number_text(row["first"]), number_text(row["last"])
    return first if first == last else "%s – %s" % (first, last)
