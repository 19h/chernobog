"""Code that a recorded program made or changed, for people. Nothing here needs IDA or a window."""

from .calls import place_text
from .texts import count_text, number_text

# Whether rows are regions or instructions, and the options for it.
VIEWS = (
    ("regions", "Regions of new code"),
    ("instructions", "Instructions"),
    ("changed", "Instructions with several versions"),
)
OPTIONS = {"regions": {"regions": True}, "instructions": {}, "changed": {"changed": True}}
# What wrote the code if that was no instruction of the recording.
WRITERS = {
    None: "Nothing in the recording",
    "system": "Something outside of the program",
    "unknown": "Unknown",
    "no-page": "Unknown",
}


def writer_text(row, locate, modules):
    """What wrote the code before it ran."""
    if row["written_by"] == "instruction":
        return place_text(row, "site", locate, modules)
    return WRITERS[row["written_by"]]


def explain_writer(row, has_writes):
    """More about it in one sentence."""
    kind, event = row["written_by"], row["written"]
    if kind == "instruction":
        return "Event %s wrote it." % number_text(event)
    if kind == "system":
        return "It was written from outside before event %s." % number_text(event)
    if kind == "no-page":
        return "The recording does not tell where in the memory of the machine this code is."
    if kind == "unknown":
        if event is not None:
            text = "Event %s wrote something else, and then it was changed without a trace."
            return text % number_text(event)
        return (
            "The memory was new or shared, or another thread wrote there at the same time. "
            "The recording does not tell what wrote this."
        )
    if not has_writes:
        return "The recording has no writes to memory."
    return "The recording has no write to it before it ran."


def interval_text(row):
    first, last = number_text(row["first"]), number_text(row["last"])
    return first if first == last else "%s – %s" % (first, last)


def range_of(row):
    """The recorded addresses of a row as an option."""
    begin = int(row["address"], 16)
    size = row["size"] if "size" in row else len(row["bytes"]) // 2
    # An address after the last one of all cannot be written.
    return "%#x:%#x" % (begin, min(begin + size, 2**64 - 1))


def summary_text(answer, shown, what):
    """How much there is, and how much of it is listed. `what` is one row."""
    parts = [count_text(answer["count"], what)]
    if answer["instructions"] != answer["count"]:
        parts.append("with %s" % count_text(answer["instructions"], "instruction"))
    if shown < answer["count"]:
        parts.append("%s are listed" % number_text(shown))
    return " · ".join(parts)


def gaps_text(answer):
    """What the recording cannot tell about any code, or nothing."""
    lines = []
    if not answer["has_writes"]:
        lines.append(
            "The recording has no writes to memory. Only code with several versions is found."
        )
    elif not answer["has_changes"]:
        lines.append(
            "The recording does not have what the system wrote. Code from there can be missing."
        )
    if answer["unplaced"]:
        text = "It does not tell where %s in memory. What has no other version is not listed."
        count = count_text(answer["unplaced"], "instruction")
        lines.append(text % (count + (" is" if answer["unplaced"] == 1 else " are")))
    return "\n".join(lines)
