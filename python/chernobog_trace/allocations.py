"""Memory from malloc and similar functions as text. Nothing here needs IDA or a window."""

from .calls import place_text
from .texts import count_text, number_text

NO_FUNCTION = "The database names no function such as malloc that the recording has"
NOTHING_KNOWN = "Not from a call of %s that the recording has"
ENDS = {
    "released": "released by %s",
    "resized": "given another size by %s",
    "replaced": "over when something else was allocated here",
}


def list_functions(answer):
    """The names of the functions that were called, the most frequent one first."""
    functions = sorted(answer["functions"], key=lambda function: -function["calls"])
    names = list(dict.fromkeys(function["name"] for function in functions))
    return ", ".join(names[:4]) + (", …" if len(names) > 4 else "")


def owner_text(answer, locate, modules):
    """To what an address belonged, for an answer about one address."""
    if not answer["rows"]:
        names = list_functions(answer)
        return NOTHING_KNOWN % names if names else NO_FUNCTION
    row = answer["rows"][0]
    size = "of unknown size" if row["size"] is None else "of %s" % count_text(row["size"], "byte")
    parts = ["%s %s%s" % ("Block" if row["there"] else "Earlier block", size, offset_text(row))]
    if row["function"] is None:
        parts.append("the recording does not have its allocation")
    else:
        text = "%s in %s at event %s"
        site = place_text(row, "site", locate, modules)
        parts.append(text % (row["function"], site, number_text(row["call"])))
    if row["inherited"]:
        parts.append("the process has it from the one that it was forked from")
    if row["until"] is None:
        parts.append("never released in the recording")
    else:
        text = ENDS[row["state"]]
        if row["end_function"] is not None:
            text = text % row["end_function"]
            text += " in %s" % place_text(row, "end_site", locate, modules)
        parts.append("%s at event %s" % (text, number_text(row["until"])))
    return " · ".join(parts)


def offset_text(row):
    return " at its start" if not row["offset"] else " at offset %#x" % row["offset"]
