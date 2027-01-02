"""What a view of a function says, in words. Nothing here needs IDA or a window.

The plugin makes the lines of the text and their labels. Its answers are described in
docs/reference/idc/symbolic.md.
"""

from .texts import count_text, number_text

INDENT = "    "
# Labels, in the order of a summary, and what each one means.
LABELS = (
    ("recorded", "At least one recording shows it"),
    ("proved", "No recording shows it, but there is an input with which the function comes there"),
    ("unknown", "Nobody knows whether the function comes there"),
    ("impossible", "The function never comes there"),
)
# Colors of the background for them.
TINTS = {
    "recorded": "#2e9d4f",
    "proved": "#3f7fbf",
    "unknown": "#e08a00",
    "impossible": "#808080",
}
# How much of it is in the background of the label and of the line, and how much of the color
# for a selection is in that of a selected line.
LABEL_TINT, LINE_TINT, SELECTED_TINT = 0.35, 0.12, 0.3
# Kinds of tokens, for light and for dark backgrounds. The others have the color of text.
COLORS = {
    "keyword": ("#0033b3", "#8ab4f8"),
    "type": ("#6a3389", "#c792ea"),
    "number": ("#0d4f1e", "#a5d6a7"),
    "name": ("#733a00", "#ffcb6b"),
    "field": ("#124a75", "#80cbc4"),
    "label": ("#990019", "#f28b82"),
    "comment": ("#444d56", "#9fabb7"),
}
REASONS = {
    "limit": "the search for an input took too long",
    "no path": "the search found no way to it, but this is not a proof",
    "undecided": "it depends on something that nobody can choose, such as an undefined flag",
}
VARIABLES = {
    "parameter": "comes from the caller",
    "merged": "gets its value on several ways",
    "rounds": "counts the rounds of a loop before this one",
    "held": "has the value of an expression",
    "result": "has the result of a call or of an instruction",
    "frame": "is a place in the frame of the function",
}
DETAILS = {
    "quick": "only a quick look",
    "partial": "not complete, because the time was over",
    "complete": "complete",
}
# How far labels are, while there can be better ones.
STAGES = {
    None: "Reading the recordings…",
    "counted": "Following recorded calls…",
    "followed": "Looking for inputs for what was not recorded…",
}


def line_text(line):
    return INDENT * line["indent"] + "".join(token[1] for token in line["tokens"])


def shorten(text, most=80):
    """A text for a menu, which also must not take `&` for a shortcut."""
    text = text if len(text) <= most else text[: most - 1].rstrip() + "…"
    return text.replace("&", "&&")


def label_text(label):
    """A label for a narrow column, such as "3×"."""
    if not label:
        return ""
    if label["label"] != "recorded":
        return label["label"]
    return ("%s×" if label["exact"] else "≥ %s×") % number_text(label["count"])


def explain_label(label, name_recording):
    """A label as sentences. `name_recording` makes a text of the number of a recording."""
    if not label:
        return ""
    kind = label["label"]
    if kind == "recorded":
        return "Recorded %s%s, first at event %s of %s." % (
            "" if label["exact"] else "at least ",
            count_text(label["count"], "time"),
            number_text(label["event"]),
            name_recording(label["recording"]),
        )
    if label.get("uncertain"):
        return "A recording can have it, but does not tell."
    if kind == "proved":
        text = "Not recorded, but there is an input with which the function comes here."
        if label.get("needs_results"):
            text += (
                " Called functions have to return certain values for that."
                " Nobody knows whether they can."
            )
        return text
    if kind == "unknown":
        reason = REASONS.get(label.get("reason"))
        text = "Nobody knows whether the function comes here"
        return "%s: %s." % (text, reason) if reason else text + "."
    return "The function never comes here."


def explain_variable(answer):
    """What a variable of the text is, from the answer about it."""
    size = answer["type"].strip()
    name = "%s (%s)" % (answer["variable"], size) if size else answer["variable"]
    text = "%s %s." % (name, VARIABLES[answer["kind"]])
    uses = [
        "%s in %s" % (what, count_text(len(answer[what]), "line"))
        for what in ("set", "used")
        if answer[what]
    ]
    if uses:
        rest = " and ".join(uses)
        text += " %s%s." % (rest[:1].upper(), rest[1:])
    return text


def variable_places(answer, line=None):
    """Where recordings can have the values of a variable, for the window that shows them.

    With the number of a line, only those of the values that this line sets.
    """
    return [
        {"address": source["address"], "of": source["of"]}
        for source in answer["sources"]
        if source["of"] and (line is None or line in source["lines"])
    ]


def progress_text(status):
    """What the work on a view is about, or an empty text when it has an end."""
    if status["working"]:
        if status["version"] == 0:
            return "Working on the function…"
        return "This is a quick look. The full text is not ready yet…"
    labels = status["labels"]
    return STAGES.get(labels["stage"], "") if labels and labels["working"] else ""


def problem_text(status):
    """Why a view or its labels are not what they should be, or an empty text."""
    problems = [status.get("problem"), (status["labels"] or {}).get("problem")]
    if status["cancelled"] and status["version"] == 0:
        problems.append("the work was cancelled before there was a text")
    return " ".join("%s%s." % (text[:1].upper(), text[1:].rstrip(".")) for text in problems if text)


def summary_text(status, evidence):
    """The view and its labels in one line. `evidence` is missing without labels."""
    parts = [status["name"]]
    if status["detail"]:
        parts.append(DETAILS[status["detail"]])
    if evidence and "ways" in evidence:
        recordings = [each for each in evidence["recordings"] if each.get("calls")]
        if recordings:
            calls = count_text(sum(each["calls"] for each in recordings), "recorded call")
            if len(recordings) > 1:
                calls += " in %s" % count_text(len(recordings), "recording")
            parts.append(calls)
        ways = evidence["ways"]
        counts = ["%s %s" % (number_text(ways[name]), name) for name, _ in LABELS if ways[name]]
        if counts:
            parts.append("ways: " + ", ".join(counts))
    return " · ".join(parts)


def contradiction_texts(evidence, name_recording):
    """Where recordings say something else than the view, as pairs of a text and an event.

    An event is the number of a recording and the number of the event, or nothing.
    """
    found = []
    for each in (evidence or {}).get("recordings", ()):
        number = each["recording"]
        name = name_recording(number)
        for problem in each.get("problems", ()):
            text = "%s has another result than this text: %s is %s, and not %s." % (
                name,
                problem["place"],
                problem["recorded"],
                problem["calculated"],
            )
            found.append((text, (number, problem["event"])))
        for step in each.get("refuted_steps", ()):
            text = "%s goes from %s to %s, which is impossible in this text." % (
                name,
                step["from"],
                step["to"],
            )
            found.append((text, (number, step["event"])))
        for assumption in each.get("refuted_assumptions", ()):
            text = "%s refutes an assumption: it is not so that %s." % (name, assumption["text"])
            found.append((text, (number, assumption["event"])))
        if each.get("problem"):
            found.append(("%s was not used completely: %s." % (name, each["problem"]), None))
    return found


def omission_texts(answer):
    """Why recordings are not used for labels, from the answer to the wish for them."""
    return [
        "%s%s." % (text[:1].upper(), text[1:])
        for text in answer["omitted"]
        # That is no problem. The labels tell what is possible.
        if text != "no recording is attached"
    ]


def compared_text(evidence):
    """How much of the recordings was compared with the view, or an empty text."""
    recordings = [each for each in (evidence or {}).get("recordings", ()) if each.get("followed")]
    if not recordings:
        return ""
    total = {
        name: sum(each[name] for each in recordings)
        for name in ("calls", "followed", "complete", "equal")
    }
    text = "%s of %s followed, %s to the end: %s equal." % (
        number_text(total["followed"]),
        count_text(total["calls"], "call"),
        number_text(total["complete"]),
        count_text(total["equal"], "value"),
    )
    skipped = {}
    for each in recordings:
        for entry in each.get("not_compared", ()):
            skipped[entry["reason"]] = skipped.get(entry["reason"], 0) + entry["count"]
    if skipped:
        reasons = sorted(skipped, key=lambda reason: (-skipped[reason], reason))
        shown = ", ".join(reasons[:3]) + (" and others" if len(reasons) > 3 else "")
        text += " %s could not be compared, because of %s." % (
            count_text(sum(skipped.values()), "value"),
            shown,
        )
    return text
