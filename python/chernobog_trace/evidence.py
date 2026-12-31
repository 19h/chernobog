"""What attached recordings have seen of a function, for the evidence workspace.

Each row is one observation. It keeps what tells where it comes from, and what the recording can
know at all. These rows stay apart from the evidence of emulated runs, and no analysis uses
them.
"""

import json
import time

from .question import TraceError, ask
from .texts import count_text, number_text

MOST_CLAIMS = 256
MOST_CHECKS = 1000
# Asking everything again may take this share of the time.
MOST_TIME = 0.05
STATE = ("recording", "key", "status", "file", "mapping", "program", "scope")
RESULTS = {
    "corroborated": "agrees",
    "disagreed": "disagrees",
    "incomplete": "does not decide it",
    "incomparable": "is about something else",
}


def recording_states():
    """What tells whether observations still belong to the recordings that are attached."""
    statuses = [ask("status", row["recording"]) for row in ask("list")["rows"]]
    return [{name: status[name] for name in STATE} for status in statuses]


# ---- Observations ----


def describe_source(status):
    """What all observations of a recording have in common."""
    details, program = status["details"], status["program"]
    return {
        "recording": {
            "number": status["recording"],
            "name": status["labels"]["name"],
            "identity": details["identity"],
            "format": details["format"],
            "file": status["file"],
            "limits": status["scope"],
        },
        "mapping": {name: program[name] for name in ("state", "match", "problem", "address")},
        "completeness": {
            "recording": details["complete"],
            "omitted_instructions": details["omitted"],
            "omissions": details["omissions"],
        },
        "captured": details["available"],
        "not_captured": details["unavailable"],
    }


def describe_module(modules, row):
    """The file that the code of an event came from, or nothing."""
    module = next((module for module in modules if module["module"] == row["module"]), None)
    if module is None:
        return None
    names = ("module", "path", "format", "identity", "digest", "base")
    return dict({name: module[name] for name in names}, offset=row["offset"])


def make_row(kind, text, result, source, modules, row, facts):
    """An observation with the names that the other tables of the workspace use, too."""
    observation = {"type": kind, "says": text, "result": result}
    for name in ("event", "lane", "process", "context", "window", "address", "database_address"):
        observation[name] = row[name]
    observation["module"] = describe_module(modules, row)
    observation.update(source)
    observation.update(facts)
    return {
        "kind": "recorded-observation",
        "value": text,
        "result": result,
        "run": "recording %s" % source["recording"]["number"],
        "seed": "event %s" % number_text(row["event"]),
        "site": row["database_address"] or "0x0",
        "address": row["address"] or "",
        "observation": observation,
    }


def execution_row(source, modules, first, count):
    text = "%s of the function ran" % count_text(count, "instruction")
    facts = {"instructions": count, "code": first["code"]}
    return make_row("execution", text, "observed", source, modules, first, facts)


CLAIM_FACTS = ("basis", "source", "detail", "standing", "observed", "expected", "inputs")
CLAIM_COUNTS = ("agreeing", "disagreeing", "unknown", "absent", "other_code", "limited")


def claim_rows(source, modules, rows):
    """What was seen where an analysis concludes something. Without an event, nothing was."""
    found = []
    for row in rows:
        if row["event"] is None:
            continue
        facts = {"claim": {name: row[name] for name in CLAIM_FACTS}}
        facts["executions"] = {name: row[name] for name in CLAIM_COUNTS}
        result = RESULTS[row["result"]]
        found.append(make_row(row["kind"], row["says"], result, source, modules, row, facts))
    return found


def load_recording(status, function, ranges):
    """The observations of one recording, and why something is missing."""
    number, source = status["recording"], describe_source(status)
    modules = ask("modules", number)["rows"]
    rows, problems = [], []
    first = ask("events", number, address=ranges, limit=1)["rows"]
    if first:
        count = ask("events", number, address=ranges, count=True)["count"]
        rows.append(execution_row(source, modules, first[0], count))
    else:
        problems.append("the function did not run")
    answer = ask("consistency", number, function="%#x" % function, limit=MOST_CLAIMS)
    rows += claim_rows(source, modules, answer["rows"])
    if answer["next"] is not None or not answer["claims_complete"]:
        problems.append("there are more conclusions than shown")
    return rows, problems


def load_observations(function, ranges):
    """What all attached recordings have seen of a function with these addresses.

    `states` belongs to recording_states(), and `problems` tells what is missing and why.
    """
    result = {"states": [], "rows": [], "problems": []}
    if not ranges:
        result["problems"].append("there is no function any more")
        return result
    try:
        result["states"] = recording_states()
        if not result["states"]:
            result["problems"].append("no recording is attached")
        for state in result["states"]:
            number = state["recording"]
            try:
                status = ask("status", number)
                if status["details"] is None:
                    raise TraceError("loading", status["failure"] or "it is not loaded yet")
                rows, problems = load_recording(status, function, ranges)
                result["rows"] += rows
            except TraceError as error:
                problems = [str(error)]
            result["problems"] += ["recording %s: %s" % (number, text) for text in problems]
    except TraceError as error:
        result["problems"].append(str(error))
    return result


# ---- The order of the solver ----


def load_checks(function):
    """What the solver has examined in a function, in its order, and why."""
    try:
        answer = ask("priority", function="%#x" % function, limit=MOST_CHECKS)
    except TraceError as error:
        return {"mode": "off", "rows": [], "problems": [str(error)]}
    facts = {name: value for name, value in answer.items() if name not in ("rows", "next")}
    rows = []
    for row in answer["rows"]:
        is_usual = row["recording"] is None
        rows.append(
            {
                "kind": "scheduled-check",
                "value": "%d. %s" % (row["order"] + 1, row["reason"]),
                "result": row["result"],
                "run": "" if is_usual else "recording %s" % row["recording"],
                "seed": "" if is_usual else "event %s" % number_text(row["event"]),
                "site": row["database_address"],
                "address": row["cause_address"] or "",
                "check": row,
                "schedule": facts,
            }
        )
    return {"mode": answer["mode"], "rows": rows, "problems": answer["omitted"]}


# ---- For the window ----


def row_key(row):
    """Equal for equal rows, also after Qt had them."""
    return json.dumps(row, sort_keys=True)


class Observed:
    """The rows of one function, and which of them are still what the answers would be."""

    def __init__(self, function, find_ranges, clock=time.monotonic):
        self.function, self.find_ranges, self.clock = function, find_ranges, clock
        self.is_asking = False
        self.load()

    def load(self):
        """Forgets the rows, and asks for new ones."""
        self.observations = load_observations(self.function, self.find_ranges())
        self.checks = load_checks(self.function)
        self.seen = {row_key(row) for row in self.observations["rows"]}
        self.examined = {row_key(row) for row in self.checks["rows"]}
        self.next_time = self.clock()

    def poll(self):
        """Finds out which rows are out of date. It can be called often."""
        # IDA can call timers while it waits for an answer.
        if self.is_asking:
            return
        self.is_asking = True
        try:
            self.examined = {row_key(row) for row in load_checks(self.function)["rows"]}
            self.check_observations()
        finally:
            self.is_asking = False

    def check_observations(self):
        try:
            states = recording_states()
        except TraceError:
            states = None
        start = self.clock()
        if states != self.observations["states"]:
            self.seen = set()
            self.next_time = start
        elif start >= self.next_time:
            # The code of the database or a conclusion can be different.
            rows = load_observations(self.function, self.find_ranges())["rows"]
            self.seen = {row_key(row) for row in rows}
            end = self.clock()
            self.next_time = end + (end - start) / MOST_TIME

    def is_current(self, row):
        rows = self.examined if row["kind"] == "scheduled-check" else self.seen
        return row_key(row) in rows

    def describe(self):
        """For a line about the state of the window."""
        rows, checks = self.observations["rows"], self.checks["rows"]
        texts = ["recorded observations %d" % len(rows)]
        texts.append("solver order %s, checks %d" % (self.checks["mode"], len(checks)))
        for at, (entries, problems) in enumerate(
            ((rows, self.observations["problems"]), (checks, self.checks["problems"]))
        ):
            old = sum(not self.is_current(row) for row in entries)
            if old:
                texts[at] += " (%d historical)" % old
            if problems:
                texts[at] += " (%s)" % "; ".join(problems)
        return " | ".join(texts)
