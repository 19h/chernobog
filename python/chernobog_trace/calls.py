"""Invocations of a recording: texts, options and graphs. Nothing here needs IDA or a window."""

from collections import deque

from .texts import count_text, file_name, number_text, sentence, value_text

# How an invocation began if that was no call.
BEGINNINGS = {
    "start": "The recording does not have its call",
    "system": "An instruction called the system",
    "handler": "It interrupted its caller",
}
ENDS = {
    "returned": "Returned",
    "left": "Never came back",
    "left-out": "Not recorded to its end",
    "ended": "Ended with its thread",
    "unfinished": "Still running at the end",
}


# ---- Texts ----


def place_text(row, name, locate, modules):
    """Where a call went or came from: a name of the database, a module, or an address.

    `name` is "address", "reached", "site" and so on, `locate` finds the name of an address
    of the database, and `modules` has the paths of modules by their numbers.
    """
    prefix = "" if name == "address" else name + "_"
    known = row.get("database_" + name)
    if known is not None:
        return locate(int(known, 16)) or known
    module = row[prefix + "module"]
    if module is None:
        space = row.get("space")
        text = row[name] or ""
        return text if space is None or not text else "%s in address space %d" % (text, space)
    path = modules.get(module)
    title = file_name(path) if path else "module %d" % module
    offset = row[prefix + "offset"]
    return title if offset is None else "%s+%s" % (title, offset)


def function_text(row, locate, modules):
    """What was called. Behind a stub, that is something else, too."""
    if row["emulated"] and row["emulated"]["name"]:
        return row["emulated"]["name"]
    text = place_text(row, "address", locate, modules)
    if row["reached"] is not None:
        text = "%s → %s" % (text, place_text(row, "reached", locate, modules))
    return text or "?"


def argument_text(argument, position):
    text = "?" if argument["text"] is None else argument["text"]
    return "%s = %s" % (argument["name"] or "argument %d" % position, text)


def arguments_text(row):
    """What it was given, as far as the database or the system tells what that is."""
    arguments = row.get("arguments")
    if arguments is not None:
        texts = [argument_text(argument, at + 1) for at, argument in enumerate(arguments)]
        return ", ".join(texts + (["…"] if row["variadic"] else []))
    if row["emulated"]:
        return ", ".join(value_text(value) for value in row["emulated"]["arguments"])
    return ""


def result_text(row):
    result = row.get("result")
    if result:
        return "?" if result["text"] is None else result["text"]
    if row["emulated"] and row["emulated"]["value"] is not None:
        return value_text(row["emulated"]["value"])
    return ""


def end_text(row):
    """How it ended. What is not certain has a question mark."""
    return ENDS.get(row["end"], row["end"]) + ("" if row["certain"] else "?")


def interval_text(row):
    if row["first"] is None:
        return ""
    first, last = number_text(row["first"]), number_text(row["last"])
    return first if first == last else "%s – %s" % (first, last)


def doubt_text(row):
    """Everything that is not as with other calls, or nothing."""
    texts = []
    if row["kind"] in BEGINNINGS:
        texts.append(BEGINNINGS[row["kind"]])
    if row["end"] != "returned":
        texts.append(ENDS.get(row["end"], row["end"]))
    if row["reason"]:
        texts.append("Its end is not certain: %s" % row["reason"].rstrip("."))
    if row["mixed"]:
        texts.append("Other threads of the system can have run in between")
    return " ".join(sentence(text) for text in texts)


def summary_text(row):
    """How long an invocation was, and what it did."""
    if row["first"] is None:
        return "No instruction of it was recorded"
    parts = [
        "Invocation %s" % number_text(row["invocation"]),
        "events %s" % interval_text(row),
        count_text(row["instructions"], "instruction"),
    ]
    if row["own"] != row["instructions"]:
        parts.append("%s without what it called" % number_text(row["own"]))
    parts.append(count_text(row["calls"], "call") if row["calls"] else "no calls")
    return " · ".join(parts)


# ---- The part of the recording that an invocation is ----


def scope_of(row):
    """The options that choose what ran in an invocation, or nothing if that was nothing.

    What it has called belongs to it.
    """
    if row["first"] is None or row["last"] is None:
        return None
    scope = {name: row[name] for name in ("lane", "context") if row[name] is not None}
    scope["events"] = "%d:%d" % (row["first"], row["last"] + 1)
    return scope


def find_scope(scope, rows):
    """The invocation among some that is just what a scope lets through, or nothing."""
    return next((row for row in rows if scope and scope_of(row) == scope), None)


# ---- Counts ----


def join_places(rows, title_of):
    """Joins counted calls with the same title: those of several processes, for example.

    Yields pairs of titles and rows. What the calls do not have in common is missing.
    """
    places = {}
    for row in rows:
        known = places.setdefault(title_of(row), row)
        if known is row:
            continue
        joined = {name: value if row[name] == value else None for name, value in known.items()}
        joined["count"] = known["count"] + row["count"]
        joined["indirect"] = known["indirect"] or row["indirect"]
        joined["first"] = min(known["first"], row["first"])
        joined["last"] = max(known["last"], row["last"])
        places[title_of(row)] = joined
    return places.items()


# ---- Graphs ----


class Edge:
    """All calls from one function to another one."""

    def __init__(self, row):
        self.caller = self.node(row, "caller")
        self.callee = self.node(row, "address")
        self.count = row["count"]
        self.sites = row["sites"]
        self.indirect = row["indirect"]
        self.first = row["first"]

    @staticmethod
    def node(row, name):
        """What stands for a function: its address in the database, or its module and offset."""
        prefix = "" if name == "address" else name + "_"
        known = row["database_" + name]
        if known is not None:
            return ("database", int(known, 16))
        module = row[prefix + "module"]
        if module is None:
            # Other address spaces can have something else there.
            return ("recording", None if row[name] is None else int(row[name], 16), row["space"])
        offset = row[prefix + "offset"]
        return ("module", module, None if offset is None else int(offset, 16))


class CallGraph:
    """The functions around one of them, with the most frequent calls between them."""

    def __init__(self, edges, center, most):
        """`most` is the number of functions that can be shown."""
        edges = sorted(edges, key=lambda edge: -edge.count)
        neighbors = {}
        for edge in edges:
            neighbors.setdefault(edge.caller, []).append(edge.callee)
            neighbors.setdefault(edge.callee, []).append(edge.caller)
        # In the order of their distance.
        self.nodes = [center]
        found = {center}
        waiting = deque([center])
        self.is_whole = True
        while waiting:
            for node in neighbors.get(waiting.popleft(), ()):
                if node in found:
                    continue
                if len(self.nodes) == most:
                    self.is_whole = False
                    break
                found.add(node)
                self.nodes.append(node)
                waiting.append(node)
        self.edges = [edge for edge in edges if edge.caller in found and edge.callee in found]

    def calls_of(self, node):
        """How often a function was called, by functions that are shown."""
        return sum(edge.count for edge in self.edges if edge.callee == node)
