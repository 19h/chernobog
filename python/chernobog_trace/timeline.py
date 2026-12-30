"""The rows of a timeline, which are loaded only where somebody looks.

A recording can have many millions of events, and a filter can let through any of them.
Nothing here needs IDA or a window.
"""

from bisect import bisect_left

# Options that say where instructions are.
PLACES = ("address", "recorded_address", "program", "module", "space")


class Row:
    """An instruction, or something that happened directly before or after it."""

    __slots__ = ("key", "event", "happening")

    def __init__(self, event, part=0, happening=None):
        # Rows are in the order of these: the number of the event, and a position that is
        # negative before the instruction and positive after it.
        self.key = (event["event"], part)
        # The row of the answer that has the instruction.
        self.event = event
        self.happening = happening


def name_returns(happenings):
    """Only the calls of the system have its names, but most return at once."""
    names = {}
    for happening in happenings:
        if happening["kind"] == "system-call":
            names[happening["context"], happening["number"]] = happening["name"]
        elif happening["kind"] == "system-return":
            call = (happening["context"], happening["number"])
            happening.setdefault("name", names.get(call))


def rows_of(event):
    name_returns(event["before"] + event["after"])
    count = len(event["before"])
    rows = [Row(event, at - count, happening) for at, happening in enumerate(event["before"])]
    rows.append(Row(event))
    rows += [Row(event, at + 1, happening) for at, happening in enumerate(event["after"])]
    return rows


class Timeline:
    """A continuous part of the events that a filter lets through.

    It grows at the end where rows are needed, and then loses some at the other end.
    Rows are named by their keys, because their positions change with that.
    """

    PAGE = 200
    # The most rows that are kept, unless a single event has more, and how many of the
    # old ones stay when others come.
    MOST = 4000
    NEAR = 1000

    def __init__(self, ask, options):
        """`ask` answers the question "events", and `options` are the filter."""
        self.ask = ask
        self.options = dict(options)
        self.rows = []
        self.keys = []
        # Where the rows go on, or nothing when these are the first or the last ones.
        self.before = None
        self.after = None

    # ---- Loading ----

    def open(self, event):
        """Loads what is around an event."""
        after = self.ask(**self.options, **{"from": event, "limit": self.PAGE})
        before = self.ask(**self.options, before=event, limit=self.PAGE)
        self.before, self.after = before["next"], after["next"]
        self.rows = [row for entry in before["rows"] + after["rows"] for row in rows_of(entry)]
        self.keys = [row.key for row in self.rows]

    def extend(self, is_forward):
        """Loads more rows at one end. False when there are none."""
        edge = self.after if is_forward else self.before
        if edge is None:
            return False
        position = {"from" if is_forward else "before": edge}
        answer = self.ask(**self.options, **position, limit=self.PAGE)
        rows = [row for entry in answer["rows"] for row in rows_of(entry)]
        count = len(self.rows)
        self.rows = self.rows + rows if is_forward else rows + self.rows
        self.keys = [row.key for row in self.rows]
        # Only whole events can go.
        if is_forward:
            self.after = answer["next"]
            cut = min(len(self.rows) - self.MOST, count - self.NEAR)
            if cut > 0:
                self.before = self.keys[cut][0]
                self.keep(self.start_of(self.before), None)
        else:
            self.before = answer["next"]
            cut = max(self.MOST, len(rows) + self.NEAR)
            if cut < len(self.rows):
                self.after = self.keys[cut][0]
                self.keep(0, self.start_of(self.after))
        return bool(rows)

    def keep(self, begin, end):
        self.rows, self.keys = self.rows[begin:end], self.keys[begin:end]

    # ---- Rows ----

    def start_of(self, event):
        """The position of the first row of an event, or of the next one."""
        return bisect_left(self.keys, (event, float("-inf")))

    def position(self, key):
        """The position of a row, or of the next one, or of the last one."""
        return min(bisect_left(self.keys, key), max(len(self.keys) - 1, 0))

    def row(self, key):
        """The row with this key, if it is loaded."""
        at = bisect_left(self.keys, key)
        return self.rows[at] if at < len(self.keys) and self.keys[at] == key else None

    def has(self, event):
        """Whether what is around an event is loaded, even when the filter hides it."""
        if not self.rows:
            return False
        is_after = self.before is None or event >= self.keys[0][0]
        return is_after and (self.after is None or event < self.after)

    def shifted(self, key, count):
        """The key of the row `count` rows further, or of the first or last one there is."""
        at = self.position(key) + count
        while at < 0 and self.extend(False):
            at = self.position(key) + count
        while at >= len(self.keys) and self.extend(True):
            at = self.position(key) + count
        return self.keys[min(max(at, 0), len(self.keys) - 1)]

    def part(self, key, count):
        """`count` rows from this one on, or fewer when there are no more."""
        while len(self.rows) - self.position(key) < count and self.extend(True):
            pass
        at = self.position(key)
        return self.rows[at : at + count]

    # ---- Navigation ----

    def find(self, wanted, event, is_forward, unwanted=()):
        """The nearest event after or before this one that also is what is wanted.

        `unwanted` are options of the filter that do not count.
        """
        options = {name: value for name, value in self.options.items() if name not in unwanted}
        options.update(wanted)
        options["from" if is_forward else "before"] = event + 1 if is_forward else event
        rows = self.ask(**options, limit=1)["rows"]
        return rows[0]["event"] if rows else None

    def find_occurrence(self, event, start, is_forward):
        """Another execution of the instruction of `event`, seen from event number `start`."""
        if event["database_address"] is not None:
            wanted = {"address": event["database_address"]}
        else:
            wanted = {"recorded_address": event["address"]}
            if event["space"] is not None:
                wanted["space"] = event["space"]
        return self.find(wanted, start, is_forward, PLACES)

    def find_call(self, start, is_forward):
        return self.find({"type": "call"}, start, is_forward, ("type",))

    def find_change(self, what, event, is_forward):
        """Where a register of the same thread or the same memory is changed.

        `what` is the name of a register or an address.
        """
        if what[0].isdigit():
            wanted = {"writes": what}
            place = ("space",)
        else:
            wanted = {"changes": what}
            place = ("lane", "context")
        wanted.update((name, event[name]) for name in place if event[name] is not None)
        return self.find(wanted, event["event"], is_forward, PLACES + ("type",))

    def find_other_end(self, event):
        """The answer about the return of a call, or about the call of a return."""
        option = "call_of" if event["flow"] == "return" else "return_of"
        return self.ask(**{option: event["event"]})
