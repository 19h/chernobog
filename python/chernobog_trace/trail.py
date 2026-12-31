"""Which execution of the code under a cursor belongs to the event that windows show.

An instruction can run many times. Somebody who reads a function wants to stay in the same call
of it, and in the same iteration of its loops. Nothing here needs IDA or a window.
"""


class Stop:
    """An event that windows showed, with its instruction and the start of the function."""

    __slots__ = ("row", "address", "function")

    def __init__(self, row, address, function):
        self.row = row
        # They are nothing for code that is not in the database, or in no function.
        self.address = address
        self.function = function


class Trail:
    """The events that a cursor has led to: the last one of each function on the way.

    Somebody who looks into a called function and comes back is at the same event again.
    """

    MOST = 100

    def __init__(self, row, address, function):
        self.stops = [Stop(row, address, function)]

    def find(self, load, address, function):
        """The row of the execution of an instruction that fits best, or nothing.

        `load` answers the question "events". In a function that is on the way, the same call of
        it is meant. Usually code above the instruction of its last event ran before it there, and
        code below ran after it. Everywhere else, the nearest execution fits best.
        """
        at = self.position(function)
        is_known = at is not None
        here = self.stops[at] if is_known else self.stops[-1]
        if is_known and here.address == address:
            row = here.row
        else:
            row = self.search(load, address, here, is_known)
        if row is None:
            return None
        if is_known:
            # The functions that were looked at from there are left.
            del self.stops[at:]
        self.stops.append(Stop(row, address, function))
        del self.stops[: -self.MOST]
        return row

    def position(self, function):
        """The position of the last event in a function, or nothing."""
        if function is None:
            return None
        found = [at for at, stop in enumerate(self.stops) if stop.function == function]
        return found[-1] if found else None

    @staticmethod
    def search(load, address, here, is_inside):
        event = here.row["event"]
        names = ("lane", "context")
        thread = {name: here.row[name] for name in names if here.row[name] is not None}
        sides = [{"from": event}, {"before": event}]
        if is_inside and address < here.address:
            sides.reverse()
        # Another thread is better than nothing.
        for options in (thread, {}) if thread else ({},):
            found = []
            for side in sides:
                rows = load(address=address, limit=1, **side, **options)["rows"]
                if is_inside and rows and is_same_call(load, here, rows[0], options):
                    return rows[0]
                found += rows
            if is_inside and found:
                return found[0]
            if found:
                return min(found, key=lambda row: abs(row["event"] - event))
        return None


def is_same_call(load, here, row, options):
    """Whether the function did not begin again between a stop and an event in it.

    That is not exact when it calls itself, but it needs no list of all calls.
    """
    first, last = sorted((here.row["event"], row["event"]))
    rows = load(address=here.function, limit=1, **{"from": first + 1}, **options)["rows"]
    return not rows or rows[0]["event"] > last
