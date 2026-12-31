#!/usr/bin/env python3
"""Which execution belongs to an instruction that a cursor is on, without IDA."""

import random
import sys
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
# The package imports them, but nothing here asks the plugin.
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

from chernobog_trace.trail import Trail  # noqa: E402

# Functions by the hundreds of their addresses.
MAIN, HELPER, OTHER = 0x100, 0x200, 0x300


def function_of(address):
    return address & ~0xFF


class Recording:
    """Answers the question "events" for addresses in the order in which they ran."""

    def __init__(self, addresses, contexts=None):
        contexts = contexts or [7] * len(addresses)
        self.rows = [
            {"event": number, "at": address, "lane": 0, "context": context}
            for number, (address, context) in enumerate(zip(addresses, contexts))
        ]
        self.questions = 0

    def load(self, address, limit, **options):
        self.questions += 1
        first = options.pop("from", 0)
        end = options.pop("before", None)
        rows = [
            row
            for row in self.rows
            if row["at"] == address
            and all(row[name] == value for name, value in options.items())
            and row["event"] >= first
            and (end is None or row["event"] < end)
        ]
        # The last ones before an event are wanted, not the first ones of all.
        return {"rows": rows[:limit] if end is None else rows[-limit:]}

    def trail(self, event):
        address = self.rows[event]["at"]
        return Trail(self.rows[event], address, function_of(address))

    def find(self, trail, address):
        row = trail.find(self.load, address, function_of(address))
        return row and row["event"]


class TrailTests(unittest.TestCase):
    def test_same_function(self):
        # Two calls of the same function.
        body = [0x100, 0x104, 0x108, 0x10C]
        recording = Recording(body * 2)
        trail = recording.trail(5)
        # What is above ran before, and what is below ran after.
        self.assertEqual(recording.find(trail, 0x100), 4)
        self.assertEqual(recording.find(trail, 0x10C), 7)
        self.assertEqual(recording.find(trail, 0x104), 5)
        trail = recording.trail(1)
        self.assertEqual(recording.find(trail, 0x108), 2)
        self.assertEqual(recording.find(trail, 0x100), 0)

    def test_same_instruction(self):
        """A click on what is shown already changes nothing and asks nothing."""
        recording = Recording([0x100, 0x104] * 4)
        trail = recording.trail(4)
        self.assertEqual(recording.find(trail, 0x100), 4)
        self.assertEqual(recording.questions, 0)

    def test_loop(self):
        # A loop of three instructions that runs five times.
        recording = Recording([0x100] + [0x104, 0x108, 0x10C] * 5 + [0x110])
        trail = recording.trail(8)
        self.assertEqual(recording.find(trail, 0x10C), 9)
        self.assertEqual(recording.find(trail, 0x104), 7)
        self.assertEqual(recording.find(trail, 0x108), 8)
        # Outside of the loop there is only one.
        self.assertEqual(recording.find(trail, 0x110), 16)
        self.assertEqual(recording.find(trail, 0x10C), 15)

    def test_other_side(self):
        """Code can run in another order than it is written."""
        recording = Recording([0x108, 0x100, 0x104])
        self.assertEqual(recording.find(recording.trail(1), 0x108), 0)
        self.assertEqual(recording.find(recording.trail(0), 0x100), 1)

    def test_same_call(self):
        """The same call counts for more than the order of the code."""
        recording = Recording([0x100, 0x108, 0x104, 0x10C] * 3)
        # In this call, what is above ran later, and what is below ran before.
        self.assertEqual(recording.find(recording.trail(5), 0x104), 6)
        self.assertEqual(recording.find(recording.trail(6), 0x108), 5)
        # The first instruction belongs to the call that begins with it.
        self.assertEqual(recording.find(recording.trail(4), 0x10C), 7)
        self.assertEqual(recording.find(recording.trail(7), 0x100), 4)

    def test_not_in_this_call(self):
        """Something that only other calls ran is shown there, on the side of its code."""
        recording = Recording([0x100, 0x104, 0x108, 0x100, 0x108, 0x100, 0x104, 0x108])
        self.assertEqual(recording.find(recording.trail(4), 0x104), 1)
        self.assertEqual(recording.find(recording.trail(3), 0x104), 6)

    def test_call_and_return(self):
        call = [0x100, 0x104, 0x200, 0x204, 0x108]
        recording = Recording(call * 3)
        trail = recording.trail(6)
        # The call that belongs to this instruction, and back to the same event.
        self.assertEqual(recording.find(trail, 0x200), 7)
        self.assertEqual(recording.find(trail, 0x204), 8)
        self.assertEqual(recording.find(trail, 0x104), 6)
        self.assertEqual([stop.function for stop in trail.stops], [MAIN])
        self.assertEqual(recording.find(trail, 0x108), 9)

    def test_deep_calls(self):
        recording = Recording([0x100, 0x200, 0x300, 0x204, 0x104] * 2)
        trail = recording.trail(5)
        for address, event in ((0x200, 6), (0x300, 7), (0x200, 6), (0x204, 8), (0x100, 5)):
            self.assertEqual(recording.find(trail, address), event)
        self.assertEqual(len(trail.stops), 1)

    def test_nearest(self):
        """In another function the nearest execution is meant, on either side."""
        recording = Recording([0x200] + [0x104] * 6 + [0x100] + [0x104] * 2 + [0x200])
        self.assertEqual(recording.find(recording.trail(7), 0x200), 10)
        self.assertEqual(recording.find(recording.trail(2), 0x200), 0)

    def test_threads(self):
        # The same code runs in two threads by turns.
        recording = Recording([0x100, 0x100, 0x104, 0x104, 0x200], [7, 8, 8, 7, 8])
        self.assertEqual(recording.find(recording.trail(0), 0x104), 3)
        self.assertEqual(recording.find(recording.trail(1), 0x104), 2)
        # Only the other thread ran this.
        self.assertEqual(recording.find(recording.trail(0), 0x200), 4)

    def test_absent(self):
        """The trail stays when something did not run."""
        recording = Recording([0x100, 0x104])
        trail = recording.trail(0)
        self.assertIsNone(recording.find(trail, 0x108))
        self.assertIsNone(recording.find(trail, 0x300))
        self.assertEqual([stop.address for stop in trail.stops], [0x100])

    def test_without_function(self):
        """An event outside of the database, and code that is in no function."""
        recording = Recording([0x500, 0x100, 0x104])
        trail = Trail(recording.rows[0], None, None)
        self.assertEqual(recording.find(trail, 0x104), 2)
        row = trail.find(recording.load, 0x500, None)
        self.assertEqual(row["event"], 0)
        # Two places without a function are not in the same one.
        self.assertIsNone(trail.position(None))

    def test_bounded(self):
        source = random.Random(1)
        addresses = [source.randrange(1, 400) << 8 for _ in range(3000)]
        recording = Recording(addresses)
        trail = recording.trail(0)
        for address in dict.fromkeys(addresses):
            recording.find(trail, address)
        self.assertEqual(len(trail.stops), Trail.MOST)

    def test_always_finds(self):
        """Every instruction that ran is found, whatever was looked at before."""
        source = random.Random(5)
        places = [MAIN + 4 * at for at in range(6)]
        places += [HELPER + 4 * at for at in range(6)] + [OTHER]
        addresses = [source.choice(places) for _ in range(400)]
        recording = Recording(addresses, [source.choice((7, 8)) for _ in addresses])
        trail = recording.trail(200)
        for _ in range(500):
            address = source.choice(places)
            event = recording.find(trail, address)
            self.assertEqual(addresses[event], address)
            self.assertEqual(trail.stops[-1].row["event"], event)


if __name__ == "__main__":
    unittest.main()
