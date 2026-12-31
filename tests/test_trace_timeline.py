#!/usr/bin/env python3
"""The rows of the timeline of recordings, without IDA."""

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

from chernobog_trace import texts  # noqa: E402
from chernobog_trace.timeline import Row, Timeline, rows_of  # noqa: E402


def make_event(number, before=0, after=0, **members):
    event = {
        "event": number,
        "before": [{"kind": "switch", "context": at} for at in range(before)],
        "after": [{"kind": "thread-ended", "context": at} for at in range(after)],
        "database_address": None,
        "address": "0x10",
        "space": None,
        "lane": 0,
        "context": 7,
        "flow": "sequential",
    }
    event.update(members)
    return event


class Recording:
    """Answers the question "events" for events that it has in a list."""

    def __init__(self, events):
        self.events = events
        self.questions = []

    def ask(self, limit, before=None, **options):
        start = options.pop("from", 0)
        self.questions.append(options)
        parity = options.get("parity")
        events = [entry for entry in self.events if parity in (None, entry["event"] % 2)]
        if before is None:
            events = [entry for entry in events if entry["event"] >= start]
            rows = events[:limit]
            after = events[limit]["event"] if len(events) > limit else None
            return {"rows": rows, "next": after}
        events = [entry for entry in events if entry["event"] < before]
        rows = events[-limit:]
        return {"rows": rows, "next": rows[0]["event"] if len(events) > limit else None}


class TimelineTests(unittest.TestCase):
    def make(self, count, options=None, page=10, most=60, near=20):
        source = random.Random(count)
        events = [
            make_event(number, source.choice((0, 0, 0, 3)), source.choice((0, 0, 0, 0, 1)))
            for number in range(count)
        ]
        recording = Recording(events)
        timeline = Timeline(recording.ask, options or {})
        timeline.PAGE, timeline.MOST, timeline.NEAR = page, most, near
        parity = (options or {}).get("parity")
        keys = [
            row.key
            for event in events
            if parity in (None, event["event"] % 2)
            for row in rows_of(event)
        ]
        return timeline, keys

    def test_rows(self):
        rows = rows_of(make_event(5, before=2, after=1))
        self.assertEqual([row.key for row in rows], [(5, -2), (5, -1), (5, 0), (5, 1)])
        self.assertEqual([row.happening is None for row in rows], [False, False, True, False])
        self.assertIsInstance(rows[0], Row)

    def test_names_of_calls(self):
        """A return of the system has the name of its call, when that is known."""

        def happening(kind, context, number, **members):
            members.update(kind=kind, context=context, number=number, value="0x0", failed=False)
            return members

        event = make_event(5)
        event["after"] = [
            happening("system-call", 1, 9, name="mmap", arguments=[]),
            happening("system-return", 2, 9),
            happening("system-return", 1, 9),
        ]
        rows = rows_of(event)
        self.assertEqual([row.happening["name"] for row in rows[1:]], ["mmap", None, "mmap"])
        shown = [texts.happening_text(row.happening, "user", "x86-64") for row in rows[2:]]
        self.assertTrue(shown[0].startswith("System call 9 "), shown)
        self.assertTrue(shown[1].startswith("mmap "), shown)

    def test_walking(self):
        for options in ({}, {"parity": 1}):
            timeline, keys = self.make(400, options)
            source = random.Random(1)
            timeline.open(200)
            key = timeline.keys[timeline.position((200, 0))]
            for _ in range(3000):
                step = source.randint(-15, 15)
                wanted = keys[min(max(keys.index(key) + step, 0), len(keys) - 1)]
                key = timeline.shifted(key, step)
                self.assertEqual(key, wanted)
                part = [row.key for row in timeline.part(key, 12)]
                self.assertEqual(part, keys[keys.index(key) :][:12])
                self.assertLess(len(timeline.rows), 110)
                self.assertEqual(timeline.keys, [row.key for row in timeline.rows])

    def test_ends(self):
        timeline, keys = self.make(300)
        timeline.open(0)
        self.assertEqual(timeline.shifted(timeline.keys[0], -5), keys[0])
        self.assertIsNone(timeline.before)
        for _ in range(100):
            timeline.extend(True)
        self.assertIsNone(timeline.after)
        self.assertFalse(timeline.extend(True))
        self.assertEqual(timeline.keys[-1], keys[-1])
        self.assertIsNotNone(timeline.before)
        timeline.open(10**9)
        self.assertEqual(timeline.keys[-1], keys[-1])
        self.assertTrue(timeline.has(10**9))
        for _ in range(100):
            timeline.extend(False)
        self.assertEqual(timeline.keys[0], keys[0])
        self.assertFalse(timeline.has(299))

    def test_empty(self):
        timeline, _ = self.make(0)
        timeline.open(5)
        self.assertEqual(timeline.part((5, 0), 10), [])
        self.assertFalse(timeline.has(5))
        self.assertFalse(timeline.extend(True))

    def test_what_is_there(self):
        timeline, _ = self.make(400, {"parity": 0})
        timeline.open(200)
        self.assertTrue(timeline.has(201))
        self.assertIsNone(timeline.row((201, 0)))
        self.assertEqual(timeline.row((202, 0)).event["event"], 202)
        self.assertFalse(timeline.has(0))
        self.assertFalse(timeline.has(399))

    def test_navigation(self):
        recording = Recording([make_event(number) for number in range(10)])
        timeline = Timeline(recording.ask, {"type": "exception", "module": 3, "context": 1})
        event = make_event(5, database_address="0x401000")
        self.assertEqual(timeline.find_occurrence(event, 5, True), 6)
        self.assertEqual(timeline.find_occurrence(event, 0, False), None)
        self.assertEqual(
            recording.questions[-1], {"type": "exception", "context": 1, "address": "0x401000"}
        )
        timeline.find_occurrence(make_event(5, space=2), 5, False)
        self.assertEqual(
            recording.questions[-1],
            {"type": "exception", "context": 1, "recorded_address": "0x10", "space": 2},
        )
        self.assertEqual(timeline.find_call(5, False), 4)
        self.assertEqual(recording.questions[-1], {"type": "call", "module": 3, "context": 1})
        timeline.find_change("rax", event, True)
        self.assertEqual(recording.questions[-1], {"changes": "rax", "lane": 0, "context": 7})
        timeline.find_change("0x7000", make_event(5, space=2), True)
        self.assertEqual(recording.questions[-1], {"writes": "0x7000", "space": 2, "context": 1})


class TextTests(unittest.TestCase):
    def happening(self, kind, **members):
        return texts.happening_text(dict(members, kind=kind), "user", "x86-64")

    def test_values(self):
        self.assertEqual(texts.value_text("0x2a"), "42")
        self.assertEqual(texts.value_text("0x0000000000401000"), "0x401000")
        self.assertEqual(texts.value_text("0x??00"), "0x??00")
        self.assertEqual(texts.value_text(None), "?")

    def test_happenings(self):
        cases = {
            "Instructions are missing here": ("gap", {"instructions": None}),
            "1 instruction was not recorded": ("gap", {"instructions": 1}),
            "1,200 instructions were not recorded": ("gap", {"instructions": 1200}),
            "Thread 3 goes on": ("switch", {"context": 3}),
            "An unknown thread goes on": ("switch", {"context": None}),
            "Privilege: ring 3": ("privilege", {"privilege": 3}),
            "Thread 3 was killed by signal 9": (
                "thread-ended",
                {"context": 3, "end": "killed", "status": 9},
            ),
            "write(1, 0x401000)": (
                "system-call",
                {"context": 3, "number": 1, "name": "write", "arguments": ["0x1", "0x401000"]},
            ),
            "System call 7 failed with 0xfffffffffffffff2": (
                "system-return",
                {"number": 7, "name": None, "value": "0xfffffffffffffff2", "failed": True},
            ),
            "Signal SIGSEGV for address 0x10, at 0x401000": (
                "exception",
                {
                    "cause": "signal",
                    "name": "SIGSEGV",
                    "number": 11,
                    "address": "0x10",
                    "detail": "0x0",
                    "source": "0x401000",
                },
            ),
            "Mapped memory: 0x1000, 0x2000 bytes, r-x, /bin/ls": (
                "mapped",
                {"address": "0x1000", "size": "0x2000", "access": "r-x", "name": "/bin/ls"},
            ),
        }
        for wanted, (kind, members) in cases.items():
            self.assertEqual(self.happening(kind, **members), wanted)

    def test_observations(self):
        event = {"outcome": "retired", "taken": None, "registers": None, "accesses": None}
        self.assertEqual(texts.observation_text(event), "")
        event.update(
            outcome="faulted",
            taken=False,
            registers={"rax": "0x2a"},
            accesses=[
                {"kind": "write", "address": "0x10", "size": 1, "value": "0x5"},
                {"kind": "read", "address": "0x20", "size": 8, "value": None},
            ],
        )
        self.assertEqual(
            texts.observation_text(event, "main"),
            "Faulted, Not taken, to main, rax = 42, [0x10] = 5, reads 8 bytes at 0x20",
        )

    def test_windows(self):
        windows = [
            {"window": 1, "lane": 0, "instructions": 5, "first": 10, "last": 14},
            {"window": 0, "lane": 0, "instructions": 2, "first": 3, "last": 4},
            {"window": 1, "lane": 1, "instructions": 1, "first": 8, "last": 8},
        ]
        self.assertEqual(
            [
                (row["window"], row["instructions"], row["first"], row["last"])
                for row in texts.join_windows(windows)
            ],
            [(0, 2, 3, 4), (1, 6, 8, 14)],
        )


if __name__ == "__main__":
    unittest.main()
