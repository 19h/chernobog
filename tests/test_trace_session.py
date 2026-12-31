#!/usr/bin/env python3
"""The Python interface for scripts, without IDA."""

import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

import chernobog_trace as trace  # noqa: E402
from chernobog_trace import question, records, session  # noqa: E402

EVENTS = 2500
EVENT = {
    "lane": 0,
    "process": 41,
    "context": 42,
    "window": 0,
    "address": "0x7f0000401010",
    "module": 0,
    "offset": "0x1010",
    "bytes": "8d0437",
    "flow": "conditional-jump",
    "target": "0x7f0000401020",
    "taken": True,
    "outcome": "retired",
    "after_gap": False,
    "registers": {"rax": "0xcf", "rcx": "0x????0001"},
    "accesses": [{"kind": "read", "address": "0x7fff0010", "size": 4, "value": "0x10"}],
    "database_address": "0x401010",
    "database_target": "0x401020",
    "code": "same",
}


def register(name, before, after, usual=None, parts=()):
    parts = [{"register": part, "before": old, "after": new} for part, old, new in parts]
    return {"register": name, "before": before, "after": after, "usual": usual, "parts": parts}


class Plugin:
    """Answers like the plugin, and keeps the questions."""

    def __init__(self):
        self.database = 7
        self.questions = []
        self.states = {}
        self.attached = [("first", ["good"]), ("second", ["bad"]), ("third", ["bad"])]

    def ask(self, name, /, *arguments, **options):
        # The plugin gets them as JSON.
        options = json.loads(json.dumps(options))
        self.questions.append((name, arguments, options))
        return getattr(self, "answer_" + name.replace("import", "attach"))(*arguments, **options)

    def options(self, name):
        return [options for other, _arguments, options in self.questions if other == name]

    def answer_events(self, _number, **options):
        if options.get("count"):
            return {"count": EVENTS}
        limit = options["limit"]
        if "before" in options:
            last = min(options["before"], EVENTS)
            events = range(max(0, last - limit), last)
            following = events.start or None
        else:
            first = options.get("from", 0)
            events = range(first, min(EVENTS, first + limit))
            following = events.stop if events.stop < EVENTS else None
        return {"rows": [{"event": event, **EVENT} for event in events], "next": following}

    def answer_coverage(self, _number, **options):
        if options.get("count"):
            return {"coverage": {"addresses": 3, "executions": 9}}
        if options.get("functions"):
            return {"rows": [{"address": "0x401000", "covered": 12}], "next": None}
        first = int(options.get("from", "0x10"), 16)
        rows = [{"address": "%#x" % first, "size": 4, "executions": 3, "code": "same"}]
        return {"rows": rows, "next": "%#x" % (first + 4) if first < 0x18 else None}

    def answer_strings(self, _number, **options):
        rows = [{"text": "one"}, {"text": "two"}, {"text": "three"}]
        first = options.get("from", 0)
        last = min(3, first + options["limit"])
        following = last if last < 3 else None
        return {"count": 3, "limited": False, "rows": rows[first:last], "next": following}

    def answer_registers(self, _number, **_options):
        parts = [("eax", "0x1", "0x2"), ("al", "0x1", "0x2")]
        rows = [
            register("rax", "0x????????00000001", "0x2", parts=parts),
            register("x30", None, "0x10", "LR"),
        ]
        return {"rows": rows}

    def answer_memory(self, _number, **options):
        if "uses" in options:
            use = {"event": 3, "kind": "read", "address": "0x20", "instruction": "0x7f0000401010"}
            return {"rows": [{**use, "database_address": "0x401010"}], "next": None}
        rows = [
            {"address": "0x20", "size": 2, "bytes": "0102", "certain": True, "from": 9},
            {"address": "0x22", "size": 2, "bytes": None, "certain": False, "missing": "unseen"},
        ]
        return {"address": "0x20", "size": 4, "rows": rows}

    def answer_values(self, _number, **options):
        facts = {"known": 5, "unknown": 0, "absent": 0, "distinct": 1, "size": 4, "first": 1}
        facts.update(last=9, lowest="0xffffffff", highest="0xffffffff")
        facts.update(lowest_signed="-0x1", highest_signed="-0x1")
        rows = [{"value": "0xffffffff", "count": 5, "percent": 100.0, "first": 1}]
        return {**facts, "rows": rows[: options["limit"]], "next": None}

    def answer_calls(self, _number, **options):
        if options.get("count"):
            rows = [{"count": 20, "site": "0x20", "database_site": "0x401020"}, {"count": 5}]
            first = options.get("from", 0)
            last = min(2, first + options["limit"])
            following = last if last < 2 else None
            return {"count": 25, "rows": rows[first:last], "next": following}
        return {"rows": [{"invocation": 4, "address": "0x7f0000401010"}], "next": None}

    def answer_compare(self, _number, **options):
        if "show" not in options:
            return {"code": {"same": 22, "only_a": 2}}
        row = {"image": 0, "name": "tool", "offset": "0x10", "change": "less"}
        return {"count": 1, "rows": [{**row, "a_event": 5, "b_event": 6}], "next": None}

    def answer_priority(self, **options):
        return {"rows": [{"function": "0x401000", "order": 1}], "next": None}

    def answer_list(self):
        rows = [
            {"recording": number, "name": name, "tags": tags, "active": number == 1}
            for number, (name, tags) in enumerate(self.attached, 1)
        ]
        return {"rows": rows}

    def answer_attach(self, path, **options):
        self.attached.append((path, []))
        return {"recording": len(self.attached)}

    def answer_status(self, number, **options):
        states = self.states.get(number, [])
        state = {"status": "ready", "failure": None, "progress": None}
        if states:
            state.update(states.pop(0))
        details = {"instructions": EVENTS} if state["status"] == "ready" else None
        return {**state, "details": details, "mapping": "verified", "labels": {"name": "first"}}

    def answer_cancel(self, number):
        self.states[number] = [{"status": "cancelled"}]
        return {}

    def answer_describe(self, number, **labels):
        return {}


class SessionTest(unittest.TestCase):
    def setUp(self):
        self.plugin = Plugin()
        ida = mock.Mock(get_dbctx_id=lambda: self.plugin.database)
        for patch in (mock.patch.object(question, "ask", self.plugin.ask),) + (
            mock.patch.object(session, "ida_ida", ida),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.session = trace.TraceSession.current()
        self.recording = self.session.recording(1)
        self.plugin.questions.clear()


class RowTests(SessionTest):
    def test_all_rows_come_in_parts(self):
        events = self.recording.events(address=0x401010)
        self.assertEqual([event.sequence for event in events], list(range(EVENTS)))
        asked = self.plugin.options("events")
        self.assertEqual([options.get("from") for options in asked], [None, 1000, 2000])
        self.assertEqual({options["address"] for options in asked}, {0x401010})
        # Another loop begins again.
        self.assertEqual(next(iter(events)).sequence, 0)

    def test_the_limit_is_for_all_parts(self):
        events = self.recording.events(limit=1001)
        self.assertEqual(len(list(events)), 1001)
        self.assertEqual([options["limit"] for options in self.plugin.options("events")], [1000, 1])
        self.assertEqual(events.count(), EVENTS)

    def test_events_can_be_read_from_the_last_one(self):
        events = reversed(self.recording.events(limit=1200))
        found = [event.sequence for event in events]
        self.assertEqual(found, list(range(EVENTS - 1, EVENTS - 1201, -1)))
        asked = self.plugin.options("events")
        self.assertEqual([options["before"] for options in asked], [EVENTS, EVENTS - 1000])
        everything = [event.sequence for event in reversed(self.recording.events())]
        self.assertEqual(everything, list(range(EVENTS - 1, -1, -1)))

    def test_members_have_types(self):
        event = self.recording.events().first()
        self.assertEqual((event.address, event.recorded_address), (0x401010, 0x7F0000401010))
        self.assertEqual((event.target, event.recorded_target), (0x401020, 0x7F0000401020))
        self.assertEqual(event.data, bytes([0x8D, 0x04, 0x37]))
        self.assertEqual(event.changes, {"rax": 0xCF, "rcx": None})
        (access,) = event.accesses
        self.assertEqual((access.recorded_address, access.value), (0x7FFF0010, 16))
        self.assertIs(event.is_taken, True)
        self.assertEqual(
            repr(access), "Access(kind='read', recorded_address=0x7fff0010, size=4, value=0x10)"
        )

    def test_missing_members_are_none(self):
        row = records.Event(self.recording, {"event": 4, "bytes": None})
        self.assertEqual((row.address, row.data, row.context), (None, None, None))
        self.assertEqual(repr(row), "Event(sequence=4)")

    def test_rows_are_equal_when_their_contents_are(self):
        one, other = (self.recording.events().first() for _count in range(2))
        self.assertEqual(one, other)
        self.assertNotEqual(one, records.Access(self.recording, one.row))
        self.assertIn("address=0x401010", repr(one))

    def test_counts_and_facts(self):
        texts = self.recording.strings(limit=2)
        self.assertEqual([text.text for text in texts], ["one", "two"])
        self.assertEqual((texts.count(), texts.facts()), (3, {"count": 3, "limited": False}))
        # Some answers have no count.
        self.assertEqual(self.recording.calls(limit=1).count(), 1)

    def test_the_count_of_calls_is_not_that_of_rows(self):
        done = []
        for counts in (
            self.recording.call_counts(limit=1, progress=lambda *state: done.append(state)),
            self.recording.function_calls(),
        ):
            self.assertEqual((counts.count(), counts.calls()), (2, 25))
        self.assertIs(self.plugin.options("calls")[-1]["functions"], True)
        (first,) = self.recording.call_counts(limit=1)
        self.assertEqual(repr(first), "CallCount(count=20, site=0x401020, recorded_site=0x20)")
        list(self.recording.call_counts(progress=lambda *state: done.append(state)))
        self.assertEqual(done, [(2, None)])

    def test_coverage_has_addresses_as_positions(self):
        coverage = self.recording.coverage()
        self.assertEqual([row.address for row in coverage], [0x10, 0x14, 0x18])
        self.assertEqual((coverage.count(), coverage.summary()["executions"]), (3, 9))
        self.assertEqual([row.covered for row in coverage.functions()], [12])

    def test_values(self):
        values = self.recording.values(0x401010, "eax")
        summary = values.summary()
        self.assertEqual((summary["lowest"], summary["lowest_signed"]), (0xFFFFFFFF, -1))
        self.assertEqual([(row.value, row.count) for row in values], [(0xFFFFFFFF, 5)])


class OptionTests(SessionTest):
    def asked(self, **options):
        self.recording.events(limit=1, **options).first()
        return self.plugin.options("events")[-1]

    def test_ranges_and_large_numbers(self):
        self.assertEqual(self.asked(address=range(16, 32))["address"], "0x10:0x20")
        self.assertEqual(self.asked(events=range(100))["events"], "0x0:0x64")
        self.assertEqual(self.asked(address=1 << 63)["address"], "0x8000000000000000")
        self.assertEqual(self.asked(address=[16, range(32, 64)])["address"], [16, "0x20:0x40"])
        self.assertNotIn("address", self.asked(address=None))
        self.assertIs(self.asked(everything=True)["everything"], True)
        with self.assertRaises(ValueError):
            self.asked(address=range(16, 32, 4))

    def test_no_address_is_not_every_address(self):
        with self.assertRaises(trace.InvalidQuestion):
            self.asked(address=[])
        self.recording.describe(name="again", tags=[])
        self.assertEqual(self.plugin.options("describe"), [{"name": "again", "tags": []}])

    def test_recordings_by_number_name_and_tag(self):
        self.assertEqual(self.session.recording("first").number, 1)
        self.assertEqual([one.number for one in self.session.find("bad")], [2, 3])
        self.assertEqual([one.number for one in self.session.find([3, "bad"])], [3, 2])
        self.assertEqual(self.session.active, self.recording)
        self.assertEqual(len({self.recording, *self.session.recordings()}), 3)
        with self.assertRaises(trace.InvalidQuestion):
            self.session.recording("bad")
        with self.assertRaises(LookupError):
            self.session.recording("fourth")
        self.plugin.attached.append(("first", []))
        with self.assertRaises(trace.InvalidQuestion):
            self.session.recording("first")

    def test_groups_are_compared(self):
        comparison = self.session.compare("bad", self.recording)
        self.assertEqual(comparison.coverage_summary(), {"same": 22, "only_a": 2})
        name, arguments, options = self.plugin.questions[-1]
        self.assertEqual((name, arguments), ("compare", (2,)))
        self.assertEqual(options, {"against": [1], "with": [3]})
        (row,) = comparison.code(limit=5, ranked=True)
        self.assertEqual((row.offset, row.a, row.b), (16, {"event": 5}, {"event": 6}))
        options = self.plugin.options("compare")[-1]
        self.assertEqual((options["show"], options["ranked"], options["limit"]), ("code", True, 5))

    def test_coverage_of_several_recordings(self):
        self.session.coverage("bad", without=1, shared=True).count()
        name, arguments, options = self.plugin.questions[-1]
        wanted = {"recordings": [2, 3], "without": [1], "shared": True, "count": True}
        self.assertEqual((name, arguments, options), ("coverage", (0,), wanted))
        self.session.coverage().count()
        self.assertIs(self.plugin.options("coverage")[-1]["all_recordings"], True)

    def test_the_order_of_the_solver(self):
        (check,) = self.session.priority("observed", function=0x401000)
        self.assertEqual((check.function, check.order), (0x401000, 1))
        setting, question_ = self.plugin.options("priority")
        self.assertEqual(setting, {"mode": "observed"})
        self.assertEqual(question_["function"], 0x401000)


class StateTests(SessionTest):
    def test_registers(self):
        state = self.recording.state_at(5)
        self.assertEqual(self.plugin.questions, [])
        registers = state.registers
        self.assertEqual(dict(registers), {"rax": None, "x30": None})
        self.assertEqual((registers["EAX"], registers["al"], registers["lr"]), (1, 1, None))
        self.assertEqual((state.registers_after["rax"], state.registers_after["lr"]), (2, 16))
        self.assertEqual(list(state.registers_after.values()), [2, 16])
        self.assertNotIn("rbx", registers)
        with self.assertRaises(KeyError):
            registers["rbx"]
        self.assertEqual(repr(registers), "Registers(rax=?, x30=?)")
        # A recording does not change.
        self.assertEqual(len(self.plugin.options("registers")), 1)

    def test_memory(self):
        memory = self.recording.state_at(5).memory(0x20, 4, after=True)
        self.assertEqual(self.plugin.options("memory")[0]["moment"], "after")
        self.assertEqual((memory.recorded_address, memory.size), (0x20, 4))
        self.assertEqual(memory.bytes_or_none, [1, 2, None, None])
        self.assertIsNone(memory.data)
        self.assertFalse(memory.is_certain)
        self.assertEqual((memory.runs[0].data, memory.runs[1].missing), (b"\1\2", "unseen"))
        self.assertEqual(repr(memory), "Memory(0x20: 01 02 ?? ??)")

    def test_what_used_memory(self):
        (use,) = self.recording.state_at(5).uses(0x20, 4, "read", limit=3)
        self.assertEqual((use.address, use.memory), (0x401010, 0x20))
        options = self.plugin.options("memory")[0]
        self.assertEqual((options["uses"], options["event"], options["limit"]), ("read", 5, 3))

    def test_callers(self):
        (invocation,) = self.recording.state_at(5).callers()
        self.assertEqual((invocation.number, invocation.recorded_address), (4, 0x7F0000401010))
        list(invocation.callees())
        self.assertEqual(self.plugin.options("calls")[-1]["by"], 4)


class LoadingTests(SessionTest):
    LOADING = {"status": "loading", "progress": {"done": 10, "total": 40}}

    def test_attach_waits(self):
        self.plugin.states[4] = [self.LOADING, self.LOADING]
        seen = []
        recording = self.session.attach(
            "run.rxt", name="new", progress=lambda *now: seen.append(now)
        )
        self.assertEqual((recording.number, seen), (4, [(10, 40), (10, 40)]))
        name, arguments, options = self.plugin.questions[0]
        self.assertEqual((name, options), ("import", {}))
        self.assertEqual(arguments, (str(Path("run.rxt").absolute()),))
        self.assertEqual(self.plugin.options("describe"), [{"name": "new"}])

    def test_a_file_that_is_no_recording(self):
        self.plugin.states[4] = [self.LOADING, {"status": "failed", "failure": "not a recording"}]
        with self.assertRaises(trace.TraceError) as caught:
            self.session.attach(Path("run.txt"), temporary=True)
        self.assertEqual(
            (caught.exception.code, str(caught.exception)), ("failed", "not a recording")
        )
        self.assertEqual(self.plugin.options("import"), [{"temporary": True}])

    def test_loading_can_be_cancelled(self):
        self.plugin.states[4] = [self.LOADING] * 9
        with self.assertRaises(trace.TraceCancelled):
            self.session.attach("run.rxt", progress=lambda _done, _total: False)
        self.assertEqual(self.plugin.questions[-1][:2], ("cancel", (4,)))

    def test_rows_can_be_cancelled(self):
        found = []
        with self.assertRaises(trace.TraceCancelled):
            for event in self.recording.events(progress=lambda done, _total: done < 2000):
                found.append(event)
        self.assertEqual(len(found), 2000)
        seen = []
        list(self.recording.strings(limit=2, progress=lambda *now: seen.append(now)))
        self.assertEqual(seen, [(2, 2)])

    def test_another_database_has_other_recordings(self):
        self.plugin.database = 8
        with self.assertRaises(trace.NoRecording):
            self.recording.status()
        self.assertNotEqual(trace.TraceSession.current(), self.session)

    def test_a_recording_that_is_not_loaded(self):
        self.plugin.states[1] = [self.LOADING]
        with self.assertRaises(trace.NotLoaded):
            self.recording.instructions


class ErrorTests(unittest.TestCase):
    def test_kinds(self):
        for code, kind in question.KINDS.items():
            error = question.make_error(code, "why")
            self.assertIs(type(error), kind)
            self.assertEqual((error.code, str(error)), (code, "why"))
            self.assertIsInstance(error, trace.TraceError)
        self.assertIs(type(question.make_error("new", "why")), trace.TraceError)
        self.assertTrue(issubclass(trace.InvalidQuestion, ValueError))


if __name__ == "__main__":
    unittest.main()
