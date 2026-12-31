#!/usr/bin/env python3
"""What the evidence workspace shows about recordings, without IDA."""

import json
import sys
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
# The package imports them, but nothing here asks the plugin.
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

from chernobog_trace import evidence  # noqa: E402
from chernobog_trace.question import TraceError  # noqa: E402

FUNCTION, RANGES = 0x401000, ["0x401000:0x401100"]
MODULE = {
    "module": 0,
    "path": "/usr/bin/tool",
    "format": "elf",
    "identity": "1234",
    "digest": "abcd",
    "base": "0x7f0000400000",
    "size": "0x3000",
}
EVENT = {
    "event": 1200,
    "lane": 0,
    "process": 41,
    "context": 42,
    "window": 3,
    "address": "0x7f0000401010",
    "database_address": "0x401010",
    "module": 0,
    "offset": "0x1010",
}


def status(number, **members):
    answer = {
        "recording": number,
        "key": "key %d" % number,
        "status": "ready",
        "file": "present",
        "mapping": "verified",
        "scope": {"window": None},
        "failure": None,
        "path": "/home/somebody/run.rxt",
        "labels": {"name": "run %d" % number, "tags": [], "notes": ""},
        "program": {"state": "verified", "match": "digest", "problem": None, "address": None},
        "details": {
            "identity": "identity %d" % number,
            "format": "rxt",
            "complete": False,
            "omitted": 7,
            "omissions": ["gap"],
            "available": ["instruction-bytes", "registers"],
            "unavailable": ["reads"],
        },
    }
    return {**answer, **members}


def claim(**members):
    row = {
        "claim": 0,
        "kind": "flow",
        "says": "always goes on at 0x401020",
        "basis": "proof",
        "source": "conditions",
        "detail": None,
        "result": "disagreed",
        "standing": "contradicted",
        "agreeing": 3,
        "disagreeing": 1,
        "unknown": 0,
        "absent": 0,
        "other_code": 0,
        "limited": False,
        "observed": "0x401012",
        "expected": None,
        "inputs": None,
    }
    return {**row, **EVENT, **members}


def check(**members):
    row = {
        "order": 0,
        "database_address": "0x401010",
        "reason": "disputed",
        "recording": 1,
        "event": 1200,
        "cause_address": "0x401010",
        "says": "always goes on at 0x401020",
        "result": "proved",
    }
    return {**row, **members}


class Plugin:
    """Answers to the questions of the workspace."""

    def __init__(self):
        self.statuses = {1: status(1)}
        self.claims = {"rows": [], "next": None, "claims_complete": True}
        self.code = "same"
        self.checks = {"mode": "off", "omitted": [], "rows": [], "next": None}
        self.asked = []

    def ask(self, name, number=None, **options):
        self.asked.append(name)
        if name == "list":
            return {"rows": [{"recording": number} for number in self.statuses]}
        if name == "priority":
            if self.checks is None:
                raise TraceError("missing", "the plugin is old")
            return self.checks
        if name == "status":
            return self.statuses[number]
        if name == "modules":
            return {"rows": [MODULE]}
        if name == "events":
            assert options["address"] == RANGES
            if options.get("count"):
                return {"count": 1234}
            return {"rows": [dict(EVENT, code=self.code)] if self.code else []}
        assert name == "consistency" and options["function"] == "0x401000"
        # Nobody should have to wait for the decompiler to open the window.
        assert "decompile" not in options
        if self.statuses[number]["mapping"] != "verified":
            raise TraceError("unmapped", "the program is not known")
        return self.claims


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.plugin = Plugin()
        evidence.ask = self.plugin.ask

    def load(self):
        return evidence.load_observations(FUNCTION, RANGES)

    def test_provenance(self):
        """An observation tells everything about where it comes from."""
        self.plugin.claims["rows"] = [claim()]
        found = self.load()
        self.assertEqual(found["problems"], [])
        execution, row = found["rows"]
        self.assertEqual(execution["value"], "1,234 instructions of the function ran")
        self.assertEqual(execution["observation"]["code"], "same")
        self.assertEqual((row["run"], row["seed"]), ("recording 1", "event 1,200"))
        self.assertEqual((row["site"], row["result"]), ("0x401010", "disagrees"))
        observation = row["observation"]
        for name in ("event", "lane", "process", "context", "window", "address"):
            self.assertEqual(observation[name], EVENT[name])
        self.assertEqual(observation["type"], "flow")
        self.assertEqual(observation["recording"]["identity"], "identity 1")
        self.assertEqual(observation["recording"]["file"], "present")
        self.assertEqual(observation["module"]["digest"], "abcd")
        self.assertEqual(observation["module"]["offset"], "0x1010")
        self.assertEqual(observation["mapping"]["state"], "verified")
        self.assertEqual(observation["completeness"]["omitted_instructions"], 7)
        self.assertEqual(observation["not_captured"], ["reads"])
        self.assertEqual(observation["claim"]["basis"], "proof")
        self.assertEqual(observation["executions"]["agreeing"], 3)
        # Where somebody keeps recordings says nothing about them.
        self.assertNotIn("somebody", str(observation))

    def test_nothing_seen(self):
        """What no event shows is not an observation."""
        nothing = {name: None for name in EVENT}
        self.plugin.claims["rows"] = [claim(result="incomplete", **nothing)]
        self.plugin.code = None
        found = self.load()
        self.assertEqual(found["rows"], [])
        self.assertEqual(found["problems"], ["recording 1: the function did not run"])

    def test_elsewhere(self):
        """Code of the recording that the database does not have cannot be shown there."""
        self.plugin.claims["rows"] = [claim(event=5, database_address=None, module=None)]
        row = self.load()["rows"][1]
        self.assertEqual(row["site"], "0x0")
        self.assertIsNone(row["observation"]["module"])

    def test_limits(self):
        self.plugin.claims.update(next=256)
        wanted = ["recording 1: there are more conclusions than shown"]
        self.assertEqual(self.load()["problems"], wanted)
        self.plugin.claims.update(next=None, claims_complete=False)
        self.assertEqual(self.load()["problems"], wanted)

    def test_other_recordings(self):
        """One that cannot be asked does not hide the others."""
        self.plugin.statuses[2] = status(2, mapping="unmapped")
        self.plugin.statuses[3] = status(3, status="loading", details=None)
        self.plugin.statuses[4] = status(4)
        found = self.load()
        self.assertEqual([row["run"] for row in found["rows"]], ["recording 1", "recording 4"])
        wanted = ["recording 2: the program is not known", "recording 3: it is not loaded yet"]
        self.assertEqual(found["problems"], wanted)
        self.plugin.statuses.clear()
        self.assertEqual(self.load()["problems"], ["no recording is attached"])

    def test_no_function(self):
        """Without addresses, a question would be about the whole recording."""
        for ranges in (None, []):
            found = evidence.load_observations(FUNCTION, ranges)
            self.assertEqual(found["problems"], ["there is no function any more"])
        self.assertEqual(self.plugin.asked, [])

    def test_order(self):
        """Why the solver has examined something first."""
        self.plugin.checks = None
        self.assertEqual(evidence.load_checks(FUNCTION)["problems"], ["the plugin is old"])
        nobody = {"recording": None, "event": None, "cause_address": None, "says": None}
        self.plugin.checks = {
            "mode": "disagreements",
            "omitted": ["recording 2 is not loaded"],
            "rows": [check(), check(order=1, reason="usual", **nobody)],
            "next": None,
        }
        found = evidence.load_checks(FUNCTION)
        self.assertEqual(found["problems"], ["recording 2 is not loaded"])
        first, second = found["rows"]
        self.assertEqual((first["value"], first["seed"]), ("1. disputed", "event 1,200"))
        self.assertEqual(first["schedule"]["mode"], "disagreements")
        self.assertEqual((second["value"], second["run"]), ("2. usual", ""))


class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.plugin = Plugin()
        self.plugin.claims["rows"] = [claim()]
        self.plugin.checks.update(mode="observed", rows=[check()])
        evidence.ask = self.ask
        self.time, self.cost, self.ranges = 0.0, 0.0, RANGES
        self.during = None
        self.observed = evidence.Observed(FUNCTION, lambda: self.ranges, lambda: self.time)
        self.rows = self.observed.observations["rows"]
        self.checks = self.observed.checks["rows"]

    def ask(self, name, *arguments, **options):
        if name == "consistency":
            self.time += self.cost
            if self.during:
                self.during()
        return self.plugin.ask(name, *arguments, **options)

    def states(self):
        """Whether each row is current, first the observations and then the order."""
        return [self.observed.is_current(row) for row in self.rows + self.checks]

    def poll(self):
        self.time += 1
        self.observed.poll()
        return self.states()

    def test_current(self):
        self.assertEqual(self.states(), [True, True, True])
        self.assertEqual(self.poll(), [True, True, True])
        # Qt gives rows back with other sequences and in another order.
        row = json.loads(json.dumps(self.rows[1], sort_keys=True))
        self.assertTrue(self.observed.is_current(row))
        text = "recorded observations 2 | solver order observed, checks 1"
        self.assertEqual(self.observed.describe(), text)

    def test_recordings(self):
        """Observations are out of date as soon as something about a recording is different."""
        for change in ({"file": "changed"}, {"scope": {"window": 1}}, {"mapping": "stale"}):
            self.plugin.statuses[1] = status(1, **change)
            self.assertEqual(self.poll(), [False, False, True])
            self.assertIn("observations 2 (2 historical)", self.observed.describe())
            self.plugin.statuses[1] = status(1)
            self.assertEqual(self.poll(), [True, True, True])
        self.plugin.statuses[2] = status(2)
        self.assertEqual(self.poll(), [False, False, True])
        self.plugin.statuses.clear()
        self.assertEqual(self.poll(), [False, False, True])
        self.assertEqual(self.rows, self.observed.observations["rows"], "they stay for reading")

    def test_database(self):
        """Other code, conclusions and functions do not change anything about a recording."""
        self.plugin.code = "different"
        self.assertEqual(self.poll(), [False, True, True])
        self.plugin.code = "same"
        self.plugin.claims["rows"] = []
        self.assertEqual(self.poll(), [True, False, True])
        self.plugin.checks.update(rows=[check(result="unchanged")])
        self.assertEqual(self.poll(), [True, False, False])
        self.ranges = None
        self.assertEqual(self.poll(), [False, False, False])
        self.ranges = RANGES
        self.observed.load()
        self.rows, self.checks = self.observed.observations["rows"], self.observed.checks["rows"]
        self.assertEqual(self.states(), [True, True])

    def test_time(self):
        """An answer that takes long is not asked for all the time."""

        def count():
            self.plugin.asked.clear()
            for _second in range(100):
                self.poll()
            return self.plugin.asked.count("consistency")

        self.assertEqual(count(), 100)
        self.cost = 2
        self.assertLess(count(), 5)
        # Changes of recordings are still seen at once.
        self.plugin.statuses[1] = status(1, mapping="stale")
        self.assertEqual(self.poll(), [False, False, True])

    def test_nested(self):
        """IDA can call a timer again while it waits for an answer."""
        self.during = self.observed.poll
        self.assertEqual(self.poll(), [True, True, True])
        self.assertEqual(self.plugin.asked.count("consistency"), 2)
        self.during = None

        def fail():
            raise RuntimeError("closed")

        self.during = fail
        self.time += 100
        self.assertRaises(RuntimeError, self.observed.poll)
        self.during = None
        self.assertEqual(self.poll(), [True, True, True])


if __name__ == "__main__":
    unittest.main()
