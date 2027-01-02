#!/usr/bin/env python3
"""What the window with the formula of a function says about lines and recordings, without IDA."""

import sys
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
# The package imports them, but nothing here asks the plugin.
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

from chernobog_trace import symbolic  # noqa: E402


def name_recording(number):
    return {1: "first.rxt", 2: "second.rxt"}[number]


def recorded(count=3, exact=True):
    return {"label": "recorded", "count": count, "exact": exact, "recording": 1, "event": 1234}


def status(**members):
    row = {
        "name": "inspect",
        "working": False,
        "cancelled": False,
        "version": 1,
        "detail": "complete",
        "lines": 20,
        "labels": None,
    }
    row.update(members)
    return row


def compared(**members):
    row = {
        "recording": 1,
        "calls": 3,
        "followed": 3,
        "complete": 2,
        "equal": 697,
        "wrong": 0,
        "problems": [],
        "refuted_steps": [],
        "refuted_assumptions": [],
        "not_compared": [],
    }
    row.update(members)
    return row


def read_color(text):
    return [int(text[at : at + 2], 16) / 255 for at in (1, 3, 5)]


def mix(first, second, part):
    return [a + (b - a) * part for a, b in zip(first, second)]


def find_contrast(one, other):
    """As WCAG 2 defines it. Small text needs 4.5."""

    def brightness(color):
        parts = [
            each / 12.92 if each <= 0.04045 else ((each + 0.055) / 1.055) ** 2.4 for each in color
        ]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    low, high = sorted((brightness(one), brightness(other)))
    return (high + 0.05) / (low + 0.05)


def evidence(*recordings, **ways):
    counts = {name: 0 for name, _ in symbolic.LABELS}
    counts.update(ways)
    return {"version": 1, "stage": "searched", "ways": counts, "recordings": list(recordings)}


class LabelTests(unittest.TestCase):
    def test_short_texts(self):
        self.assertEqual(symbolic.label_text(None), "")
        self.assertEqual(symbolic.label_text(recorded()), "3×")
        self.assertEqual(symbolic.label_text(recorded(12345, exact=False)), "≥ 12,345×")
        for kind in ("proved", "unknown", "impossible"):
            self.assertEqual(symbolic.label_text({"label": kind}), kind)

    def explain(self, label):
        return symbolic.explain_label(label, name_recording)

    def test_recorded(self):
        self.assertEqual(
            self.explain(recorded()), "Recorded 3 times, first at event 1,234 of first.rxt."
        )
        self.assertEqual(
            self.explain(recorded(1, exact=False)),
            "Recorded at least 1 time, first at event 1,234 of first.rxt.",
        )

    def test_others(self):
        self.assertEqual(self.explain(None), "")
        self.assertIn("there is an input", self.explain({"label": "proved"}))
        # An input can need results that no function returns.
        self.assertNotIn("return", self.explain({"label": "proved"}))
        self.assertIn(
            "have to return certain values",
            self.explain({"label": "proved", "needs_results": True}),
        )
        self.assertIn("never", self.explain({"label": "impossible"}))

    def test_unknown(self):
        texts = {self.explain({"label": "unknown", "reason": each}) for each in symbolic.REASONS}
        self.assertEqual(len(texts), 3)
        # Before the search, there is no reason.
        self.assertEqual(
            self.explain({"label": "unknown"}), "Nobody knows whether the function comes here."
        )
        # A reason of a later plugin is not shown as if it was known.
        self.assertEqual(
            self.explain({"label": "unknown", "reason": "new"}),
            "Nobody knows whether the function comes here.",
        )

    def test_uncertain(self):
        for kind in ("proved", "unknown"):
            self.assertEqual(
                self.explain({"label": kind, "uncertain": True}),
                "A recording can have it, but does not tell.",
            )


class VariableTests(unittest.TestCase):
    def answer(self, kind, **members):
        answer = {"variable": "v1", "type": "u32 ", "kind": kind, "set": [], "used": []}
        return {**answer, "sources": [], **members}

    def test_texts(self):
        explain = symbolic.explain_variable
        self.assertEqual(
            explain(self.answer("result", set=[4], used=[5, 9])),
            "v1 (u32) has the result of a call or of an instruction."
            " Set in 1 line and used in 2 lines.",
        )
        self.assertEqual(
            explain(self.answer("parameter", variable="data", type="u8 *", used=[3])),
            "data (u8 *) comes from the caller. Used in 1 line.",
        )
        self.assertEqual(
            explain(self.answer("frame", variable="buffer", type="")),
            "buffer is a place in the frame of the function.",
        )
        self.assertEqual(len({explain(self.answer(kind)) for kind in symbolic.VARIABLES}), 6)

    def test_places(self):
        sources = [
            {"address": "0x10", "of": "rax[0,4]:after", "lines": [3, 7]},
            {"address": "0x20", "of": None, "lines": [7]},
            {"address": "0x30", "of": "write", "lines": [9]},
        ]
        answer = self.answer("merged", sources=sources)
        first, last = (
            {"address": sources[at]["address"], "of": sources[at]["of"]} for at in (0, 2)
        )
        self.assertEqual(symbolic.variable_places(answer), [first, last])
        self.assertEqual(symbolic.variable_places(answer, 7), [first])
        self.assertEqual(symbolic.variable_places(answer, 9), [last])
        self.assertEqual(symbolic.variable_places(answer, 4), [])

    def test_short_texts(self):
        self.assertEqual(symbolic.shorten("v1 = a & b;"), "v1 = a && b;")
        text = symbolic.shorten("x" * 50 + " " + "y" * 50, 52)
        self.assertEqual(text, "x" * 50 + "…")
        self.assertEqual(symbolic.shorten("x" * 80), "x" * 80)


class StatusTests(unittest.TestCase):
    def labels(self, stage, working=True):
        return {"working": working, "version": 1, "stage": stage}

    def test_progress(self):
        text = symbolic.progress_text
        self.assertEqual(text(status()), "")
        self.assertIn("Working", text(status(working=True, version=0, detail=None)))
        self.assertIn("quick", text(status(working=True, detail="quick")))
        texts = {text(status(labels=self.labels(stage))) for stage in symbolic.STAGES}
        self.assertEqual(len(texts), 3)
        self.assertNotIn("", texts)
        self.assertEqual(text(status(labels=self.labels("searched", working=False))), "")

    def test_problems(self):
        text = symbolic.problem_text
        self.assertEqual(text(status()), "")
        self.assertEqual(text(status(problem="no memory")), "No memory.")
        labels = dict(self.labels(None, working=False), problem="a file is gone.")
        self.assertEqual(text(status(labels=labels, problem="one")), "One. A file is gone.")
        self.assertIn("cancelled", text(status(cancelled=True, version=0)))
        # There is a text, so nobody misses anything.
        self.assertEqual(text(status(cancelled=True)), "")

    def test_summary(self):
        text = symbolic.summary_text
        self.assertEqual(text(status(detail=None), None), "inspect")
        self.assertEqual(text(status(), None), "inspect · complete")
        self.assertIn("time was over", text(status(detail="partial"), None))
        self.assertEqual(
            text(status(), evidence(compared(), recorded=9, proved=1)),
            "inspect · complete · 3 recorded calls · ways: 9 recorded, 1 proved",
        )
        self.assertEqual(
            text(status(), evidence(compared(calls=1), compared(recording=2, calls=0), unknown=2)),
            "inspect · complete · 1 recorded call · ways: 2 unknown",
        )
        both = evidence(compared(), compared(recording=2, calls=1999))
        self.assertEqual(
            text(status(), both), "inspect · complete · 2,002 recorded calls in 2 recordings"
        )

    def test_calls(self):
        """Values that somebody has fixed leave some calls out."""
        text = symbolic.calls_text
        some = compared(calls=3, calls_with_other_values=4)
        self.assertEqual(text(evidence(some)), "3 of 7 recorded calls with these values")
        none = compared(calls=0, calls_with_other_values=0, calls_without_values=1)
        self.assertEqual(text(evidence(none)), "0 of 1 recorded call with these values")
        self.assertEqual(
            text(evidence(some, none, compared(calls=0))),
            "3 of 8 recorded calls in 2 recordings with these values",
        )
        # Nobody has looked at all of them.
        part = compared(calls=5, calls_with_other_values=1995, has_all_calls=False)
        self.assertEqual(
            text(evidence(part)),
            "5 of 2,000 recorded calls with these values, and there are more calls",
        )
        self.assertIn(
            "5 of 5 recorded calls with these values, and there",
            text(evidence(compared(calls=5, has_all_calls=False))),
        )
        self.assertEqual(text(evidence({"recording": 1, "problem": "no registers"})), "")
        self.assertIn(" · 3 of 7 recorded calls", symbolic.summary_text(status(), evidence(some)))


class ValueTests(unittest.TestCase):
    """Values that somebody writes for inputs."""

    names = {"setting": 0x404010}

    def read(self, text, size=4):
        return symbolic.read_value(text, size, 8, self.names.get)

    def test_numbers(self):
        for text, size, number in (
            ("0", 1, 0),
            ("5", 4, 5),
            ("0x1F", 4, 31),
            ("-1", 4, 0xFFFFFFFF),
            ("-128", 1, 0x80),
            ("255", 1, 255),
            ("0xffffffffffffffff", 8, (1 << 64) - 1),
            ("-0x8000000000000000", 8, 1 << 63),
        ):
            self.assertEqual(self.read(text, size), {"value": number}, text)

    def test_names(self):
        self.assertEqual(self.read("setting", 8), {"points_to": 0x404010})
        with self.assertRaisesRegex(ValueError, "^4 bytes is no place for an address\\.$"):
            self.read("setting")

    def test_problems(self):
        for text, size in (("256", 1), ("-129", 1), ("0x100000000", 4), ("-0x80000001", 4)):
            with self.assertRaisesRegex(ValueError, "^%s does not fit into %d byte" % (text, size)):
                self.read(text, size)
        for text in ("other", "1.5", "5 apples"):
            with self.assertRaisesRegex(ValueError, "^%s is neither a number nor a name" % text):
                self.read(text, 8)


class EvidenceTests(unittest.TestCase):
    def texts(self, *recordings):
        return symbolic.contradiction_texts(evidence(*recordings), name_recording)

    def test_agreement(self):
        self.assertEqual(self.texts(compared(), compared(recording=2)), [])
        self.assertEqual(symbolic.contradiction_texts(None, name_recording), [])

    def test_contradictions(self):
        problem = {"event": 5, "place": "register rax", "recorded": "0x1", "calculated": "0x2"}
        step = {"from": "0x401000", "to": "0x401010", "count": 2, "event": 7}
        assumption = {"text": "a call keeps rbx", "event": 9}
        found = self.texts(
            compared(recording=2, problems=[problem]),
            compared(refuted_steps=[step]),
            compared(refuted_assumptions=[assumption]),
        )
        self.assertEqual([event for _, event in found], [(2, 5), (1, 7), (1, 9)])
        self.assertEqual(
            found[0][0],
            "second.rxt has another result than this text: register rax is 0x1, and not 0x2.",
        )
        self.assertIn("from 0x401000 to 0x401010", found[1][0])
        self.assertIn("it is not so that a call keeps rbx", found[2][0])

    def test_recording_without_calls(self):
        # It has none of the other members.
        row = {"recording": 1, "problem": "the recording has no registers", "refuted_steps": []}
        self.assertEqual(
            self.texts(row),
            [("first.rxt was not used completely: the recording has no registers.", None)],
        )
        self.assertEqual(symbolic.compared_text(evidence(row)), "")
        self.assertEqual(symbolic.summary_text(status(), evidence(row)), "inspect · complete")

    def test_compared(self):
        self.assertEqual(symbolic.compared_text(None), "")
        self.assertEqual(
            symbolic.compared_text(evidence(compared(), compared(recording=2, calls=40))),
            "6 of 43 calls followed, 4 to the end: 1,394 values equal.",
        )
        skipped = [
            {"place": "memory", "reason": reason, "count": count, "event": 1}
            for reason, count in (("fadd", 2), ("cpuid", 1), ("fdiv", 9), ("fadd", 8), ("und", 3))
        ]
        self.assertTrue(
            symbolic.compared_text(evidence(compared(not_compared=skipped))).endswith(
                " 23 values could not be compared, because of fadd, fdiv, und and others."
            )
        )

    def test_calls_without_values(self):
        silent = compared(calls=0, followed=0, calls_without_values=2)
        text = "The recordings do not show all of these values for 2 calls."
        self.assertEqual(symbolic.compared_text(evidence(silent)), text)
        both = symbolic.compared_text(evidence(compared(), silent))
        self.assertTrue(both.startswith("3 of 3 calls followed"), both)
        self.assertTrue(both.endswith(" " + text), both)

    def test_omissions(self):
        answer = {"recordings": [1], "omitted": ["recording 2 is not loaded"]}
        self.assertEqual(symbolic.omission_texts(answer), ["Recording 2 is not loaded."])
        answer = {"recordings": [], "omitted": ["no recording is attached"]}
        self.assertEqual(symbolic.omission_texts(answer), [])


class LineTests(unittest.TestCase):
    def test_text(self):
        line = {"indent": 2, "tokens": [["keyword", "return"], ["plain", " "], ["number", "0"]]}
        self.assertEqual(symbolic.line_text(line), "        return 0")

    def test_colors(self):
        """Everybody can read each token on the background of each label."""
        # The background, the text and the color of a selection in two common themes.
        themes = (("#ffffff", "#000000", "#308cc6"), ("#1e1e1e", "#dddddd", "#2a5d8f"))
        for number, theme in enumerate(themes):
            base, text, selection = map(read_color, theme)
            colors = {kind: read_color(pair[number]) for kind, pair in symbolic.COLORS.items()}
            for name, tint in {"": theme[0], **symbolic.TINTS}.items():
                for part, tokens in (
                    (symbolic.LINE_TINT, {"text": text, **colors}),
                    (symbolic.LABEL_TINT, {"text": text}),
                ):
                    plain = mix(base, read_color(tint), part)
                    for back in (plain, mix(plain, selection, symbolic.SELECTED_TINT)):
                        for kind, color in tokens.items():
                            self.assertGreaterEqual(
                                find_contrast(color, back), 4.5, (theme, name, kind)
                            )


if __name__ == "__main__":
    unittest.main()
