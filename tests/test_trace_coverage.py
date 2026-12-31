#!/usr/bin/env python3
"""What the window for coverage asks and shows, without IDA."""

import sys
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
# The package imports them, but nothing here asks the plugin.
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

from chernobog_trace import coverage  # noqa: E402


def make_choice(source, **members):
    choice = coverage.Choice()
    choice.source = source
    for name, value in members.items():
        setattr(choice, name, value)
    return choice


def make_row(**members):
    row = {"address": "0x10", "size": 100, "covered": 50, "entries": 1, "executions": 9}
    row.update({"retired": 9, "different": 0}, **members)
    return row


class ChoiceTests(unittest.TestCase):
    def check(self, wanted, source, **members):
        self.assertEqual(make_choice(source, **members).question(), wanted)

    def refuse(self, text, source, **members):
        with self.assertRaisesRegex(ValueError, text):
            make_choice(source, **members).question()

    def test_active(self):
        self.check((0, {}), "active")
        # What was chosen for something else does not matter.
        self.check((0, {}), "active", first="5", context={"process": 1}, checked=[2])

    def test_parts(self):
        self.check((0, {"events": "1000:"}), "interval", first=" 1,000 ")
        self.check((0, {"events": ":9"}), "interval", end="9")
        self.check(
            (0, {"window": 3, "events": "5:9"}),
            "interval",
            first="5",
            end="9",
            window={"window": 3},
        )
        self.check((0, {"events": "0:1"}), "interval", first="0", end="1")
        self.refuse("window", "interval")
        self.refuse('"abc" is not the number', "interval", first=" abc")
        self.refuse('"-5" is not the number', "interval", end="-5")
        self.refuse("not after", "interval", first="7", end="7")
        self.check((0, {"process": 7}), "context", context={"process": 7})
        self.refuse("process", "context")

    def test_several(self):
        self.check((0, {"recordings": [1, 3]}), "any", checked=[1, 3], others=[2])
        self.check((0, {"recordings": [1, 3], "shared": True}), "every", checked=[1, 3])
        self.check((3, {}), "every", checked=[3], others=[1])
        self.check((3, {}), "any", checked=[3])
        self.check((3, {"without": [1, 2]}), "only", checked=[3], others=[1, 2])
        self.check((0, {"without": [2], "recordings": [1, 3]}), "only", checked=[1, 3], others=[2])
        self.refuse("at least one", "any", others=[1])
        self.refuse("unchecked", "only", checked=[1, 2])

    def test_order(self):
        self.assertTrue(make_choice("interval").is_single())
        self.assertTrue(make_choice("only", checked=[4]).is_single())
        self.assertFalse(make_choice("any", checked=[4, 5]).is_single())


class FunctionTests(unittest.TestCase):
    def test_percent(self):
        for part, text in ((0, "0 %"), (0.00001, "0.1 %"), (0.5, "50.0 %"), (0.9999, "99.9 %")):
            self.assertEqual(coverage.percent_text(part), text)
        self.assertEqual(coverage.percent_text(1), "100 %")
        self.assertEqual(coverage.share(make_row(size=0)), 0)

    def test_columns(self):
        names = {"0x10": "main", "0x9": "start"}
        columns = coverage.make_columns(lambda row: names[row["address"]])
        row = make_row(executions=12345, retired=None, first=8)
        self.assertEqual(
            [column.text(row) for column in columns],
            ["main", "0x10", "50.0 %", "50", "100", "1", "12,345", "", "8", "0"],
        )
        rows = [row, make_row(address="0x9", retired=4), make_row(retired=5, covered=60)]
        # Numbers and not texts.
        ordered = coverage.sort_rows(rows, columns[1], False)
        self.assertEqual([entry["address"] for entry in ordered], ["0x9", "0x10", "0x10"])
        for is_descending, wanted in ((False, [4, 5, None]), (True, [5, 4, None])):
            ordered = coverage.sort_rows(rows, columns[7], is_descending)
            self.assertEqual([entry["retired"] for entry in ordered], wanted)
        ordered = coverage.sort_rows(rows, columns[2], True)
        self.assertEqual(ordered[0]["covered"], 60)

    def test_summary(self):
        counts = {"addresses": 1, "executions": 1500, "retired": 1500}
        self.assertEqual(
            coverage.summary(counts, 70, 1), "1 instruction ran 1,500 times, in 1 of 70 functions"
        )
        counts.update(retired=1490, code={"same": 3, "different": 2, "unknown": 4})
        self.assertEqual(
            coverage.summary(counts, 70, 1).split(" · ")[1:],
            [
                "10 not completed",
                "2 where the database has other code",
                "4 that cannot be compared",
            ],
        )


class LegendTests(unittest.TestCase):
    MEANING = {"observed": "#1", "unobserved": "#2", "attempted": "#3", "different": "#4"}

    def make(self, colors, unobserved=True, retired=5):
        return {
            "look": {"colors": colors, "unobserved": unobserved},
            "meaning": self.MEANING,
            "scale": [{"value": 1, "color": "#5"}, {"value": 1000, "color": "#6"}],
            "coverage": {"retired": retired},
        }

    def test_blend(self):
        self.assertEqual(coverage.blend("#ffffff", "#000000", 40), "#666666")
        self.assertEqual(coverage.blend("#56b4e9", "#2d2d2d", 0), "#2d2d2d")
        self.assertEqual(coverage.blend("#56b4e9", "#2d2d2d", 100), "#56b4e9")

    def test_entries(self):
        self.assertEqual(
            coverage.legend(self.make("observed")),
            (
                "",
                [
                    ("Ran", "#1"),
                    ("Not observed", "#2"),
                    ("Never completed", "#3"),
                    ("Other code ran", "#4"),
                ],
            ),
        )
        self.assertEqual(
            coverage.legend(self.make("observed", False, None)),
            ("", [("Ran", "#1"), ("Other code ran", "#4")]),
        )
        title, entries = coverage.legend(self.make("frequency"))
        self.assertEqual(title, "Executions")
        self.assertEqual(entries[:2], [("1", "#5"), ("1,000", "#6")])
        self.assertEqual(coverage.legend(self.make("first"))[0], "First event")


if __name__ == "__main__":
    unittest.main()
