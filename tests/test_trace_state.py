#!/usr/bin/env python3
"""What the windows about registers, memory and values show, without IDA."""

import random
import struct
import sys
import types
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
# The package imports them, but nothing here asks the plugin.
for name in ("ida_expr", "ida_ida", "ida_idaapi"):
    sys.modules[name] = types.ModuleType(name)

from chernobog_trace import history, memory, registers, units, values  # noqa: E402


class UnitTests(unittest.TestCase):
    def test_bytes_of_values(self):
        self.assertEqual(units.bytes_of("0x1234", 2), [0x34, 0x12])
        self.assertEqual(units.bytes_of("0x1", 4), [1, 0, 0, 0])
        self.assertEqual(units.bytes_of("0x??34", 2), [0x34, None])
        self.assertEqual(units.bytes_of(None, 3), [None] * 3)
        # More than what was asked is cut off.
        self.assertEqual(units.bytes_of("0x12345678", 2), [0x78, 0x56])

    def test_numbers(self):
        self.assertEqual(units.number_of([0x34, 0x12]), 0x1234)
        self.assertIsNone(units.number_of([0x34, None]))
        self.assertEqual(units.signed(0xFF, 1), -1)
        self.assertEqual(units.signed(0x7F, 1), 127)
        self.assertEqual(units.signed(1 << 63, 8), -(1 << 63))

    def test_units(self):
        data = [0xFE, 0xFF, 0x41, None]
        self.assertEqual(units.units_text(data, "hex", 2), "fffe, ??41")
        self.assertEqual(units.units_text(data, "signed", 2), "-2, ?")
        self.assertEqual(units.units_text(data, "unsigned", 1), "254, 255, 65, ?")
        self.assertEqual(units.units_text(data, "text", 1), "., ., A, ?")
        self.assertEqual(units.units_text([0x10, 0, 0, 0], "pointer", 4), "0x10")

    def test_floats(self):
        """The text stands for the same number, and there is no shorter one."""
        source = random.Random(1)
        for size, form in units.FLOATS.items():
            for known, text in ((0.1, "0.1"), (1.0, "1"), (-2.5, "-2.5")):
                number = int.from_bytes(struct.pack(form, known), "little")
                self.assertEqual(units.float_text(number, size), text)
            for _ in range(500):
                number = source.getrandbits(8 * size)
                data = number.to_bytes(size, "little")
                value = struct.unpack(form, data)[0]
                text = units.float_text(number, size)
                if value != value:
                    self.assertEqual(text, "nan")
                else:
                    self.assertEqual(struct.pack(form, float(text)), data, text)
        infinity = int.from_bytes(struct.pack("<d", float("-inf")), "little")
        self.assertEqual(units.float_text(infinity, 8), "-inf")

    def test_text_at_start(self):
        def find(data, *unknown):
            return units.text_at_start(list(data) + list(unknown))

        self.assertEqual(find(b"hello\0world"), ("hello", "UTF-8"))
        self.assertEqual(find("hello".encode("utf-16-le") + b"\0\0x"), ("hello", "UTF-16"))
        self.assertEqual(find("d\u00e9j\u00e0".encode()), ("d\u00e9j\u00e0", "UTF-8"))
        # The last character goes on behind the bytes, or is not known.
        self.assertEqual(find("abcd\u20ac".encode()[:-1]), ("abcd", "UTF-8"))
        self.assertEqual(find(b"abcd", None, 0x65), ("abcd", "UTF-8"))
        self.assertIsNone(find(b"abc\0"))
        self.assertIsNone(find(b"\x01\x02\x03\x04\x05"))
        self.assertIsNone(find(b"abcdef\xff\0"))
        self.assertIsNone(find(b"", None))


def register(name, before, after, kind="scalar", **members):
    row = {
        "register": name,
        "class": kind,
        "before": before,
        "after": after,
        "set": before != after,
        "usual": None,
        "parts": [],
        "fields": [],
        "database_before": None,
        "database_after": None,
    }
    row.update(members)
    return row


ANSWER = {
    "rows": [
        register(
            "rax",
            "0x12",
            "0x401000",
            parts=[{"register": "eax", "before": "0x12", "after": "0x401000"}],
            database_after="0x1000",
        ),
        register("x2", "0x7ff0", "0x7ff0", usual="sp"),
        register("rbx", None, None),
        register("rcx", "0x1", "0x1", set=True),
        register(
            "rflags",
            "0x46",
            "0x??",
            "flags",
            fields=[{"name": "ZF", "meaning": "zero", "before": 1, "after": None}],
        ),
        register("ymm0", "0x" + "00000001" * 7 + "ffffffff", None, "vector"),
    ]
}


class RegisterTests(unittest.TestCase):
    def test_entries(self):
        entries = {entry.name: entry for entry in registers.entries_of(ANSWER)}
        rax, stack, flags = entries["rax"], entries["x2"], entries["rflags"]
        self.assertTrue(rax.is_changed() and rax.is_set)
        self.assertEqual(rax.places, [None, 0x1000])
        self.assertEqual([part.name for part in rax.parts], ["eax"])
        self.assertEqual((stack.title, stack.name), ("sp (x2)", "x2"))
        self.assertFalse(stack.is_changed() or stack.is_set)
        self.assertTrue(entries["rcx"].is_set and not entries["rcx"].is_changed())
        # What is not known is no zero.
        self.assertEqual((entries["rbx"].before, entries["rbx"].after), ("?", "?"))
        field = flags.parts[0]
        self.assertEqual((field.before, field.after, field.tip), ("1", "?", "Zero"))
        self.assertEqual(entries["ymm0"].parts, [])

    def test_lanes(self):
        entries = registers.entries_of(ANSWER, ("signed", 4))
        lanes = entries[-1].parts[0]
        self.assertEqual(lanes.title, "Signed, 32 bits")
        self.assertEqual(lanes.before, "-1, 1, 1, 1, 1, 1, 1, 1")
        self.assertEqual(lanes.after, ", ".join("?" * 8))
        self.assertEqual(entries[0].parts[-1].name, "eax")

    def test_wanted(self):
        entries = registers.entries_of(ANSWER)

        def names(*options):
            return [entry.name for entry in entries if registers.is_wanted(entry, *options)]

        self.assertEqual(names("", False, True), [row["register"] for row in ANSWER["rows"]])
        self.assertNotIn("ymm0", names("", False, False))
        self.assertEqual(names("", True, False), ["rax", "rcx", "rflags"])
        self.assertEqual(names("EAX", False, False), ["rax"])
        self.assertEqual(names("sp", False, False), ["x2"])
        self.assertEqual(names("zf", False, False), ["rflags"])
        # Somebody who types its name wants to see it.
        self.assertEqual(names("ymm", False, False), ["ymm0"])

    def test_values(self):
        before = registers.values_by_name(ANSWER, "before")
        self.assertEqual((before["eax"], before["sp"], before["x2"]), (0x12, 0x7FF0, 0x7FF0))
        self.assertIsNone(before["rbx"])
        after = registers.values_by_name(ANSWER, "after")
        self.assertEqual(after["rax"], 0x401000)
        self.assertIsNone(after["rflags"])


def part(address, size, data, source=None, event=None, certain=True, missing=None):
    return {
        "address": "%#x" % address,
        "database_address": None,
        "size": size,
        "bytes": data,
        "source": source,
        "missing": missing,
        "from": event,
        "certain": certain if data else None,
    }


def make_memory(*parts, event=100, **members):
    return memory.Memory({"event": event, "mapped": None, "rows": list(parts), **members})


class MemoryTests(unittest.TestCase):
    def test_states(self):
        shown = make_memory(
            part(0x10, 2, "0102", "write", 100),
            part(0x12, 1, "03", "write", 7),
            part(0x13, 1, "04", "read", 100, certain=False),
            part(0x14, 1, "05", "later-read", 200),
            part(0x15, 1, None, event=1234, missing="left-out"),
            part(0x16, 1, None, missing="unseen"),
            part(0x17, 1, "06", "change", None),
        )
        states = [shown.state(at) for at in range(len(shown))]
        direct, restored = memory.DIRECT, memory.RESTORED
        self.assertEqual(states[:4], [direct, direct, restored, direct])
        self.assertEqual(states[4:7], [memory.LATER, memory.MISSING, memory.MISSING])
        self.assertEqual(shown.data, [1, 2, 3, 4, 5, None, None, 6])
        self.assertEqual([shown.address(at) for at in (1, 2, 6)], [0x11, 0x12, 0x16])
        self.assertIsNone(shown.address(0, "database_address"))
        self.assertIsNone(shown.address(0, "physical_address"))
        self.assertEqual(shown.text(1), "written by event 100")
        self.assertIn("can have changed", shown.text(3))
        self.assertEqual(shown.text(5), "instructions were left out before event 1,234")
        self.assertEqual(shown.text(6), "the recording has nothing about it")
        self.assertEqual(shown.text(7), "stored from outside before the end")

    def test_comparison(self):
        first = make_memory(part(0, 3, "010203", "read", 1), part(3, 1, None, missing="unseen"))
        second = make_memory(part(0, 4, "010403ff", "read", 1))
        self.assertEqual([first.compare(at, second) for at in range(4)], [True, False, True, None])
        shorter = make_memory(part(0, 1, "01", "read", 1))
        self.assertIsNone(first.compare(1, shorter))

    def test_pointers(self):
        pointers = [{"offset": 8, "database_address": "0x401000"}]
        shown = make_memory(part(0, 16, "00" * 16, "read", 1), pointers=pointers)
        self.assertEqual(shown.pointers, {8: 0x401000})

    def test_places(self):
        names = {"main": 0x401000, "rsp": 0x55}
        known = {"rsp": 0x7000, "x0": 0x10, "rbx": None}

        def read(text, kind=memory.AUTOMATIC):
            return memory.read_place(text, kind, known, names.get, lambda at: at >= 0x401000)

        recording, database = memory.RECORDING, memory.DATABASE
        self.assertEqual(read("rsp"), (recording, 0x7000))
        self.assertEqual(read(" RSP + 0x10 "), (recording, 0x7010))
        self.assertEqual(read("x0-16"), (recording, 0))
        self.assertEqual(read("x0-0x11"), (recording, (1 << 64) - 1))
        self.assertEqual(read("main"), (database, 0x401000))
        self.assertEqual(read("0x401010"), (database, 0x401010))
        # The database has nothing there.
        self.assertEqual(read("0x7ffe10"), (database, 0x7FFE10))
        self.assertEqual(read("0x100"), (recording, 0x100))
        self.assertEqual(read("0x401010", recording), (recording, 0x401010))
        self.assertEqual(read("0x100", database), (database, 0x100))
        # A name of the database can also be a register.
        self.assertEqual(read("rsp", database), (database, 0x55))
        self.assertEqual(read("0x100", memory.PHYSICAL), (memory.PHYSICAL, 0x100))
        for text, kind, reason in (
            ("rbx", memory.AUTOMATIC, "does not know rbx"),
            ("nobody", memory.AUTOMATIC, "nobody is not an address"),
            ("main", memory.PHYSICAL, "main is not an address"),
            ("-1", memory.RECORDING, "-1 is not an address"),
            ("0x1ffffffffffffffff", memory.RECORDING, "is not an address"),
        ):
            with self.assertRaisesRegex(memory.PlaceError, reason):
                read(text, kind)


class HistoryTests(unittest.TestCase):
    def around(self, events, event, limit, count=100):
        def ask(limit, before=None, **options):
            if before is not None:
                rows = [entry for entry in events if entry < before]
                return {"rows": rows[-limit:], "next": rows[-limit] if len(rows) > limit else None}
            rows = [entry for entry in events if entry >= options["from"]]
            return {"rows": rows[:limit], "next": rows[limit] if len(rows) > limit else None}

        return history.Around(ask, event, count, limit)

    def test_around(self):
        events = [3, 5, 10, 11, 40, 99]
        for event in range(100):
            found = self.around(events, event, 100)
            self.assertEqual(found.rows(), events)
            self.assertFalse(found.has_earlier or found.has_later)
            self.assertEqual(found.earlier, [entry for entry in events if entry <= event])
        found = self.around(events, 10, 2)
        self.assertEqual((found.earlier, found.later), ([5, 10], [11, 40]))
        self.assertTrue(found.has_earlier and found.has_later)

    def test_uses(self):
        everything = ["reads", "writes", "registers"]
        self.assertEqual(history.possible_uses(everything), ["read", "write", "change", "gap"])
        self.assertEqual(history.possible_uses(everything, True), ["write", "change", "gap"])
        self.assertEqual(history.possible_uses(["reads"]), ["read", "change", "gap"])

    def test_stored_values(self):
        self.assertEqual(history.stored_value("05000000"), "5")
        self.assertEqual(history.stored_value("00104000"), "0x401000")
        self.assertEqual(history.stored_value("01" * 9), " ".join(["01"] * 9))
        self.assertEqual(history.stored_value(None), "?")


class ValueTests(unittest.TestCase):
    def test_formats(self):
        for value, size, look, text in (
            ("0xffffffff", 4, "signed", "-1"),
            ("0xffffffff", 4, "unsigned", "4294967295"),
            ("0xffffffff", 4, "automatic", "0xffffffff"),
            ("0x3f800000", 4, "float", "1"),
            ("0x61", 1, "character", "'a' (97)"),
            ("0x0", 1, "character", "0"),
            ("0x??61", 2, "signed", "0x??61"),
            ("0x10", 16, "signed", "16"),
            ("0x5", 1, "float", "5"),
            (None, 4, "hex", "?"),
        ):
            self.assertEqual(values.format_value(value, size, look), text)

    def answer(self, **members):
        answer = dict.fromkeys(("unknown", "absent", "different"), 0)
        answer.update(known=3, distinct=2, size=4, lowest="0x1", highest="0xffffffff")
        answer.update(lowest_signed="0xffffffff", highest_signed="0x1", rows=[1, 2], next=None)
        answer.update(members)
        return answer

    def test_summary(self):
        answer = self.answer()
        text = values.summary_text(answer, "signed")
        self.assertEqual(text, "Observed 3 times · 2 different values · from -1 to 1")
        self.assertIn("from 1 to 4294967295", values.summary_text(answer, "unsigned"))
        # Bits of floating-point numbers have another order.
        self.assertNotIn("from", values.summary_text(answer, "float"))
        text = values.summary_text(self.answer(unknown=1, absent=2, different=1), "signed")
        self.assertIn("not recorded 1 time", text)
        self.assertIn("nothing to observe 2 times", text)
        self.assertIn("1 time with other code", text)
        same = dict(lowest="0x7", highest="0x7", distinct=1)
        self.assertIn("always 7", values.summary_text(self.answer(**same), "unsigned"))
        nothing = dict(known=0, distinct=0, lowest=None, highest=None)
        self.assertEqual(values.summary_text(self.answer(**nothing), "signed"), "This did not run.")
        text = values.summary_text(self.answer(**nothing, unknown=2), "signed")
        self.assertEqual(text, "Observed 0 times · not recorded 2 times")

    def test_next_what(self):
        for what, register, wanted in (
            ("", "eax", "eax"),
            ("eax", "rbx", "rbx"),
            ("eax:after", "rbx", "rbx:after"),
            # The cursor is not on a register.
            ("eax:after", None, "eax:after"),
            ("", None, ""),
            # What an instruction does is wanted, whatever is under the cursor.
            ("next", "rax", "next"),
            ("read", "rax", "read"),
            ("write", "rax", "write"),
        ):
            self.assertEqual(values.next_what(what, register), wanted)

    def test_missing(self):
        self.assertEqual(values.missing_text(self.answer()), "")
        more = self.answer(distinct=1500, next=2)
        self.assertEqual(values.missing_text(more), "1,498 less frequent values are not listed.")

    def test_sources(self):
        variable = {
            "name": "count",
            "look": "number",
            "signed": True,
            "definitions": [
                {"address": "0x10", "of": "eax:after", "problem": None},
                {"address": "0x20", "of": None, "problem": "it is not clear"},
                {"address": "0x30", "of": "ecx", "problem": None},
            ],
        }
        source = values.variable_source(variable)
        places = [{"address": "0x10", "of": "eax:after"}, {"address": "0x30", "of": "ecx"}]
        self.assertEqual((source.options(), source.look), ({"places": places}, "signed"))
        variable["definitions"] = variable["definitions"][:2]
        self.assertEqual(values.variable_source(variable).options(), places[0])
        variable["definitions"] = variable["definitions"][1:]
        self.assertEqual(values.variable_source(variable).places, [])
        for look, wanted in (("character", "character"), ("address", "hex"), ("floating", "float")):
            self.assertEqual(values.variable_look({"look": look, "signed": False}), wanted)

    def test_scopes(self):
        event = {"event": 7, "lane": 0, "context": None}
        self.assertEqual(values.filter_options("all", event), {})
        self.assertEqual(values.filter_options("thread", event), {"lane": 0})
        self.assertEqual(values.filter_options("before", event), {"events": ":8"})
        self.assertEqual(values.filter_options("after", event), {"events": "7:"})


if __name__ == "__main__":
    unittest.main()
