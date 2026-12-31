#!/usr/bin/env python3
"""What the windows about calls, texts and changed code show, without IDA."""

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

from chernobog_trace import allocations, calls, code_versions, strings, values  # noqa: E402

NAMES = {0x401000: "main", 0x401100: "copy"}
MODULES = {0: "/usr/bin/tool", 1: "C:\\Windows\\base.dll"}


def locate(address):
    return NAMES.get(address, "")


def invocation(**members):
    row = {
        "invocation": 7,
        "caller": 1,
        "kind": "call",
        "end": "returned",
        "certain": True,
        "reason": None,
        "mixed": False,
        "lane": 0,
        "context": 42,
        "call": 9,
        "site": "0x7f0000401010",
        "site_module": 0,
        "site_offset": "0x1010",
        "first": 10,
        "address": "0x7f0000401100",
        "module": 0,
        "offset": "0x1100",
        "reached": None,
        "reached_module": None,
        "reached_offset": None,
        "emulated": None,
        "last": 19,
        "next": 20,
        "instructions": 10,
        "own": 10,
        "calls": 0,
        "database_site": "0x401010",
        "database_address": "0x401100",
        "database_reached": None,
        "arguments": None,
        "variadic": None,
        "result": None,
    }
    row.update(members)
    return row


def argument(name, text):
    return {"name": name, "type": "int", "value": None if text is None else "0x1", "text": text}


class CallTests(unittest.TestCase):
    def text(self, **members):
        return calls.function_text(invocation(**members), locate, MODULES)

    def test_places(self):
        self.assertEqual(self.text(), "copy")
        # Without a name, the database still has the address.
        self.assertEqual(self.text(database_address="0x401200"), "0x401200")
        elsewhere = {"database_address": None, "module": 1, "offset": "0x20"}
        self.assertEqual(self.text(**elsewhere), "base.dll+0x20")
        self.assertEqual(self.text(**dict(elsewhere, module=5)), "module 5+0x20")
        nowhere = {"database_address": None, "module": None, "offset": None}
        self.assertEqual(self.text(**nowhere), "0x7f0000401100")
        self.assertEqual(self.text(address=None, **nowhere), "?")
        self.assertEqual(self.text(address=None, space=2, **nowhere), "?")
        self.assertEqual(self.text(space=2, **nowhere), "0x7f0000401100 in address space 2")
        stub = {"reached": "0x7f1000000020", "reached_module": 1, "reached_offset": "0x20"}
        self.assertEqual(self.text(**stub), "copy → base.dll+0x20")
        emulated = {"name": "WriteFile", "arguments": ["0x1", "0x2000"], "value": "0x1"}
        self.assertEqual(self.text(emulated=emulated), "WriteFile")
        site = calls.place_text(invocation(database_site=None), "site", locate, MODULES)
        self.assertEqual(site, "tool+0x1010")

    def test_values(self):
        row = invocation(
            arguments=[argument("count", "3"), argument(None, None)],
            variadic=True,
            result=argument(None, "-1"),
        )
        self.assertEqual(calls.arguments_text(row), "count = 3, argument 2 = ?, …")
        self.assertEqual(calls.result_text(row), "-1")
        # What is not known is no zero, and a function without a prototype has no arguments.
        self.assertEqual(calls.result_text(invocation(result=argument(None, None))), "?")
        self.assertEqual(
            (calls.arguments_text(invocation()), calls.result_text(invocation())), ("", "")
        )
        emulated = {"name": None, "arguments": ["0x1", "0x2000"], "value": "0x5"}
        row = invocation(emulated=emulated)
        self.assertEqual((calls.arguments_text(row), calls.result_text(row)), ("1, 0x2000", "5"))

    def test_incomplete_calls(self):
        """Whatever is not a call with its return can be seen."""
        self.assertEqual(
            (calls.end_text(invocation()), calls.doubt_text(invocation())), ("Returned", "")
        )
        for end, text in calls.ENDS.items():
            row = invocation(end=end)
            self.assertEqual(calls.end_text(row), text)
            self.assertEqual(bool(calls.doubt_text(row)), end != "returned")
        row = invocation(certain=False, reason="it came back with a jump")
        self.assertEqual(calls.end_text(row), "Returned?")
        self.assertIn("It came back with a jump.".lower(), calls.doubt_text(row).lower())
        for kind, text in calls.BEGINNINGS.items():
            self.assertEqual(calls.doubt_text(invocation(kind=kind)), text + ".")
        self.assertIn("Other threads", calls.doubt_text(invocation(mixed=True)))

    def test_summary(self):
        self.assertEqual(
            calls.summary_text(invocation()),
            "Invocation 7 · events 10 – 19 · 10 instructions · no calls",
        )
        self.assertEqual(
            calls.summary_text(invocation(own=4, calls=1)),
            "Invocation 7 · events 10 – 19 · 10 instructions · 4 without what it called · 1 call",
        )
        nothing = invocation(first=None, last=None, instructions=0)
        self.assertIn("No instruction", calls.summary_text(nothing))
        self.assertEqual(calls.interval_text(nothing), "")
        self.assertEqual(calls.interval_text(invocation(first=5, last=5)), "5")

    def test_scope(self):
        scope = calls.scope_of(invocation())
        self.assertEqual(scope, {"lane": 0, "context": 42, "events": "10:20"})
        self.assertEqual(calls.scope_of(invocation(context=None)), {"lane": 0, "events": "10:20"})
        self.assertIsNone(calls.scope_of(invocation(first=None, last=None)))
        rows = [invocation(last=15), invocation(), invocation(first=None, last=None)]
        self.assertIs(calls.find_scope(scope, rows), rows[1])
        self.assertIsNone(calls.find_scope({}, rows))
        self.assertIsNone(calls.find_scope({"events": "10:20"}, rows))

    def test_joined_places(self):
        def row(site, process, count, first, last, indirect=False):
            names = ("site", "process", "count", "first", "last", "indirect")
            return dict(zip(names, (site, process, count, first, last, indirect)))

        rows = [row("a", 1, 5, 20, 90), row("b", 1, 4, 3, 9), row("a", 2, 3, 10, 30, True)]
        rows += [row("a", 1, 1, 95, 95)]
        found = calls.join_places(rows, lambda row: row["site"])
        self.assertEqual(
            list(found), [("a", row("a", None, 9, 10, 95, True)), ("b", row("b", 1, 4, 3, 9))]
        )
        # The rows of the answer stay as they are.
        self.assertEqual(rows[0], row("a", 1, 5, 20, 90))


def edge(caller, callee, count, **members):
    row = {
        "count": count,
        "sites": 1,
        "indirect": 0,
        "first": 0,
        "space": None,
        "caller": None,
        "caller_module": None,
        "caller_offset": None,
        "address": None,
        "module": None,
        "offset": None,
        "database_caller": "%#x" % caller,
        "database_address": "%#x" % callee,
    }
    row.update(members)
    return calls.Edge(row)


class GraphTests(unittest.TestCase):
    def test_nodes(self):
        found = edge(1, 2, 3)
        self.assertEqual((found.caller, found.callee), (("database", 1), ("database", 2)))
        found = edge(1, 2, 3, database_address=None, address="0x7f20", module=4, offset="0x20")
        self.assertEqual(found.callee, ("module", 4, 0x20))
        found = edge(1, 2, 3, database_address=None, address="0x7f20")
        self.assertEqual(found.callee, ("recording", 0x7F20, None))
        other = edge(1, 2, 3, database_address=None, address="0x7f20", space=3)
        self.assertNotEqual(found.callee, other.callee)
        # The caller can be a whole module, or unknown.
        found = edge(1, 2, 3, database_caller=None, caller_module=4)
        self.assertEqual(found.caller, ("module", 4, None))
        found = edge(1, 2, 3, database_caller=None)
        self.assertEqual(found.caller, ("recording", None, None))

    def test_graph(self):
        edges = [edge(1, 2, 5), edge(2, 3, 9), edge(4, 2, 1), edge(8, 9, 100), edge(2, 2, 2)]
        graph = calls.CallGraph(edges, ("database", 2), 10)
        self.assertEqual(graph.nodes[0], ("database", 2))
        # The most frequent calls lead to the first neighbors.
        self.assertEqual([node[1] for node in graph.nodes], [2, 3, 1, 4])
        self.assertEqual(len(graph.edges), 4)
        self.assertTrue(graph.is_whole)
        self.assertEqual(graph.calls_of(("database", 2)), 8)
        self.assertEqual(graph.calls_of(("database", 4)), 0)
        small = calls.CallGraph(edges, ("database", 2), 2)
        self.assertEqual([node[1] for node in small.nodes], [2, 3])
        self.assertFalse(small.is_whole)
        lonely = calls.CallGraph(edges, ("database", 77), 5)
        self.assertEqual((lonely.nodes, lonely.edges), ([("database", 77)], []))
        self.assertTrue(lonely.is_whole)

    def test_random_graphs(self):
        """A graph has the nearest functions, and all calls between them."""
        source = random.Random(3)
        for _ in range(200):
            pairs = {
                (source.randrange(12), source.randrange(12)) for _ in range(source.randrange(25))
            }
            edges = [edge(*pair, source.randrange(1, 9)) for pair in pairs]
            distance = {0: 0}
            waiting = [0]
            for node in waiting:
                near = [b for a, b in pairs if a == node] + [a for a, b in pairs if b == node]
                for other in near:
                    if other not in distance:
                        distance[other] = distance[node] + 1
                        waiting.append(other)
            most = source.randrange(1, 14)
            graph = calls.CallGraph(edges, ("database", 0), most)
            shown = [node[1] for node in graph.nodes]
            self.assertEqual(len(shown), min(most, len(distance)))
            self.assertEqual(len(shown), len(set(shown)))
            far = max(distance[node] for node in shown)
            self.assertTrue(all(node in shown for node in distance if distance[node] < far))
            self.assertEqual(graph.is_whole, len(shown) == len(distance))
            wanted = {pair for pair in pairs if set(pair) <= set(shown)}
            self.assertEqual({(e.caller[1], e.callee[1]) for e in graph.edges}, wanted)


def text(**members):
    row = {
        "text": "hello",
        "first": 5,
        "last": 9,
        "size": 5,
        "complete": True,
        "cut": False,
        "begin": "zero",
        "end": "zero",
        "read": True,
        "written": False,
        "outside": False,
        "changed": None,
        "changed_by": None,
    }
    row.update(members)
    return row


class StringTests(unittest.TestCase):
    def test_incomplete_texts(self):
        self.assertEqual((strings.shown_text(text()), strings.end_text(text())), ("hello", ""))
        for members, reason in (
            ({"complete": False, "end": "other"}, "no text follows"),
            ({"complete": False, "end": "unknown"}, "nothing in the recording used"),
            ({"cut": True, "size": 5000}, "first part of 5,000 bytes"),
        ):
            row = text(**members)
            self.assertEqual(strings.shown_text(row), "hello …")
            self.assertIn(reason, strings.end_text(row))

    def test_one_line(self):
        row = text(text="a\tb\r\nGr\u00fc\u00dfe\x1b[0m \u4f60")
        self.assertEqual(strings.shown_text(row), "a\\tb\\r\\nGr\u00fc\u00dfe\\x1b[0m \u4f60")

    def test_uses(self):
        self.assertEqual(strings.use_text(text()), "Read")
        self.assertEqual(strings.use_text(text(read=False)), "Used in parts")
        self.assertEqual(strings.use_text(text(written=True)), "Written, read")
        row = text(written=True, outside=True, read=False)
        self.assertEqual(strings.use_text(row), "Stored from outside")

    def test_changes(self):
        self.assertIn("Never", strings.change_text(text()))
        for kind in ("write", "change", "gap"):
            row = text(changed=1200, changed_by=kind)
            self.assertIn("event 1,200", strings.change_text(row))

    def test_agreement(self):
        others = [{"recording": 2, "state": "same"}, {"recording": 5, "state": "unknown"}]
        found = strings.agreement_text(others, {2: "second"})
        self.assertEqual(found, "second: the same; 5: no memory recorded")
        self.assertEqual(strings.agreement_text(None, {}), "")


class AllocationTests(unittest.TestCase):
    def answer(self, *names, **members):
        row = {
            "address": "0x5000",
            "size": 24,
            "state": "released",
            "from": 27,
            "until": 5200,
            "function": "malloc",
            "call": 8,
            "site": "0x7f0000401010",
            "site_module": 0,
            "site_offset": "0x1010",
            "end_function": "free",
            "end_site": "0x7f1000000020",
            "end_site_module": 1,
            "end_site_offset": "0x20",
            "inherited": False,
            "database_site": "0x401000",
            "database_end_site": None,
            "there": True,
            "offset": 16,
        }
        row.update(members)
        functions = [{"name": name, "calls": calls} for name, calls in names or [("malloc", 1)]]
        return {"rows": [row] if row["address"] else [], "functions": functions}

    def text(self, **members):
        return allocations.owner_text(self.answer(**members), locate, MODULES)

    def test_owner(self):
        self.assertEqual(
            self.text(),
            "Block of 24 bytes at offset 0x10 · malloc in main at event 8"
            " · released by free in base.dll+0x20 at event 5,200",
        )
        self.assertTrue(self.text(offset=0).startswith("Block of 24 bytes at its start · "))
        self.assertTrue(self.text(there=False).startswith("Earlier block of 24 bytes"))
        self.assertIn("another size by free", self.text(state="resized"))
        self.assertIn("forked", self.text(inherited=True))

    def test_unknown_parts(self):
        """What the recording does not have is not left out silently."""
        nothing = {"end_function": None, "end_site": None, "end_site_module": None}
        text = self.text(state="allocated", until=None, **nothing)
        self.assertTrue(text.endswith("never released in the recording"))
        text = self.text(state="replaced", **nothing)
        self.assertTrue(text.endswith("something else was allocated here at event 5,200"))
        text = self.text(function=None, call=None, size=None, **{"from": None})
        self.assertIn("Block of unknown size", text)
        self.assertIn("does not have its allocation", text)

    def test_no_owner(self):
        names = [("free", 3), ("malloc", 2), ("malloc", 7), ("realloc", 1)]
        answer = self.answer(*names, address=None)
        text = allocations.owner_text(answer, locate, MODULES)
        self.assertEqual(text, "Not from a call of malloc, free, realloc that the recording has")
        answer["functions"] = []
        self.assertIn("names no function", allocations.owner_text(answer, locate, MODULES))
        names = [(name, 1) for name in "abcde"]
        self.assertEqual(allocations.list_functions(self.answer(*names)), "a, b, c, d, …")


class CodeTests(unittest.TestCase):
    def row(self, **members):
        row = {
            "address": "0x7fff00001000",
            "bytes": "8d4701",
            "first": 49,
            "last": 5400,
            "written_by": "instruction",
            "written": 1036,
            "site": "0x7f0000401010",
            "site_module": 0,
            "site_offset": "0x1010",
            "database_site": "0x401000",
        }
        row.update(members)
        return row

    def test_writers(self):
        def texts(has_writes=True, **members):
            row = self.row(**members)
            return (
                code_versions.writer_text(row, locate, MODULES),
                code_versions.explain_writer(row, has_writes),
            )

        self.assertEqual(texts(), ("main", "Event 1,036 wrote it."))
        self.assertEqual(texts(database_site=None)[0], "tool+0x1010")
        nothing = {"site": None, "site_module": None, "database_site": None}
        name, reason = texts(written_by="system", **nothing)
        self.assertIn("outside", name)
        self.assertIn("before event 1,036", reason)
        # What is not known differs from what was not written.
        name, reason = texts(written_by="unknown", **nothing)
        self.assertEqual(name, "Unknown")
        self.assertIn("Event 1,036 wrote something else", reason)
        nothing["written"] = None
        self.assertIn("new or shared", texts(written_by="unknown", **nothing)[1])
        self.assertIn("does not tell where", texts(written_by="no-page", **nothing)[1])
        name, reason = texts(written_by=None, **nothing)
        self.assertEqual(name, "Nothing in the recording")
        self.assertIn("no write to it", reason)
        self.assertIn("no writes to memory", texts(False, written_by=None, **nothing)[1])

    def test_ranges(self):
        self.assertEqual(code_versions.interval_text(self.row()), "49 – 5,400")
        self.assertEqual(code_versions.interval_text(self.row(last=49)), "49")
        place = code_versions.range_of(self.row())
        self.assertEqual(place, "0x7fff00001000:0x7fff00001003")
        place = code_versions.range_of(self.row(address="0xfffffffffffffff0", size=16))
        self.assertEqual(place, "0xfffffffffffffff0:0xffffffffffffffff")

    def test_summary(self):
        answer = {"count": 2, "instructions": 1200, "unplaced": 0}
        answer.update(has_writes=True, has_changes=True)
        text = code_versions.summary_text(answer, 2, "region")
        self.assertEqual(text, "2 regions · with 1,200 instructions")
        self.assertEqual(code_versions.gaps_text(answer), "")
        answer.update(count=1200, unplaced=1)
        text = code_versions.summary_text(answer, 500, "instruction")
        self.assertEqual(text, "1,200 instructions · 500 are listed")
        self.assertIn("where 1 instruction is in memory", code_versions.gaps_text(answer))
        answer["has_changes"] = False
        self.assertIn("what the system wrote", code_versions.gaps_text(answer))
        answer["has_writes"] = False
        self.assertIn("no writes", code_versions.gaps_text(answer))
        self.assertEqual(len(code_versions.gaps_text(answer).splitlines()), 2)


class ValueTests(unittest.TestCase):
    def test_calls(self):
        rows = [{"event": at, "invocation": number} for at, number in enumerate([3, 4, 3, None])]
        groups = values.group_by_call(rows)
        self.assertEqual([number for number, _ in groups], [3, 4, None])
        self.assertEqual([row["event"] for row in groups[0][1]], [0, 2])


if __name__ == "__main__":
    unittest.main()
