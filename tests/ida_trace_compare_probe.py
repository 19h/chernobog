"""Use the window that compares recordings in the graphical IDA.

The input of IDA is a program that ran in the recordings that CHERNOBOG_TRACE_PROBE and
CHERNOBOG_TRACE_OTHER name, with different arguments. CHERNOBOG_VIEW_MODULE is the file of
the companion. With CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=a.rxt
        --set CHERNOBOG_TRACE_OTHER=b.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_compare_probe.py
"""

import json
import os
import sys

import ida_hexrays
import ida_kernwin
import ida_lines
import idc
from PySide6 import QtCore, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_beside_code,
    check_buttons,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait_until,
)

from chernobog_trace import actions, ask, comparison
from chernobog_trace.places import function_range, function_start, location_text
from chernobog_trace.widgets import ROLE, items_of

other = os.environ["CHERNOBOG_TRACE_OTHER"]
TABLES = [name for name, _, _ in comparison.TABLES]


def say(text):
    print("[chernobog][trace-compare] " + text)


def data_of(item):
    return item.data(0, ROLE)


def listed(window):
    return [data_of(item) for item in items_of(window.table)]


def texts_of(item):
    return [item.text(column) for column in range(item.treeWidget().columnCount())]


def find_entry(menu, text):
    found = [action for action in menu.actions() if action.text() == text]
    require(found, "the menu has %s: %s" % (text, [action.text() for action in menu.actions()]))
    return found[0]


def press(menu, text):
    entry = find_entry(menu, text)
    require(entry.isEnabled(), "%s can be used" % text)
    entry.trigger()


def open_table(window, name):
    window.open_table(name)
    wait_until(lambda: window.loaded, "%s: %s" % (name, window.message.text()))


def check_tables(window):
    """Every table has the rows that scripts get, too."""
    counts = {}
    for name in TABLES[1:]:
        open_table(window, name)
        has_all = window.shows_same.isEnabled()
        options = {"show": name, "against": 2}
        if has_all:
            options["limit"] = 500
        if name == "code":
            options["ranges"] = True
        answer = ask("compare", 1, **options)
        require(listed(window) == answer["rows"], "the rows of %s" % name)
        require(window.more.isEnabled() == (answer["next"] is not None), "whether there is more")
        for item in items_of(window.table):
            row, texts = data_of(item), texts_of(item)
            require(len(texts) == len(comparison.COLUMNS[name]), "the columns of %s" % name)
            require(texts[0], "a text for %s" % row)
            for index in range(item.childCount()):
                value = texts_of(item.child(index))
                require(value[1] and (value[3] or value[4]), "a value: %s" % value)
        require(answer["rows"], "something differs in %s" % name)
        take_picture(window.parent, "compare-" + name)
        counts[name] = answer.get("count", len(answer["rows"]))
    return counts


def check_overview(window):
    open_table(window, "summary")
    summary = ask("compare", 1, against=2)
    rows = {data_of(item): texts_of(item) for item in items_of(window.table)}
    require(list(rows) == TABLES[1:-1], "a row for each table: %s" % list(rows))
    changed = summary["branches"]
    different = sum(changed[name] for name in ("more", "less", "only_a", "only_b", "other"))
    require(rows["branches"][1] == "{:,}".format(different), "branches: %s" % rows["branches"])
    for side in ("a", "b"):
        count = "{:,}".format(summary[side]["instructions"])
        require(count in window.facts.text(), window.facts.text())
    require(window.first.isVisible(), "the executions part")
    # The text of a row opens its table.
    item = next(item for item in items_of(window.table) if data_of(item) == "calls")
    window.table.setCurrentItem(item)
    window.open_item(item)
    require(window.name() == "calls" and listed(window), "the table of a row")
    open_table(window, "summary")
    take_picture(window.parent, "compare-summary")
    return summary


def check_divergence(window, summary):
    divergence = summary["path"]["divergence"]
    open_table(window, "summary")
    window.first.click()
    wait_until(lambda: window.hub.shown_event == (1, divergence["a_last"]), "the last event")
    # It can be in a library.
    if divergence["database_address"]:
        address = int(divergence["database_address"], 16)
        require(ida_kernwin.get_screen_ea() == address, "the code of the divergence")


def check_events(module, window):
    """The menu goes to the events of both recordings."""
    for name in ("code", "path", "values"):
        open_table(window, name)
        for item in items_of(window.table)[:5]:
            window.table.setCurrentItem(item)
            row = data_of(item)
            for side, number in (("a", 1), ("b", 2)):
                text = "Go to it in %s" % side.upper()
                require(
                    find_entry(window.make_menu(), text).isEnabled()
                    == (row[side + "_event"] is not None),
                    "whether %s has %s" % (side, row),
                )
                if row[side + "_event"] is None:
                    continue
                press(window.make_menu(), text)
                wanted = (number, row[side + "_event"])
                wait_until(lambda: window.hub.shown_event == wanted, "event %s" % (wanted,))
                wait_until(lambda: module.timeline.number == number, "the timeline")
            if name == "path":
                continue
            address = row["database_address"]
            entry = "Show in the disassembly"
            require(find_entry(window.make_menu(), entry).isEnabled() == bool(address), entry)
            if address:
                press(window.make_menu(), entry)
                require(ida_kernwin.get_screen_ea() == int(address, 16), "the code of a row")
    # The first event of one value.
    item = next(item for item in items_of(window.table) if item.childCount())
    item.setExpanded(True)
    window.table.setCurrentItem(item.child(0))
    value = data_of(item.child(0))
    side, number = ("a", 1) if value["a"] else ("b", 2)
    press(window.make_menu(), "Go to the first event with this value in %s" % side.upper())
    wait_until(lambda: window.hub.shown_event == (number, value[side + "_event"]), "a value")
    press(window.make_menu(), "Copy as JSON")
    copied = json.loads(QtWidgets.QApplication.clipboard().text())
    require(copied == value, "the copy: %s" % copied)


def check_choices(window):
    """Everything, the order, a place, the other way round, and parts."""
    open_table(window, "branches")
    before = listed(window)
    window.is_ranked.setChecked(True)
    ranked = listed(window)
    require(sorted(map(str, before)) == sorted(map(str, ranked)), "the same rows")
    shares = [abs(row["a_share"] - row["b_share"]) for row in ranked]
    # The answers have rounded numbers.
    is_sorted = all(one > another - 0.003 for one, another in zip(shares, shares[1:]))
    require(is_sorted, "the greatest first: %s" % shares)
    window.is_ranked.setChecked(False)
    window.shows_same.setChecked(True)
    require(len(listed(window)) > len(before), "also those that are the same")
    window.shows_same.setChecked(False)
    require(listed(window) == before, "only the others again")

    address = int(before[0]["database_address"], 16)
    name = location_text(function_start(address))
    window.show_place(name)
    here = ask("compare", 1, against=2, show="branches", address=function_range(address))["rows"]
    require(listed(window) == here and here, "only %s" % name)
    window.show_place("no such place")
    require("not an address" in window.message.text(), window.message.text())
    require(not listed(window), "nothing old stays")
    window.show_place("")

    window.swap()
    opposite = {"more": "less", "less": "more", "only-a": "only-b", "only-b": "only-a"}
    wanted = [opposite.get(row["change"], row["change"]) for row in before]
    require([row["change"] for row in listed(window)] == wanted, "the other way round")
    window.swap()
    require(listed(window) == before, "as it was before")

    # Parts of the recordings.
    window.bars["a"].show_part("events", "")
    window.apply()
    require("Choose the events of A" in window.message.text(), window.message.text())
    window.bars["a"].show_part("events", ":100")
    window.apply()
    require("100 instructions" in window.facts.text(), window.facts.text())
    window.bars["a"].show_part("call", "some")
    window.apply()
    require("not a number" in window.message.text(), window.message.text())
    window.bars["a"].show_part("", "")
    window.apply()
    open_table(window, "path")
    row = next(row for row in listed(window) if row["a_call"] and row["b_call"])
    for item in items_of(window.table):
        if data_of(item) == row:
            window.table.setCurrentItem(item)
    press(window.make_menu(), "Compare only these invocations")
    wanted = ask("compare", 1, against=2, show="path", a_call=row["a_call"], b_call=row["b_call"])
    wait_until(lambda: window.loaded, "the calls: " + window.message.text())
    require(listed(window) == wanted["rows"], "only two invocations")
    window.choose((1, 2))


def check_types(window):
    """With the type of a function, its arguments have names, and others are gone."""
    rows = ask("compare", 1, against=2, show="values")["rows"]
    place = next(row["database_address"] for row in rows if row["database_address"])
    address = int(place, 16)
    open_table(window, "values")
    window.show_place(place)
    require("argument 1" in texts_of(window.table.topLevelItem(0))[1], "an unknown argument")
    window.table.setCurrentItem(items_of(window.table)[-1])
    require(idc.SetType(address, "int checked(int first, char *second);"), "a new type")
    wait_until(lambda: "first" in texts_of(window.table.topLevelItem(0))[1], "the new type")
    names = {texts_of(item)[1] for item in items_of(window.table)}
    require(names <= {"first", "second", "result"}, "the arguments: %s" % names)
    require("Its type is" in window.details.text(), window.details.text())
    window.show_place("")


def check_groups(window):
    """All recordings with a tag are one side."""
    for number in (1, 2):
        ask("describe", number, tags=["runs"])
    window.hub.refresh()
    open_table(window, "branches")
    require(window.bars["b"].recordings.choose({"tag": "runs"}), "the tag can be chosen")
    window.apply()
    require("in 2 recordings" in window.facts.text(), window.facts.text())
    require(not listed(window), "a group that has A does not differ from it")
    window.shows_same.setChecked(True)
    rows = listed(window)
    require(any(row["change"] == "varies" for row in rows), "some vary: %s" % rows[:1])
    take_picture(window.parent, "compare-group")
    # Another table has the numbers of the recordings of a group.
    open_table(window, "functions")
    row = next(row for row in listed(window) if row["b_parts"] == 2)
    window.go_to("b", row, row["b_event"])
    wanted = ([1, 2][row["b_part"]], row["b_event"])
    wait_until(lambda: window.hub.shown_event == wanted, "an event of a group")
    window.shows_same.setChecked(False)


def check_same(window):
    """A recording does not differ from itself."""
    window.choose((1, 1))
    open_table(window, "summary")
    require("ran the same" in window.facts.text(), window.facts.text())
    require(not window.first.isVisible(), "nothing parts")
    for item in items_of(window.table):
        require(item.text(1) in ("0", "?"), "a difference: %s" % texts_of(item))
    window.choose((1, 2))


def check_other_ways(module, window):
    """The list of recordings, the code and the calls lead to the comparison."""
    manager = module.open_manager()
    wait_until(lambda: manager.recording, "the manager")
    check_buttons(manager.parent)
    manager.table.setCurrentItem(manager.table.topLevelItem(1))
    wait_until(lambda: manager.selected == 2, "the other recording")
    window.choose((2, 2))
    manager.compare_button.click()
    require(window.sides == [[1], [2]], "the selected one is B: %s" % (window.sides,))

    explained = []
    actions.explain = explained.append
    row = ask("compare", 1, against=2, show="branches")["rows"][0]
    address = int(row["database_address"], 16)
    spot = type("Spot", (), dict(address=address, variable=None, register=None, data=None))
    actions.CodeActions(module.hub, module).show_differences(spot)
    require(not explained and listed(window), "the function here: %s" % explained)
    require(window.name() == "branches" or window.name() == "code", window.name())
    window.show_place("")

    calls = module.open_calls()
    wait_until(lambda: calls.invocations(), "the calls: " + calls.message.text())
    item = items_of(calls.callers)[-1]
    menu = calls.make_menu(data_of(item))
    press(menu, "Compare it as B")
    require(window.bars["b"].state()[1] == "call", "the invocation: %s" % window.message.text())
    window.choose((1, 2))


def check_notes(module, window):
    """The pseudocode tells what differs between the sides, also when they change."""
    if not ida_hexrays.init_hexrays_plugin():
        return
    rows = ask("compare", 1, against=2, show="branches")["rows"]
    place = next(row["database_address"] for row in rows if row["database_address"])
    function = function_start(int(place, 16))
    opened = ida_hexrays.open_pseudocode(function, 0)

    def text():
        return [ida_lines.tag_remove(line.line) for line in opened.cfunc.get_pseudocode()]

    def check(number, **sides):
        settings = ask("annotations")
        require(not settings["problem"], "the notes: %s" % settings["problem"])
        wanted = ask("notes", number, function=function, mode="differential", **sides)
        for name in ("a_recordings", "b_recordings"):
            require(settings[name] == wanted[name], "%s: %s" % (name, settings[name]))
        notes = {line["line"]: "  // " + line["text"] for line in wanted["lines"]}
        lines = [line + notes.get(at, "") for at, line in enumerate(plain)]
        wait_until(lambda: text() == lines, "the notes %s" % sides)
        return notes

    def end_of(note):
        return note.replace("A ", "").replace("B ", "")

    module.choose_notes("off")
    plain = text()
    require(not any("  // " in line for line in plain), "no notes")
    window.choose((1, 2))
    window.annotate.click()
    notes = check(1, against=2)
    require(any("A " in note and "B " in note for note in notes.values()), "%s" % notes)
    window.swap()
    swapped = check(2, against=1)
    require(set(swapped) == set(notes) and swapped != notes, "the other way round")
    window.bars["a"].show_part("events", ":100")
    window.bars["a"].changed.emit()
    check(2, against=1, a_events=":100")
    # The rows of the window say nothing about the notes.
    version = ask("list")["revision"]
    open_table(window, "code")
    window.show_place("")
    require(ask("list")["revision"] == version, "another table does not change the notes")
    window.choose((1, 1))
    notes = check(1, against=1)
    require(all("no difference" in note for note in notes.values()), "itself: %s" % notes)
    # Without the window, it is the active recording and the next one.
    module.comparison = None
    module.choose_notes("differential")
    module.comparison = window
    check(1, against=2)
    window.choose((1, 2))
    module.choose_notes("off")
    wait_until(lambda: text() == plain, "no notes any more")


def use_window():
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.COMPARE_ACTION), "the action does not work")
    window = module.comparison
    wait_until(window.parent.isVisible, "the window")
    require("No recording" in window.message.text(), window.message.text())
    for path in (recording, other):
        ask("import", path, temporary=True)
    hub = module.hub
    for number in (1, 2):
        ask("status", number, wait=60000)
        if ask("status", number)["mapping"] == "ambiguous":
            ask("select", number, all_spaces=True, keep_active=True)
    window.has_choices = False
    hub.refresh()
    wait_until(lambda: window.loaded, "the overview: " + window.message.text())
    require(window.sides == [[1], [2]], "the active one is A: %s" % (window.sides,))
    summary = check_overview(window)
    check_buttons(window.parent)
    check_beside_code(window.parent)
    parts = [*window.bars.values(), window.tabs, window.place, window.table, window.state]
    check_apart(window.parent, parts)
    counts = check_tables(window)
    check_divergence(window, summary)
    check_events(module, window)
    check_choices(window)
    check_types(window)
    check_groups(window)
    check_same(window)
    check_other_ways(module, window)
    check_notes(module, window)
    say(", ".join("%s %d" % entry for entry in counts.items()))

    for number in (1, 2):
        ask("detach", number)
    hub.refresh()
    require("No recording" in window.message.text(), window.message.text())
    require(not items_of(window.table) and not window.facts.text(), "nothing old stays")
    # As when IDA closes the database.
    del module
    QtCore.QCoreApplication.processEvents()
    require(not hub.widgets, "all windows are closed")


run_when_shown(use_window, "trace-compare")
