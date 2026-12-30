"""Use the window for coverage in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, and at best also in another one that CHERNOBOG_TRACE_OTHER names.
CHERNOBOG_VIEW_MODULE is the file of the companion. With CHERNOBOG_VIEW_PICTURES,
pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_TRACE_OTHER=other.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_coverage_probe.py
"""

import collections
import os
import sys
import time

import ida_bytes
import ida_kernwin
import ida_name
from PySide6 import QtCore, QtGui, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_beside_code,
    check_buttons,
    place,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait,
    wait_until,
)

from chernobog_trace import ask, coverage, coverage_look
from chernobog_trace.widgets import CHECKED, ROLE, UNCHECKED, items_of

other = os.environ.get("CHERNOBOG_TRACE_OTHER")


def choose(box, data):
    """Like somebody who chooses an entry of a list."""
    at = box.findData(data)
    require(at >= 0, "there is no entry for %s" % data)
    require(box.model().item(at).isEnabled(), "%s is possible" % data)
    box.setCurrentIndex(at)
    box.activated.emit(at)


def choose_options(box, options):
    require(options in box.entries, "there is no entry for %s" % options)
    at = box.entries.index(options)
    box.setCurrentIndex(at)
    box.activated.emit(at)


def type_text(edit, text):
    edit.setText(text)
    edit.editingFinished.emit()


def shown(window):
    return window.table.functions.shown


def check_answer(window, number, **options):
    """The window has the same functions as an answer, and the colors are those as well."""
    require(not window.message.text(), "a message: " + window.message.text())
    wanted = ask("coverage", number, functions=True, limit=1000000, **options)
    rows = {row["address"]: row["executions"] for row in wanted["rows"]}
    found = {row["address"]: row["executions"] for row in shown(window)}
    require(rows == found and rows, "%d functions instead of %d" % (len(found), len(rows)))
    counts = ask("coverage", number, count=True, **options)["coverage"]
    count = coverage.count_text(counts["addresses"], "instruction")
    require(window.summary.text().startswith(count), "a summary: " + window.summary.text())
    answer = ask("overlay")
    if window.colors_button.isChecked():
        require(answer["shown"], "the colors: %s" % answer["problem"])
        for name in ("addresses", "executions", "retired"):
            found = answer["coverage"][name]
            require(found == counts[name], "%s: %s, not %s" % (name, found, counts[name]))
    else:
        require(not answer["wanted"], "there are no colors")
    return counts


def check_table(window):
    table = window.table
    model = table.functions
    shares = [coverage.share(row) for row in shown(window)]
    require(shares == sorted(shares, reverse=True), "first come functions with high coverage")
    texts = [model.data(model.index(0, column)) for column in range(model.columnCount())]
    row = shown(window)[0]
    address = int(row["address"], 16)
    require(texts[0] == ida_name.get_short_name(address), "the name: %s" % texts)
    require(texts[1] == row["address"] and texts[2].endswith("%"), "the texts: %s" % texts)
    for column, key in ((6, "executions"), (1, None)):
        table.sortByColumn(column, QtCore.Qt.SortOrder.AscendingOrder)
        values = [row[key] if key else int(row["address"], 16) for row in shown(window)]
        require(values == sorted(values), "in the order of column %d" % column)

    # The row that is selected stays selected.
    chosen = shown(window)[len(shown(window)) // 2]
    table.selectRow(len(shown(window)) // 2)
    before = len(shown(window))
    window.shows_all.setChecked(True)
    total = ask("coverage", 0, functions=True, unobserved=True, limit=1000000)
    require(len(shown(window)) == len(total["rows"]) >= before, "all functions")
    row = shown(window)[table.currentIndex().row()]
    require(row["address"] == chosen["address"], "another function is selected")
    take_picture(window.parent, "coverage-all")
    window.shows_all.setChecked(False)
    require(len(shown(window)) == before, "only those that ran")

    window.wanted.setText(chosen["address"].upper().replace("0X", "0x"))
    require([row["address"] for row in shown(window)] == [chosen["address"]], "one address")
    window.wanted.setText("there is no such function")
    require(not shown(window), "nothing has this name")
    window.wanted.setText("")
    require(len(shown(window)) == before, "all of them again")

    # Two ways to the disassembly, and one to the timeline.
    at = shown(window).index(next(row for row in shown(window) if row is not shown(window)[0]))
    address = int(shown(window)[at]["address"], 16)
    table.doubleClicked.emit(model.index(at, 0))
    require(ida_kernwin.get_screen_ea() == address, "the function in the disassembly")
    table.selectRow(0)
    for kind in (QtCore.QEvent.Type.ShortcutOverride, QtCore.QEvent.Type.KeyPress):
        event = QtGui.QKeyEvent(
            kind, QtCore.Qt.Key.Key_Return, QtCore.Qt.KeyboardModifier.NoModifier
        )
        QtWidgets.QApplication.sendEvent(table, event)
    address = int(shown(window)[0]["address"], 16)
    require(ida_kernwin.get_screen_ea() == address, "the function of the selected row")
    check_beside_code(window.parent)


def check_timeline(module, window):
    """From a function to its executions, and from there to a part of the recording."""
    row = next(row for row in shown(window) if row["entries"])
    window.show_events(row)
    timeline = module.timeline
    require(timeline is not None and timeline.table.has_rows(), "the timeline has rows")
    events = [entry.event for entry in timeline.table.timeline.rows if not entry.happening]
    start, end = int(row["address"], 16), int(row["address"], 16) + row["size"]
    inside = [start <= int(event["database_address"], 16) < end for event in events]
    require(any(inside), "events of the function")
    first = events[0]["event"]
    check_beside_code(timeline.parent)
    # Both have the same place.
    module.open_coverage()
    check_beside_code(window.parent)
    choose(window.sources, "interval")
    require("choose a window" in window.message.text().lower(), window.message.text())
    require(not shown(window) and not window.summary.text(), "nothing before that")
    window.use_current(window.first, 0)
    require(window.first.text() == str(first), "the current event")
    type_text(window.end, "{:,}".format(first + 5000))
    check_answer(window, 0, events="%d:%d" % (first, first + 5000))
    type_text(window.end, "nonsense")
    require("nonsense" in window.message.text(), "a wrong number: " + window.message.text())
    require(not shown(window), "no functions for a wrong number")
    type_text(window.end, str(first + 5000))
    require(shown(window), "and again")


def check_contexts(window):
    choose(window.sources, "context")
    require("process" in window.message.text(), "one has to choose: " + window.message.text())
    entries = [options for options in window.contexts.entries if options]
    require(entries, "there are threads")
    usable = 0
    for options in entries[:6]:
        choose_options(window.contexts, options)
        if shown(window):
            check_answer(window, 0, **options)
            usable += 1
        else:
            require("0 instructions" in window.summary.text(), window.summary.text())
    require(usable, "the program ran in some of them")
    print("[chernobog][trace-coverage] %d of %d contexts" % (usable, len(entries[:6])))


def check_look(window):
    look = window.look
    for colors in ("observed", "first", "frequency"):
        choose(look.colors, colors)
        answer = ask("overlay")
        require(answer["look"]["colors"] == colors, "the colors: %s" % answer["look"])
        title, entries = coverage.legend(answer)
        for text, _ in entries:
            wanted = text.replace(" ", "&nbsp;")
            require(wanted in window.legend.text(), "%s: %s" % (text, window.legend.text()))
        is_scale = colors != "observed"
        require(look.palettes.isVisible() == is_scale, "a palette for %s: %s" % (colors, is_scale))
        take_picture(window.parent, "coverage-" + colors)
        check_layout(window)
    choose(look.palettes, "cividis")
    require(ask("overlay")["look"]["palette"] == "cividis", "another palette")
    look.use_own(["#202060", "#ffe060"])
    require(ask("overlay")["look"]["stops"] == ["#202060", "#ffe060"], "own colors")
    require(look.palettes.currentText() == "Own colors", look.palettes.currentText())
    look.opacity.setValue(55)
    require(ask("overlay")["look"]["opacity"] == 55, "an opacity")
    look.opacity.setValue(0)
    require(ask("overlay")["look"]["automatic"], "an automatic opacity")
    look.opacity.setValue(60)
    look.views["pseudocode"].click()
    views = ask("overlay")["look"]["views"]
    require(views == ["disassembly", "functions"], "the windows: %s" % views)
    stored = coverage_look.stored_look()
    require(stored == look.look() and stored["opacity"] == 60, "the choice is kept: %s" % stored)


def check_several(module, window, numbers):
    """Two recordings of the same program."""
    first, second = numbers
    choose(window.sources, "any")
    require(window.recordings.isVisible(), "the list of recordings")
    items = {item.data(0, ROLE): item for item in items_of(window.recordings)}
    require(list(items) == numbers, "the recordings: %s" % list(items))
    order = window.look.colors.model().item(window.look.colors.findData("first"))
    require(not order.isEnabled(), "events of several recordings have no order")
    union = check_answer(window, 0, recordings=numbers)
    take_picture(window.parent, "coverage-several")
    check_layout(window)
    # The timeline takes a recording in which the function ran.
    known = {row["address"] for row in ask("coverage", first, functions=True)["rows"]}
    row = next((row for row in shown(window) if row["address"] not in known), None)
    require(row is not None, "a function only ran in the other recording")
    window.show_events(row)
    require(module.timeline.number == second, "the other recording")
    require(module.timeline.table.has_rows(), "its executions")
    module.open_coverage()
    choose(window.sources, "every")
    shared = check_answer(window, 0, recordings=numbers, shared=True)
    choose(window.sources, "only")
    require("unchecked" in window.message.text(), "one is too much: " + window.message.text())
    items[second].setCheckState(0, UNCHECKED)
    require(order.isEnabled(), "one recording has an order")
    only_first = check_answer(window, first, without=[second])
    items[second].setCheckState(0, CHECKED)
    items[first].setCheckState(0, UNCHECKED)
    only_second = check_answer(window, second, without=[first])
    parts = [part["addresses"] for part in (shared, only_first, only_second)]
    require(sum(parts) == union["addresses"], "%s and %s" % (parts, union["addresses"]))
    print("[chernobog][trace-coverage] in both, only in one: %s" % parts)
    items[second].setCheckState(0, UNCHECKED)
    require("at least one" in window.message.text(), "none is checked: " + window.message.text())
    items[first].setCheckState(0, CHECKED)
    choose(window.sources, "any")
    check_answer(window, first)
    # What is checked stays so when the list is filled again.
    ask("describe", second, tags=["again"])
    window.hub.refresh()
    states = [item.checkState(0) for item in items_of(window.recordings)]
    require(states == [CHECKED, UNCHECKED], "the marks: %s" % states)


def check_changes(window):
    """The window follows the recordings and the bytes of the database."""
    choose(window.sources, "active")
    row = next(row for row in shown(window) if row["entries"])
    address = int(row["address"], 16)
    value = ida_bytes.get_byte(address)
    ida_bytes.patch_byte(address, value ^ 0xFF)

    def find():
        return next(entry for entry in shown(window) if entry["address"] == row["address"])

    wait_until(lambda: find()["different"] == row["different"] + 1, "the other byte")
    require("other code" in window.summary.text(), window.summary.text())
    ida_bytes.patch_byte(address, value)
    wait_until(lambda: find()["different"] == row["different"], "the byte as it was")
    ask("select", 0, events=":2000")
    window.hub.refresh()
    require(window.summary.text(), "a summary for a smaller scope")
    ask("select", 0, everything=True)
    if ask("status", 0)["mapping"] == "ambiguous":
        ask("select", 0, all_spaces=True)
    window.hub.refresh()
    require(find() == row, "everything again")


def check_background():
    """Most of the list of functions has the color that is used as its background."""
    widget = ida_kernwin.find_widget("Functions") or ida_kernwin.find_widget("Functions window")
    ida_kernwin.activate_widget(widget, True)
    wait(200)
    picture = ida_kernwin.PluginForm.FormToPyQtWidget(widget).grab().toImage()
    colors = collections.Counter(
        picture.pixelColor(x, y).name()
        for x in range(0, picture.width(), 3)
        for y in range(0, picture.height(), 3)
    )
    found = coverage_look.usual_background()
    require(colors.most_common(1)[0][0] == found, "%s: %s" % (found, colors.most_common(3)))


def check_layout(window):
    QtWidgets.QApplication.processEvents()
    check_buttons(window.parent)
    parts = [window.sources, window.colors_button, window.look, window.legend, window.table]
    parts += [window.wanted, window.shows_all, window.recordings, window.summary, window.message]
    check_apart(window.parent, parts)


def use_window():
    os.makedirs(place, exist_ok=True)
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.COVERAGE_ACTION), "the action does not work")
    window = module.coverage
    wait_until(window.parent.isVisible, "the window")
    window.parent.window().resize(1500, 950)
    QtWidgets.QApplication.processEvents()
    require("no recording" in window.message.text().lower(), window.message.text())
    require(not shown(window) and not window.colors_button.isChecked(), "nothing is there")
    check_background()
    take_picture(window.parent, "coverage-empty")
    window.table.setMinimumHeight(250)

    numbers = [
        ask("import", path, temporary=True)["recording"] for path in (recording, other) if path
    ]
    for number in numbers:
        if ask("status", number, wait=60000)["mapping"] == "ambiguous":
            ask("select", number, all_spaces=True)
    ask("select", numbers[0])
    start = time.perf_counter()
    window.hub.refresh()
    print(
        "[chernobog][trace-coverage] %d functions after %.1f ms"
        % (len(shown(window)), 1000 * (time.perf_counter() - start))
    )
    check_answer(window, 0)
    take_picture(window.parent, "coverage")
    check_layout(window)
    check_table(window)

    # Colors without a window for them, and with it.
    window.colors_button.click()
    require(ask("overlay")["shown"], "the colors")
    check_answer(window, 0)
    require(ida_kernwin.process_ui_action(view.COLORS_ACTION), "the other action does not work")
    require(not ask("overlay")["wanted"] and not window.colors_button.isChecked(), "no colors")
    require(not window.legend.isVisible(), "and nothing to explain")
    module.switch_colors()
    require(window.colors_button.isChecked(), "colors again")
    check_look(window)
    check_timeline(module, window)
    check_contexts(window)
    if len(numbers) > 1:
        check_several(module, window, numbers)
    check_changes(window)

    # Colors stay when the window is closed, and a new window knows them.
    window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtWidgets.QApplication.processEvents()
    require(window.is_closed and ask("overlay")["shown"], "the colors stay")
    module.switch_colors()
    require(not ask("overlay")["wanted"], "no colors without the window")
    module.switch_colors()
    look = ask("overlay")["look"]
    require(look["opacity"] == 60 and look["stops"] == ["#202060", "#ffe060"], "the same look")
    module.open_coverage()
    window = module.coverage
    wait_until(window.parent.isVisible, "a new window")
    require(window.colors_button.isChecked(), "it knows about the colors")
    require(window.look.look() == coverage_look.stored_look(), "and the look")
    for number in numbers:
        ask("detach", number)
    window.hub.refresh()
    require(not shown(window) and "no recording" in window.message.text().lower(), "it is empty")
    window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtWidgets.QApplication.processEvents()


run_when_shown(use_window, "trace-coverage")
