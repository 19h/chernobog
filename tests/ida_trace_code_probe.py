"""Use the window about changed code in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, and at best one that writes code. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_code_probe.py
"""

import json
import os
import sys
import time

import ida_kernwin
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

from chernobog_trace import actions, ask, code_versions
from chernobog_trace.widgets import ROLE, items_of


def say(text):
    print("[chernobog][trace-code] " + text)


def data_of(item):
    return item.data(0, ROLE)


def listed(window):
    return [data_of(item) for item in items_of(window.table)]


def press(menu, text):
    found = [action for action in menu.actions() if action.text() == text]
    require(found, "the menu has %s: %s" % (text, [action.text() for action in menu.actions()]))
    require(found[0].isEnabled(), "%s can be used" % text)
    found[0].trigger()


def is_enabled(menu, text):
    return next(action for action in menu.actions() if action.text() == text).isEnabled()


def choose(window, name):
    index = window.views.findData(name)
    window.views.setCurrentIndex(index)
    window.views.activated.emit(index)


def check_views(window):
    """Every way to list code has the rows that scripts get, too."""
    counts = []
    for name, _title in code_versions.VIEWS:
        choose(window, name)
        answer = ask("code", 0, limit=500, **code_versions.OPTIONS[name])
        require(listed(window) == answer["rows"], "the rows of %s" % name)
        require("{:,} ".format(answer["count"]) in window.state.text(), window.state.text())
        require(window.more.isEnabled() == (answer["next"] is not None), "whether there is more")
        for item in items_of(window.table):
            row = data_of(item)
            require(item.text(0) and item.text(1) and item.text(2), "texts of %s" % row)
            require(bool(item.text(3)) == (row["written"] is not None), "when it was written")
            require(item.toolTip(2), "more about what wrote it")
        take_picture(window.parent, "code-" + name)
        counts.append(answer["count"])
    return counts


def check_row(module, window, item):
    """What a row and its menu do."""
    window.table.setCurrentItem(item)
    row = data_of(item)
    require(row["address"] in window.details.text(), window.details.text())
    window.open_item(item)
    wait_until(lambda: window.event["event"] == row["first"], "the first execution")
    require(window.selected() == row, "the row is still selected")
    press(window.make_menu(), "Go to the last execution")
    wait_until(lambda: window.event["event"] == row["last"], "the last execution")
    menu, name = window.make_menu(), "Go to what wrote it"
    require(is_enabled(menu, name) == (row["written"] is not None), "whether that is known")
    if row["written"] is not None:
        press(menu, name)
        wait_until(lambda: window.event["event"] == row["written"], "what wrote it")
    for name, address in (
        ("Show the code in the disassembly", "database_address"),
        ("Show what wrote it in the disassembly", "database_site"),
    ):
        menu = window.make_menu()
        require(is_enabled(menu, name) == (row[address] is not None), name)
        if row[address]:
            press(menu, name)
            require(ida_kernwin.get_screen_ea() == int(row[address], 16), "its place")
    press(window.make_menu(), "Copy as JSON")
    require(json.loads(QtWidgets.QApplication.clipboard().text()) == row, "the copy")


def check_versions(module, window, item):
    """All instructions at the addresses of a row, and its memory."""
    window.table.setCurrentItem(item)
    row = data_of(item)
    press(window.make_menu(), "Memory at this address")
    memory = module.memory
    wait_until(lambda: memory.memory is not None, "memory: " + memory.message.text())
    require(memory.first == int(row["address"], 16), "the memory of the code")
    module.open_code()
    press(window.make_menu(), "All versions of this code")
    place = code_versions.range_of(row)
    wanted = ask("code", 0, unchanged=True, recorded_address=place, limit=500)["rows"]
    require(row["process"] is None or listed(window), "the versions")
    require(all(one in wanted for one in listed(window)), "only code at %s" % place)
    require("Only the code at" in window.filtered.text(), window.filtered.text())
    take_picture(window.parent, "code-versions")
    window.clears.click()
    require(not window.filtered.text() and not window.clears.isEnabled(), "all code again")
    return len(wanted)


def check_actions(module, window):
    """The menu of the disassembly, for code that was never changed, too."""
    explained = []
    actions.explain = explained.append
    do = actions.CodeActions(module.hub, module)
    row = ask("events", 0, program=True, limit=1)["rows"][0]
    address = int(row["database_address"], 16)
    spot = type("Spot", (), dict(address=address, variable=None, register=None, data=None))
    do.show_code(spot)
    wait_until(lambda: window.filtered.text(), "the code: %s" % explained)
    rows = listed(window)
    require(rows and rows[0]["database_address"] == "%#x" % address, "the code: %s" % rows)
    window.clears.click()


def check_speed(module, window):
    count = ask("status", 0)["details"]["instructions"]
    times = []
    for number in range(10):
        module.hub.shown_event = (window.number, count * number // 10)
        start = time.perf_counter()
        window.refresh()
        window.parent.repaint()
        times.append(1000 * (time.perf_counter() - start))
    middle = sorted(times)[len(times) // 2]
    say("showing an event takes %.1f ms" % middle)
    require(middle < 250, "showing an event takes %.1f ms" % middle)


def use_window():
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.CODE_ACTION), "the action does not work")
    window = module.code
    wait_until(window.parent.isVisible, "the window")
    require("No recording" in window.message.text(), window.message.text())
    ask("import", recording, temporary=True)
    hub = module.hub
    hub.refresh()
    wait_until(hub.current_event, "the recording")
    if ask("status", 0)["mapping"] == "ambiguous":
        ask("select", 0, all_spaces=True)
        hub.refresh()
    wait_until(lambda: window.loaded, "the code: " + window.message.text())
    counts = check_views(window)
    check_buttons(window.parent)
    check_beside_code(window.parent)
    check_apart(window.parent, [window.views, window.table, window.state, window.details])
    versions = 0
    for name in ("instructions", "regions"):
        choose(window, name)
        for index in range(min(window.table.topLevelItemCount(), 9)):
            check_row(module, window, window.table.topLevelItem(index))
        if items_of(window.table):
            versions = check_versions(module, window, window.table.topLevelItem(0))
    check_actions(module, window)
    check_speed(module, window)
    say("%d regions, %d instructions, %d changed, %d in the first region" % (*counts, versions))

    ask("detach", 0)
    hub.refresh()
    require("No recording" in window.message.text(), window.message.text())
    require(not items_of(window.table) and not window.details.text(), "nothing old stays")
    # As when IDA closes the database.
    del module
    QtCore.QCoreApplication.processEvents()
    require(not hub.widgets, "all windows are closed")


run_when_shown(use_window, "trace-code")
