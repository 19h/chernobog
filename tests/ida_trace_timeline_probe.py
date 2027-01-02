"""Use the timeline of a recording in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names. CHERNOBOG_VIEW_MODULE is the file of the companion. With
CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_timeline_probe.py
"""

import json
import os
import random
import sys
import time

import ida_funcs
import ida_hexrays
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
    click,
    place,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait,
    wait_until,
)

from chernobog_trace import ask, places
from chernobog_trace import timeline_table as columns
from chernobog_trace.dialogs import BookmarkDialog
from chernobog_trace.timeline import rows_of

Key = QtCore.Qt.Key
Modifier = QtCore.Qt.KeyboardModifier
CALLS = ("call", "indirect-call")


def press(window, key, modifier=Modifier.NoModifier):
    """Like a key: at first it is offered instead of a shortcut of IDA."""
    types = QtCore.QEvent.Type
    override = QtGui.QKeyEvent(types.ShortcutOverride, key, modifier)
    override.ignore()
    QtWidgets.QApplication.sendEvent(window.table, override)
    require(override.isAccepted(), "a shortcut of IDA would take %s" % key)
    QtWidgets.QApplication.sendEvent(window.table, QtGui.QKeyEvent(types.KeyPress, key, modifier))


def current(window):
    return window.table.current[0]


def shown_rows(window):
    table = window.table
    first = table.timeline.position(table.top)
    return table.timeline.rows[first : first + table.lines()]


def check_rows(window, events, program):
    """Rows are those of the answers, with what happened between them."""
    table = window.table
    for event in events:
        # This also completes what happened.
        rows_of(event)
    require(current(window) == 0, "it begins with the first event")
    rows = shown_rows(window)
    require(rows[0].key[0] == 0, "the first rows")
    happened = [happening["kind"] for happening in events[0]["before"]]
    found = [row.happening["kind"] for row in rows if row.happening and row.key[0] == 0]
    require(found == happened[-len(found) :] and found, "what happened first: %s" % found)
    instructions = [row.event for row in table.timeline.rows if not row.happening]
    require(instructions == events[: len(instructions)], "the instructions")
    known = next(event for event in program if event["code"] == "same")
    window.go_to(known["event"])
    texts = table.texts(table.current_row())
    address = int(known["database_address"], 16)
    require(texts[columns.EVENT] == f"{known['event']:,}", "the number: %s" % texts)
    require(texts[columns.ADDRESS] == "%#x" % address, "the address: %s" % texts)
    require(texts[columns.LOCATION] == places.location_text(address), "the location: %s" % texts)
    text = places.instruction_text(known)
    require(text and texts[columns.INSTRUCTION] == text, "the instruction: %s" % texts)
    require(text != places.bytes_text(known["bytes"]), "it is not only shown as bytes: " + text)


def check_moving(window, count):
    """Keys, the wheel and the scroll bar."""
    table = window.table
    table.setFocus()
    press(window, Key.Key_Home)
    require(table.current == table.timeline.keys[0], "the first row")
    before = table.current
    for _ in range(7):
        press(window, Key.Key_Down)
    require(table.timeline.position(table.current) == 7, "seven rows further")
    for _ in range(7):
        press(window, Key.Key_Up)
    require(table.current == before, "and back")
    press(window, Key.Key_End)
    require(current(window) == count - 1, "the last event: %s" % (table.current,))
    require(shown_rows(window)[-1].key == table.timeline.keys[-1], "the last row is at the end")
    require(len(shown_rows(window)) == table.lines(), "no space below it")
    lines = table.lines()
    height = table.height()
    table.setFixedHeight(height - 3 * table.row_height)
    wait(100)
    require(table.lines() < lines, "the table is smaller")
    require(shown_rows(window)[-1].key == table.current, "the current row can still be seen")
    table.setFixedHeight(height)
    wait(100)
    press(window, Key.Key_PageUp)
    require(current(window) < count - 1, "a page back")

    bar = table.verticalScrollBar()
    top = table.top
    bar.triggerAction(QtWidgets.QAbstractSlider.SliderAction.SliderPageStepSub)
    require(table.top < top, "a page back with the scroll bar")
    require(table.current > table.top, "the current row stays where it was")
    bar.setSliderPosition(bar.maximum() // 2)
    middle = table.top[0]
    require(abs(middle - count // 2) <= count // 100 + 50, "the middle: %d" % middle)
    bar.triggerAction(QtWidgets.QAbstractSlider.SliderAction.SliderSingleStepAdd)
    require(table.timeline.position(table.top) > 0, "one row further")
    for delta, sign in ((-120, 1), (120, -1)):
        top = table.top
        center = QtCore.QPointF(table.viewport().rect().center())
        event = QtGui.QWheelEvent(
            center,
            table.viewport().mapToGlobal(center),
            QtCore.QPoint(),
            QtCore.QPoint(0, delta),
            QtCore.Qt.MouseButton.NoButton,
            Modifier.NoModifier,
            QtCore.Qt.ScrollPhase.NoScrollPhase,
            False,
        )
        QtWidgets.QApplication.sendEvent(table.viewport(), event)
        require((table.top > top) == (sign > 0) and table.top != top, "the wheel")
    row = shown_rows(window)[3]
    click(table.viewport(), QtCore.QPoint(100, 3 * table.row_height + 5))
    require(table.current == row.key, "a click on a row")


def nearest(events, start, is_forward, fits):
    """What navigation should find, or nothing when it is not in the list."""
    span = range(start + 1, len(events)) if is_forward else range(start - 1, -1, -1)
    return next((at for at in span if fits(events[at])), None)


def check_navigation(window, events):
    """Compares with a search in the list of the first events."""
    source = random.Random(3)
    searches = (
        (Key.Key_O, lambda event: lambda other: other["address"] == event["address"]),
        (Key.Key_C, lambda _event: lambda other: other["flow"] in CALLS),
    )
    compared = 0
    for _ in range(40):
        start = source.randrange(len(events))
        for key, fits in searches:
            for is_forward in (True, False):
                wanted = nearest(events, start, is_forward, fits(events[start]))
                window.go_to(start)
                modifier = Modifier.NoModifier if is_forward else Modifier.ShiftModifier
                press(window, key, modifier)
                if wanted is not None:
                    require(current(window) == wanted, "%s from %d" % (key, start))
                    compared += 1
                elif not is_forward:
                    require(current(window) == start, "there is no earlier one")
                    require("no earlier" in window.message.text(), window.message.text())
    require(compared > 40, "too few comparisons")

    # The first calls of a program can have no return in the recording.
    for call in (event["event"] for event in events if event["flow"] in CALLS):
        window.go_to(call)
        press(window, Key.Key_R)
        back = current(window)
        if back != call:
            break
        require("before the call returned" in window.message.text(), window.message.text())
    require(back != call, "the return of a call: " + window.message.text())
    press(window, Key.Key_Escape)
    require(current(window) == call, "back to the call")
    press(window, Key.Key_Return, Modifier.ControlModifier)
    require(current(window) == back, "and forward again")
    window.place.setText(f"{events[-1]['event']:,}")
    window.go_to_typed()
    require(current(window) == events[-1]["event"], "a typed number")
    window.place.setText("nonsense")
    window.go_to_typed()
    require("not the number" in window.message.text(), "a wrong number")


def check_filter(window, events):
    table, choices = window.table, window.filter
    window.go_to(events[0]["event"])
    require(choices.lists["type"].choose({"type": "call"}), "the type")
    window.apply_filter()
    calls = [row.event for row in table.timeline.rows if not row.happening]
    require(calls and all(event["flow"] in CALLS for event in calls), "only calls")
    hidden = next(event["event"] for event in events if event["flow"] not in CALLS)
    window.go_to(hidden)
    require("hide" in window.message.text(), "a hidden event: " + window.message.text())
    require(table.current[0] > hidden, "the next one that is shown")
    known = next(event for event in calls if event["database_address"])
    address = int(known["database_address"], 16)
    choices.address.setText(ida_name.get_ea_name(address) or "%#x" % address)
    choices.read_address()
    found = {row.event["database_address"] for row in table.timeline.rows}
    require(found == {known["database_address"]}, "only this address: %s" % found)
    choices.address.setText("no such name")
    choices.read_address()
    require("not an address" in window.message.text(), window.message.text())
    take_picture(window.parent, "timeline-filter")
    choices.reset.click()
    require(not choices.options() and not choices.address.text(), "no filter")
    require(choices.lists["type"].currentIndex() == 0, "all types")

    window.show_function(address)
    ranges = places.function_range(address)
    require(choices.options() == {"address": ranges}, "a function")
    require(len(table.timeline.rows) > 0, "its instructions")
    choices.clear()
    choices.set_condition("changes", "no-register")
    window.apply_filter()
    require(not table.has_rows() and "no-register" in table.placeholder, table.placeholder)
    take_picture(window.parent, "timeline-refused")
    require(len(choices.buttons) == 1, "a button for the condition")
    choices.buttons[0].click()
    require(table.has_rows() and not choices.options(), "the condition is removed")


def disassembly_address():
    found = ida_kernwin.get_custom_viewer_place(ida_kernwin.find_widget("IDA View-A"), False)
    return found[0].toea() if found else None


def pseudocode_lines(function, address):
    """The lines with something that was made from an instruction."""
    items = function.get_eamap()
    found = [items[key] for key in items.keys() if key == address]
    return [function.find_item_coords(item)[1] for item in (found[0] if found else ())]


def shown_function(address):
    """Whether the pseudocode shows the function with this address."""
    widget = ida_kernwin.find_widget("Pseudocode-A")
    shown = ida_hexrays.get_widget_vdui(widget) if widget else None
    function = ida_funcs.get_func(address)
    return bool(shown and function and shown.cfunc.entry_ea == function.start_ea)


def check_following(window, events):
    """Other windows of IDA show the current instruction."""
    source = random.Random(5)
    known = [event for event in events if event["code"] == "same"]
    has_decompiler = ida_hexrays.init_hexrays_plugin()
    window.follows_pseudocode.setChecked(has_decompiler)
    found = {}
    for event in source.sample(known, 6):
        address = int(event["database_address"], 16)
        window.go_to(event["event"])
        # Decompiling can take longer than that.
        wait(200)
        wait_until(lambda: disassembly_address() == address, "the disassembly at %#x" % address)
        focus = QtWidgets.QApplication.focusWidget()
        require(focus is window.table, "the timeline keeps the keyboard: %s" % focus)
        if has_decompiler and ida_hexrays.decompile(address):
            wait_until(lambda: shown_function(address), "the pseudocode for %#x" % address)
            shown = ida_hexrays.get_widget_vdui(ida_kernwin.find_widget("Pseudocode-A"))
            wanted = pseudocode_lines(shown.cfunc, address)
            if wanted:
                what = "line %s of the pseudocode for %#x" % (wanted, address)
                wait_until(lambda: places.cursor_line(shown) in wanted, what)
                found[event["event"]] = (shown.cfunc.entry_ea, wanted)
    require(found or not has_decompiler, "no function had pseudocode")
    if found:
        check_busy_decompiler(window, found)
    window.follows_pseudocode.setChecked(False)


def check_remembered_failure(address):
    """What a timer asks while the decompiler works does not harm the function."""
    answers = []
    timer = QtCore.QTimer()
    timer.setInterval(10)
    timer.timeout.connect(lambda: answers.append(places.show_in_pseudocode(address)))
    for _ in range(20):
        ida_hexrays.mark_cfunc_dirty(address)
        timer.start()
        ida_hexrays.decompile(address, None, ida_hexrays.DECOMP_NO_CACHE)
        timer.stop()
        if None in answers:
            break
    else:
        print("[chernobog][trace-timeline] no timer runs while %#x is decompiled" % address)
    failure = ida_hexrays.hexrays_failure_t()
    require(ida_hexrays.decompile(address, failure), "decompiled afterwards: " + failure.desc())


def check_busy_decompiler(window, found):
    """The decompiler can refuse to work when a timer asks. The window asks again."""
    shown = ida_hexrays.get_widget_vdui(ida_kernwin.find_widget("Pseudocode-A"))
    check_remembered_failure(shown.cfunc.entry_ea)
    line = places.cursor_line(shown)
    others = [
        (event, wanted)
        for event, (function, wanted) in found.items()
        if function == shown.cfunc.entry_ea and line not in wanted
    ]
    if not others:
        print("[chernobog][trace-timeline] no other line for a busy decompiler")
        return
    event, wanted = others[0]
    decompile = ida_hexrays.decompile
    refused = []

    def refuse_once(address, failure=None, *rest):
        if refused or failure is None:
            return decompile(address, failure, *rest)
        refused.append(address)
        failure.code = ida_hexrays.MERR_BUSY
        return None

    ida_hexrays.decompile = refuse_once
    try:
        window.go_to(event)
        what = "line %s after the decompiler was busy" % wanted
        wait_until(lambda: places.cursor_line(shown) in wanted, what)
    finally:
        ida_hexrays.decompile = decompile
    require(refused, "the window has asked the decompiler")


def check_bookmarks(window):
    first = window.table.timeline.keys[0][0]
    window.go_to(first)
    window.change_bookmarks(set=first, name="Start", color="#80c0ff", group="Phases")
    window.change_bookmarks(set=first + 10, note="Two\nlines")
    require(set(window.table.bookmarks) == {first, first + 10}, "the marks in the table")
    window.bookmarks_button.click()
    QtWidgets.QApplication.processEvents()
    tree = window.panel.tree
    require(tree.isVisible() and tree.topLevelItemCount() == 2, "the panel")
    group = tree.topLevelItem(0)
    require(group.text(0) == "Phases" and group.child(0).text(0) == "Start", "a group")
    require(tree.topLevelItem(1).text(0) == "Two", "without a name")
    window.panel.open_item(tree.topLevelItem(1))
    require(current(window) == first + 10, "a jump to a bookmark")
    take_picture(window.parent, "timeline-bookmarks")
    check_layout(window)

    file = os.path.join(place, "bookmarks.json")
    window.panel.write_file(file)
    require("2 bookmarks exported" in window.message.text(), window.message.text())
    with open(file, encoding="utf-8") as stream:
        require(len(json.load(stream)["bookmarks"]) == 2, "the file")
    # The items are others after an update, but the same one is selected.
    tree.setCurrentItem(tree.topLevelItem(0))
    window.show_bookmarks()
    window.panel.remove_button.click()
    require(set(window.table.bookmarks) == {first + 10}, "the group is removed")
    window.panel.read_file(file)
    require(set(window.table.bookmarks) == {first, first + 10}, "they are imported")
    require("1 bookmark imported" in window.message.text(), window.message.text())
    window.panel.read_file(recording)
    require("cannot be read" in window.message.text(), window.message.text())
    # Somebody else can change them.
    ask("bookmarks", 0, remove=[first, first + 10])
    window.hub.refresh()
    require(not window.table.bookmarks and not window.panel.rows, "changes from elsewhere")
    window.bookmarks_button.click()

    dialog = BookmarkDialog(window.parent, 5, {**columns_empty(), "name": "A"}, ["", "G"])
    dialog.group.setCurrentText("G")
    dialog.set_color("#102030")
    require(
        dialog.result_members() == {"name": "A", "group": "G", "color": "#102030", "note": ""},
        "the dialog",
    )
    take_picture(dialog, "bookmark-dialog")
    dialog.deleteLater()


def columns_empty():
    return {"name": "", "note": "", "color": None, "group": ""}


def check_menu(window):
    menu = window.make_menu()
    texts = [action.text().partition("\t")[0] for action in menu.actions()]
    for wanted in ("Next execution", "Bookmark…", "Show only", "Copy"):
        require(wanted in texts, "the menu has %s: %s" % (wanted, texts))
    take_picture(menu, "timeline-menu")
    menu.deleteLater()
    window.table.copy_current()
    text = QtWidgets.QApplication.clipboard().text()
    require(text.split("\t")[0] == f"{current(window):,}", "the copied row: " + text)


def luminance(color):
    parts = [
        part / 12.92 if part <= 0.03928 else ((part + 0.055) / 1.055) ** 2.4
        for part in (color.redF(), color.greenF(), color.blueF())
    ]
    return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]


def contrast(first, second):
    light, dark = sorted((luminance(first), luminance(second)), reverse=True)
    return (light + 0.05) / (dark + 0.05)


def check_layout(window):
    check_buttons(window.parent)
    parts = [window.table, window.panel, window.position, window.message, window.filter]
    check_apart(window.parent, parts)
    table = window.table
    require(table.height() > 150, "the table is too small: %d" % table.height())
    palette = table.viewport().palette()
    base = palette.color(table.viewport().backgroundRole())
    text = palette.color(table.viewport().foregroundRole())
    require(contrast(base, text) > 4.5, "texts cannot be read")
    for tint in [*columns.TINTS.values(), columns.OTHER_TINT, palette.highlight().color()]:
        background = columns.mix(base, tint, 0.2) if tint else base
        require(contrast(background, text) > 4.5, "texts cannot be read on %s" % tint)


def check_speed(window, count):
    """The time until something else can be seen, in milliseconds."""
    table = window.table
    times = {"scrolling": [], "a jump": [], "a step": []}
    source = random.Random(7)

    def measure(name, work):
        start = time.perf_counter()
        work()
        table.viewport().repaint()
        times[name].append(1000 * (time.perf_counter() - start))

    for _ in range(20):
        measure("a jump", lambda: window.go_to(source.randrange(count)))
        measure("scrolling", lambda: table.change(lambda: table.scroll_rows(table.lines())))
        measure("a step", lambda: press(window, Key.Key_Down))
    for name, values in times.items():
        middle = sorted(values)[len(values) // 2]
        print("[chernobog][trace-timeline] %s takes %.1f ms" % (name, middle))
        require(middle < 50, "%s takes %.1f ms" % (name, middle))


def use_window():
    module = view.TraceModule()
    require(ida_kernwin.process_ui_action(view.TIMELINE_ACTION), "the action does not work")
    window = module.timeline
    wait_until(window.parent.isVisible, "the window")
    window.parent.window().resize(1500, 950)
    QtWidgets.QApplication.processEvents()
    require("No recording" in window.table.placeholder, window.table.placeholder)
    take_picture(window.parent, "timeline-empty")
    # Rows need a certain height, wherever IDA has put the window.
    window.table.setMinimumHeight(330)

    screen = ida_kernwin.get_screen_ea()
    ask("import", recording, temporary=True)
    window.hub.refresh()
    wait_until(lambda: window.recording is not None, "the recording")
    if window.recording.status["mapping"] == "ambiguous":
        ask("select", 0, all_spaces=True)
        window.hub.refresh()
    count = window.recording.status["details"]["instructions"]
    events = ask("events", 0, limit=4000)["rows"]
    require(window.table.has_rows(), "rows: " + window.message.text())
    wait(300)
    require(ida_kernwin.get_screen_ea() == screen, "opening the window moves nothing")
    take_picture(window.parent, "timeline")
    # The program can begin long after the loader.
    program = ask("events", 0, program=True, limit=4000)["rows"]
    check_rows(window, events, program)
    check_layout(window)
    check_moving(window, count)
    check_navigation(window, events)
    check_filter(window, program)
    check_following(window, program)
    check_beside_code(window.parent)
    check_bookmarks(window)
    check_menu(window)
    check_speed(window, count)
    take_picture(window.parent, "timeline-end")

    # From the code to its executions.
    known = program[0]
    address = int(known["database_address"], 16)
    module.show_address(address)
    require(window.filter.options() == {"address": address}, "the executions of an address")
    require(current(window) == known["event"], "the first one")
    ask("detach", 0)
    window.hub.refresh()
    require(window.recording is None and not window.table.has_rows(), "nothing is attached")
    window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtWidgets.QApplication.processEvents()
    require(window.is_closed and not window.hub.widgets, "the window is closed")


run_when_shown(use_window, "trace-timeline")
