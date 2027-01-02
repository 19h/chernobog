"""Use the window "Z3 Pseudocode" in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, which has registers and memory. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the window are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_symbolic_probe.py
"""

import os
import sys
import time

import ida_funcs
import ida_hexrays
import ida_kernwin
import ida_name
import idautils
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

from chernobog_trace import ask, symbolic_view
from chernobog_trace.question import TraceError, ask_view, call
from chernobog_trace.symbolic import (
    LABEL_TINT,
    LABELS,
    LINE_TINT,
    TINTS,
    explain_variable,
    variable_places,
    line_text,
)
from chernobog_trace.symbolic_table import ADDRESS, LABEL, TEXT
from chernobog_trace.timeline_table import mix

Key = QtCore.Qt.Key
CODE = "IDA View-A"
# Python objects for widgets of IDA.
kept = []


def tell(text):
    print("[chernobog][trace-symbolic] " + text)


def press(widget, key, modifiers=QtCore.Qt.KeyboardModifier.NoModifier):
    """Returns whether the widget keeps the key for itself, when IDA has a shortcut with it."""
    shortcut = QtGui.QKeyEvent(QtCore.QEvent.Type.ShortcutOverride, key, modifiers)
    shortcut.ignore()
    QtWidgets.QApplication.sendEvent(widget, shortcut)
    for kind in (QtCore.QEvent.Type.KeyPress, QtCore.QEvent.Type.KeyRelease):
        QtWidgets.QApplication.sendEvent(widget, QtGui.QKeyEvent(kind, key, modifiers))
    return shortcut.isAccepted()


def move_down(widget):
    """One line, with a key, in a window with code."""
    ida_kernwin.activate_widget(widget, True)
    wait(30)
    form = ida_kernwin.PluginForm.FormToPyQtWidget(widget)
    parts = form.findChildren(QtWidgets.QWidget)
    # Otherwise, the widgets are deleted together with these objects.
    kept.extend((form, *parts))
    names = ((part, part.metaObject().className()) for part in parts if part.isVisible())
    press(next(part for part, name in names if name == "QWidget"), Key.Key_Down)


def jump(address):
    """Like a click in the list of functions."""
    ida_kernwin.jumpto(address, -1, ida_kernwin.UIJMP_IDAVIEW | ida_kernwin.UIJMP_ACTIVATE)


class User:
    """Somebody in front of the window."""

    def __init__(self, module):
        self.module = module
        self.window = module.symbolic
        self.table = self.window.table

    def settle(self):
        """Waits until nothing in the window changes any more."""
        window, follower = self.window, self.module.follower
        QtWidgets.QApplication.processEvents()
        timers = (window.timer, window.pause, follower.pause, self.module.hub.pause)
        wait_until(
            lambda: not any(timer.isActive() for timer in timers) and not follower.is_busy,
            "the window is ready",
        )
        wait(10)

    def lines(self):
        return [self.table.lines.line(row) for row in range(self.table.lines.count)]

    def text(self):
        return [line_text(line) for line in self.lines()]

    def name(self):
        return ida_funcs.get_func_name(self.window.start) if self.window.start else None

    def point_of(self, row, token):
        """The middle of a token of a line that can be seen."""
        line = self.table.lines.line(row)
        area = self.table.visualRect(self.table.lines.index(row, TEXT))
        for each, left, width in self.table.place_tokens(line, area.left()):
            if each[1] == token:
                return QtCore.QPoint(int(left + width / 2), area.center().y())
        raise AssertionError("line %d has no %s: %s" % (row, token, line_text(line)))

    def find_token(self, token):
        """The first line with a token."""
        for row, line in enumerate(self.lines()):
            if any(each[1] == token for each in line["tokens"]):
                return row
        raise AssertionError("no line has %s" % token)

    def click(self, token):
        row = self.find_token(token)
        self.table.scrollTo(self.table.lines.index(row, TEXT))
        click(self.table.viewport(), self.point_of(row, token))
        return row

    def double_click(self, token):
        row = self.click(token)
        point = self.point_of(row, token)
        viewport = self.table.viewport()
        event = QtGui.QMouseEvent(
            QtCore.QEvent.Type.MouseButtonDblClick,
            QtCore.QPointF(point),
            QtCore.QPointF(viewport.mapToGlobal(point)),
            QtCore.Qt.MouseButton.LeftButton,
            QtCore.Qt.MouseButton.LeftButton,
            QtCore.Qt.KeyboardModifier.NoModifier,
        )
        QtWidgets.QApplication.sendEvent(viewport, event)

    def choose(self, text, token=None):
        """An entry of the menu for the current line, and a token in it."""
        menu = self.window.make_menu(token)
        for action in menu.actions():
            if action.text() == text:
                require(action.isEnabled(), "the menu has %s" % text)
                action.trigger()
                return
        raise AssertionError("no %s in the menu" % text)

    def labels(self):
        """How many lines have each label."""
        counts = {name: 0 for name, _ in LABELS}
        for line in self.lines():
            if "label" in line:
                counts[line["label"]["label"]] += 1
        return counts


def check_looks(user, name):
    window = user.window
    take_picture(window.parent.window(), name)
    check_buttons(window.parent)
    parts = [window.place, window.summary, window.notes, window.table, window.pattern]
    check_apart(window.parent, [*parts, window.details, window.message])


def check_colors(user):
    """The background of each line tells its label."""
    table = user.table
    table.scrollToTop()
    table.clearSelection()
    table.setCurrentIndex(QtCore.QModelIndex())
    picture = table.viewport().grab().toImage()
    base = table.palette().color(QtGui.QPalette.ColorRole.Base)
    seen = set()
    for row in range(table.lines.count):
        label = table.lines.line(row).get("label")
        for column, part in ((LABEL, LABEL_TINT), (TEXT, LINE_TINT)):
            area = table.visualRect(table.lines.index(row, column))
            point = area.topLeft() + QtCore.QPoint(1, 1)
            if not table.viewport().rect().contains(point):
                continue
            wanted = mix(base, TINTS[label["label"]], part) if label else base
            found = picture.pixelColor(point * picture.devicePixelRatio())
            distance = max(
                abs(one - other) for one, other in zip(wanted.getRgb()[:3], found.getRgb()[:3])
            )
            require(distance <= 2, "line %d: %s, not %s" % (row, found.name(), wanted.name()))
            seen.add(label["label"] if label else None)
    require(len(seen) > 1, "only %s" % seen)


def check_without_recordings(user, address):
    """Everything is there, and nothing was recorded."""
    user.settle()
    window = user.window
    check_beside_code(window.parent)
    require(window.start == address, "another function")
    require(window.status["detail"] == "complete", "the full text: %s" % window.status)
    require(not window.message.text(), window.message.text())
    labels = user.labels()
    require(labels["proved"] > 0 and not labels["recorded"], "labels: %s" % labels)
    require("ways: " in window.summary.text(), window.summary.text())
    require(not window.notes.isVisible(), "a note: " + window.notes.text())
    require(not window.stop_button.isVisible() and not window.more_time.isVisible(), "buttons")
    check_looks(user, "without-recordings")


def check_recorded(user):
    """A recording was attached. The same text has other labels."""
    window, before = user.window, user.text()
    version = window.version
    ask("import", recording, temporary=True)
    user.module.hub.refresh()
    wait_until(lambda: user.module.hub.current_event(), "the recording")
    user.settle()
    require(user.text() == before and window.version == version, "the same text")
    labels = user.labels()
    require(labels["recorded"] > 0, "labels: %s" % labels)
    require("recorded call" in window.summary.text(), window.summary.text())
    require("followed" in window.summary.toolTip(), window.summary.toolTip())
    require(not window.notes.isVisible(), "a note: " + window.notes.text())
    for row, line in enumerate(user.lines()):
        label = line.get("label")
        shown = user.table.lines.index(row, LABEL).data()
        require(bool(shown) == bool(label), "line %d: %s" % (row, shown))
        if not label or label["label"] != "recorded":
            continue
        user.table.select_row(row)
        require("first at event" in window.details.text(), window.details.text())
        require(shown.endswith("×"), shown)
        if line["address"]:
            options = {"address": line["address"], "count": True}
            require(ask("events", 0, **options)["count"] > 0, line_text(line) + " did not run")
    check_looks(user, "recorded")
    check_colors(user)


def check_places(user, callee):
    """Names lead to other functions, and lines to code."""
    window, start = user.window, user.window.start
    user.double_click(callee)
    user.settle()
    require(user.name() == callee, "%s instead of %s" % (user.name(), callee))
    window.walk(False)
    user.settle()
    require(window.start == start, "back")
    window.walk(True)
    user.settle()
    require(user.name() == callee, "and forward again")
    window.place.setText(ida_funcs.get_func_name(start))
    window.go_to_typed()
    user.settle()
    require(window.start == start, "the function with this name")
    window.place.setText("no such function")
    window.go_to_typed()
    require("nothing with this name" in window.message.text(), window.message.text())

    rows = [row for row, line in enumerate(user.lines()) if line["address"]]
    for row in (rows[0], rows[len(rows) // 2], rows[-1]):
        line = user.table.lines.line(row)
        user.table.select_row(row)
        require(press(user.table, Key.Key_Return), "the table has this key")
        require(ida_kernwin.get_screen_ea() == int(line["address"], 16), "the code of a line")
        user.settle()
        now = user.table.current_line()
        require(now["address"] == line["address"], "the line stays: %s, %s" % (line, now))


def check_events(user):
    """A recorded line leads to its first execution, and the event back to the line."""
    hub = user.module.hub
    user.module.open_timeline()
    for row, line in enumerate(user.lines()):
        label = line.get("label")
        if not label or label["label"] != "recorded" or not line["address"]:
            continue
        user.table.select_row(row)
        user.choose("Go to the first execution")
        user.settle()
        require(hub.shown_event[1] == label["event"], "the event of line %d" % row)
        now = user.table.current_line()
        event = ask("events", 0, limit=1, everything=True, **{"from": label["event"]})["rows"][0]
        require(
            user.window.start == ida_funcs.get_func(int(event["database_address"], 16)).start_ea,
            "the function of event %d" % label["event"],
        )
        require(now is not None, "a line for the event")
    user.table.select_row(next(row for row, line in enumerate(user.lines()) if line["address"]))
    for text in ("Show recorded executions", "Show observed values"):
        user.choose(text)
        user.settle()


def check_following(user, functions):
    """The window shows the function with the cursor, in the disassembly and the pseudocode."""
    ida_kernwin.activate_widget(ida_kernwin.find_widget(CODE), True)
    for address in functions:
        jump(address)
        user.settle()
        require(user.window.start == address, "%#x instead of %#x" % (user.window.start, address))
        items = list(idautils.FuncItems(address))
        for item in (items[len(items) // 2], items[-1]):
            jump(item)
            user.settle()
            line = user.table.current_line()
            require(line is not None, "a line for %#x" % item)
            found = ask_view("find", user.window.view, address="%#x" % item)["line"]
            require(user.table.current_row() == found, "the line for %#x" % item)
            require(ida_kernwin.get_screen_ea() == item, "the cursor stays")
    pseudocode = ida_hexrays.open_pseudocode(functions[0], ida_hexrays.OPF_NEW_WINDOW)
    move_down(pseudocode.ct)
    user.settle()
    require(user.window.start == functions[0], "the function of the pseudocode")
    pseudocode.switch_to(ida_hexrays.decompile(functions[1]), True)
    move_down(pseudocode.ct)
    user.settle()
    require(user.window.start == functions[1], "the next function of the pseudocode")
    ida_hexrays.close_pseudocode(pseudocode.ct)
    user.settle()


def check_search(user):
    window, table = user.window, user.table
    words = "return"
    rows = [row for row, text in enumerate(user.text()) if words in text]
    require(len(rows) > 0, "a line with these words")
    table.select_row(0)
    window.pattern.setText(words.upper())
    wanted = [row for row in rows if row > 0]
    for row in wanted:
        require(press(table, Key.Key_F3), "the table has this key")
        require(table.current_row() == row, "line %s, not %d" % (table.current_row(), row))
    press(table, Key.Key_F3)
    require("below" in window.message.text(), window.message.text())
    for row in reversed(wanted[:-1]):
        press(table, Key.Key_F3, QtCore.Qt.KeyboardModifier.ShiftModifier)
        require(table.current_row() == row, "line %s, not %d" % (table.current_row(), row))
        require(not window.message.text(), window.message.text())
    table.select_row(0)
    window.search(False)
    require("above" in window.message.text(), window.message.text())


def check_marks(user):
    """A click on a variable marks it everywhere."""
    for line in user.lines():
        names = [token[1] for token in line["tokens"] if token[0] == "variable"]
        if names:
            user.click(names[0])
            require(
                user.table.marked == ("variable", names[0]), "marked: %s" % (user.table.marked,)
            )
            check_looks(user, "marked")
            return
    raise AssertionError("no line has a variable")


def check_values(user, name, places):
    """Whether the window "Observed Values" shows those at some places, and knows any."""
    user.settle()
    values = user.module.values
    require(values.source.title.startswith(name + " in "), values.source.title)
    wait_until(lambda: values.answer or values.message.text(), "the values of %s" % name)
    require(values.answer, "%s: %s" % (name, values.message.text()))
    require(values.source.places == places, "%s: %s" % (name, values.source.places))
    rows = values.places.topLevelItemCount()
    require(rows == len(places), "%d places for %s" % (rows, name))
    return values.answer["known"] != 0


def check_variables(user):
    """What a variable is, where the text sets it, and which values it had."""
    window, table = user.window, user.table
    names = [
        token[1] for line in user.lines() for token in line["tokens"] if token[0] == "variable"
    ]
    shown = lines = 0
    for name in list(dict.fromkeys(names))[:20]:
        token = ["variable", name]
        row = user.click(name)
        require(table.current_row() == row, "the line with %s" % name)
        answer = ask_view("variable", window.view, variable=name)
        text = window.details.text().split("\n")[-1]
        require(text.startswith(name + " ") and text == explain_variable(answer), text)
        if len(answer["set"]) == 1:
            user.choose("Go to the line that sets %s" % name, token)
            require(table.current_row() == answer["set"][0], "the line that sets %s" % name)
        elif answer["set"]:
            menu = window.make_menu(token)
            part = next(each.menu() for each in menu.actions() if each.menu())
            require(part.title() == "Lines that set %s" % name, part.title())
            count = min(len(answer["set"]), symbolic_view.MOST_LINES)
            for at in range(count):
                part.actions()[at].trigger()
                require(table.current_row() == answer["set"][at], "line %d for %s" % (at, name))
        places = variable_places(answer)
        if not places:
            continue
        user.choose("Show observed values of %s" % name, token)
        shown += check_values(user, name, places)
        # Lines can share all of them.
        text = "Show observed values of %s from this line" % name
        for row in answer["set"]:
            here = variable_places(answer, row)
            table.select_row(row)
            user.settle()
            offers = text in [each.text() for each in window.make_menu(token).actions()]
            require(offers == bool(here and here != places), "line %d for %s" % (row, name))
            if offers:
                user.choose(text, token)
                check_values(user, name, here)
                lines += 1
        require(window.start == user.window.start, "the function stays")
    require(shown, "no variable had a value")
    tell("%d variables with values, %d lines with their own places" % (shown, lines))
    check_looks(user, "variable")


def check_copies(user):
    window, table = user.window, user.table
    clipboard = QtWidgets.QApplication.clipboard()
    table.select_row(1)
    require(press(table, Key.Key_C, QtCore.Qt.KeyboardModifier.ControlModifier), "Ctrl+C")
    require(clipboard.text() == user.text()[1], "a line: " + clipboard.text())
    user.choose("Copy the whole text")
    whole = "\n".join(user.text()) + "\n"
    require(clipboard.text() == whole, "the whole text")
    os.makedirs(place, exist_ok=True)
    path = os.path.join(place, "function.txt")
    original = symbolic_view.ida_kernwin.ask_file
    symbolic_view.ida_kernwin.ask_file = lambda *_arguments: path
    try:
        window.save_button.click()
    finally:
        symbolic_view.ida_kernwin.ask_file = original
    with open(path, encoding="utf-8") as file:
        require(file.read() == whole, "the saved text")
    require("saved" in window.message.text(), window.message.text())


def check_changes(user, callee):
    """A new name is in the text by itself."""
    address = ida_name.get_name_ea(ida_kernwin.get_screen_ea(), callee)
    require(ida_name.set_name(address, "renamed_function"), "a new name")
    user.settle()
    wait_until(lambda: any("renamed_function" in text for text in user.text()), "the new name")
    # A name that IDA has made cannot be given again.
    ida_name.set_name(address, "")
    if ida_funcs.get_func_name(address) != callee:
        ida_name.set_name(address, callee)
    user.settle()
    wait_until(lambda: any(callee in text for text in user.text()), "the old name")
    user.settle()


def check_limits(user):
    """The user can end the work, and ask for more."""
    window = user.window
    window.load(window.start, window.start, limit=0)
    user.settle()
    require(window.status["detail"] == "quick", "a quick look: %s" % window.status)
    require(window.more_time.isVisible() and "quick" in window.summary.text(), "more time")
    check_looks(user, "quick")
    window.limit = symbolic_view.LIMIT
    window.more_time.click()
    user.settle()
    require(window.status["detail"] == "complete", "the full text: %s" % window.status)
    window.load(window.start, window.start)
    window.stop()
    user.settle()
    require(not window.stop_button.isVisible(), "nobody works any more")
    window.load(window.start, window.start)
    user.settle()


def check_size(user):
    """The current line stays in the window when a label below it needs more lines."""
    table, message = user.table, user.window.message
    height = table.viewport().height()
    row = table.rowAt(height - 1)
    if row < 1:
        tell("the text of %s is too short to fill the window" % user.name())
        return
    table.select_row(row - 1)
    require(table.is_shown(table.currentIndex(), height), "the last line in the window")
    message.setText("A message with many lines.\n" * 5)
    user.settle()
    require(table.viewport().height() < height, "the table is smaller")
    require(table.current_row() == row - 1, "the same line")
    require(
        table.is_shown(table.currentIndex(), table.viewport().height()),
        "the line can still be seen",
    )
    message.setText("")


def check_scale(user):
    """The largest function, and how long IDA does not react."""
    window = user.window
    largest = max(idautils.Functions(), key=lambda each: ida_funcs.get_func(each).size())
    longest = [0, ""]
    original = symbolic_view.ask_view

    def ask_and_measure(name, *arguments, **options):
        start = time.perf_counter()
        try:
            return original(name, *arguments, **options)
        finally:
            used = time.perf_counter() - start
            if name != "open" and used > longest[0]:
                longest[:] = used, name

    symbolic_view.ask_view = ask_and_measure
    try:
        start = time.monotonic()
        window.show_function(largest)
        end = start + 60
        while time.monotonic() < end:
            QtWidgets.QApplication.processEvents()
            if not window.timer.isActive():
                break
        used = time.monotonic() - start
        rows = user.table.lines.count
        for row in range(0, rows, max(rows // 50, 1)):
            user.table.select_row(row)
            QtWidgets.QApplication.processEvents()
    finally:
        symbolic_view.ask_view = original
    tell(
        "%s has %d lines after %.1f s. The longest call was %s with %.0f ms"
        % (user.name(), rows, used, longest[1], longest[0] * 1000)
    )
    require(rows > 0, "the largest function has a text")
    require(longest[0] < 0.25, "IDA does not react for %.0f ms" % (longest[0] * 1000))
    check_looks(user, "largest")


def check_closed(user):
    number = user.window.view
    user.window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    QtWidgets.QApplication.processEvents()
    try:
        ask_view("status", number)
    except TraceError:
        pass
    else:
        raise AssertionError("the plugin still has the view")
    require(ida_kernwin.process_ui_action(view.SYMBOLIC_ACTION), "the window can be opened again")


def choose_functions():
    """A function that calls another one, that one, and more of them. All of them ran."""
    number = ask("import", recording, temporary=True)["recording"]
    ask("status", number, wait=120000)
    rows = ask("coverage", number, functions=True, limit=1000)["rows"]
    ask("detach", number)
    executed = [int(row["address"], 16) for row in rows if 40 < row["size"] < 2000]
    for address in executed:
        answer = call("chernobog_symbolic", ("%#x" % address,), {})
        names = {token for token in answer["text"].replace("(", " ").split() if token}
        called = [
            other
            for other in executed
            if other != address and ida_funcs.get_func_name(other) in names
        ]
        if called and answer["detail"] == "complete" and "return" in answer["text"]:
            others = [each for each in executed if each not in (address, called[0])]
            return [address, called[0], *others[:4]]
    raise AssertionError("no function calls another one")


def use_window():
    module = view.TraceModule()
    functions = choose_functions()
    callee = ida_funcs.get_func_name(functions[1])
    jump(functions[0])
    module.show_symbolic(functions[0])
    module.symbolic.parent.window().resize(1880, 1100)
    user = User(module)
    check_without_recordings(user, functions[0])
    check_recorded(user)
    check_marks(user)
    check_variables(user)
    check_places(user, callee)
    check_events(user)
    check_following(user, functions)
    module.show_symbolic(functions[0])
    user.settle()
    check_search(user)
    check_copies(user)
    check_changes(user, callee)
    check_limits(user)
    require(user.table.columnWidth(ADDRESS) > 0, "addresses")
    check_scale(user)
    check_size(user)
    check_closed(user)


run_when_shown(use_window, "trace-symbolic")
