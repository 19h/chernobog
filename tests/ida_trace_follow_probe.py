"""Let the windows about recordings follow the cursor in the graphical IDA.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, which has registers and memory. CHERNOBOG_VIEW_MODULE is the file of the
companion. With CHERNOBOG_VIEW_PICTURES, pictures of the windows are stored there.

    xvfb-run -a python3 tests/run_ida_smoke.py --ida IDA --set CHERNOBOG_TRACE_PROBE=run.rxt
        --set CHERNOBOG_VIEW_MODULE=python/chernobog_trace_view.py
        PROGRAM tests/ida_trace_follow_probe.py
"""

import os
import random
import sys
import time

import ida_bytes
import ida_funcs
import ida_hexrays
import ida_kernwin
import idautils
from PySide6 import QtCore, QtGui, QtWidgets

# This file is run as a copy.
python = os.path.dirname(os.environ["CHERNOBOG_VIEW_MODULE"])
sys.path.append(os.path.join(os.path.dirname(python), "tests"))

from trace_view_tools import (
    check_apart,
    check_buttons,
    click,
    recording,
    require,
    run_when_shown,
    take_picture,
    view,
    wait,
    wait_until,
)

from chernobog_trace import ask, follower, places
from chernobog_trace.calls import scope_of

Key = QtCore.Qt.Key
VIEW = "IDA View-A"
# Python objects for widgets of IDA, which are deleted with them otherwise.
kept = []


def tell(text):
    print("[chernobog][trace-follow] " + text)


# ---- What a user does ----


def area_of(widget):
    """The part of a window with code that takes clicks and keys."""
    form = ida_kernwin.PluginForm.FormToPyQtWidget(widget)
    parts = form.findChildren(QtWidgets.QWidget)
    kept.extend((form, *parts))
    names = ((part, part.metaObject().className()) for part in parts if part.isVisible())
    return next(part for part, name in names if name == "QWidget")


def press(area, key):
    for kind in (QtCore.QEvent.Type.KeyPress, QtCore.QEvent.Type.KeyRelease):
        event = QtGui.QKeyEvent(kind, key, QtCore.Qt.KeyboardModifier.NoModifier)
        QtWidgets.QApplication.sendEvent(area, event)


def focus(widget):
    ida_kernwin.activate_widget(widget, True)
    wait(30)


def jump(address):
    """Like a click in the list of functions."""
    ida_kernwin.jumpto(address, -1, ida_kernwin.UIJMP_IDAVIEW | ida_kernwin.UIJMP_ACTIVATE)


# ---- What the windows show ----


class Windows:
    """The windows of a module, and how often they followed the cursor."""

    def __init__(self, module):
        self.module = module
        self.hub = module.hub
        self.follower = module.follower
        self.runs = self.chosen = 0
        show = self.follower.show

        def count_and_show(*arguments):
            self.runs += 1
            show(*arguments)

        self.follower.show = count_and_show
        self.hub.event_chosen.connect(self.count_event)

    def count_event(self):
        self.chosen += 1

    def settle(self):
        """Waits until all windows show what the cursor is on."""
        QtWidgets.QApplication.processEvents()
        windows = self.module.open_windows()
        # The comparison and the coverage have no such timer.
        timers = [self.follower.pause]
        timers += [window.pause for window in windows if hasattr(window, "pause")]
        wait_until(
            lambda: not any(timer.isActive() for timer in timers) and not self.follower.is_busy,
            "the windows follow",
        )
        wait(10)

    def event(self):
        return self.hub.shown_event[1]

    def missed(self):
        return self.module.timeline.missed.text()

    def shown(self):
        """Everything that following can change, as something that can be compared."""
        module = self.module
        return (
            self.event(),
            dict(module.timeline.filter.place),
            module.memory.address.text(),
            module.values.source and module.values.source.title,
            module.calls.functions.function,
            module.strings.chosen,
            module.code.chosen,
        )

    def check(self, kind):
        """Everything shows the instruction under the cursor. Returns whether it ran."""
        address = ida_kernwin.get_screen_ea()
        before = self.event()
        self.settle()
        require(ida_kernwin.get_screen_ea() == address, "the cursor stays where it is")
        require(focused_kind() == kind, "the window with the cursor keeps the focus")
        place = self.module.timeline.filter.place
        require(place == {"address": address}, "%#x in the timeline: %s" % (address, place))
        if not count_runs(address):
            require("did not run" in self.missed(), "%#x did not run" % address)
            require(self.event() == before, "the event stays")
            return False
        require(not self.missed(), "%#x: %s" % (address, self.missed()))
        row = event_row(self.event())
        require(places.database_address(row) == address, "event %s for %#x" % (row, address))
        require(self.module.timeline.event()["event"] == self.event(), "the row of the timeline")
        for window in (self.module.registers, self.module.memory, self.module.values):
            require(window.event["event"] == self.event(), "the event of " + window.title)
        return True


def focused_kind():
    return ida_kernwin.get_widget_type(ida_kernwin.get_current_widget())


def event_row(event):
    return ask("events", 0, limit=1, **{"from": event})["rows"][0]


def count_runs(address, **options):
    return ask("events", 0, address=address, count=True, **options)["count"]


def call_of(event):
    """Options for what ran in the innermost call that has an event."""
    chain = ask("calls", 0, at=event)["rows"]
    return scope_of(chain[0]) if chain else {}


# ---- Checks ----


def check_clicks(windows, widget, kind, name, wanted):
    """Clicks on many places. Whenever possible, the same call of the function stays."""
    area = area_of(widget)
    source = random.Random(3)
    seen, absent, others, hits = set(), set(), 0, 0
    for _ in range(600):
        event, function = windows.event(), places.function_at(ida_kernwin.get_screen_ea())
        point = QtCore.QPoint(
            source.randrange(20, min(area.width(), 900)), source.randrange(10, area.height() - 10)
        )
        click(area, point)
        address = ida_kernwin.get_screen_ea()
        # Between the nodes of a graph there is nothing.
        if not ida_kernwin.get_custom_viewer_curline(widget, False):
            continue
        hits += 1
        if hits > 60:
            break
        if ida_bytes.is_code(ida_bytes.get_flags(address)):
            has_run = windows.check(kind)
            (seen if has_run else absent).add(address)
            before, after = call_of(event), call_of(windows.event())
            is_inside = function == places.function_at(address)
            row = event_row(event)
            is_inside = is_inside and function == places.function_at(places.database_address(row))
            if has_run and is_inside and before != after:
                others += 1
                count = count_runs(address, **before)
                require(not count, "%#x also ran in the call of event %d" % (address, event))
    tell(
        "%s: %d instructions followed, %d did not run, %d only in other calls"
        % (name, len(seen), len(absent), others)
    )
    require(len(seen) >= wanted, "too few instructions in " + name)


def check_keys(windows, widget):
    """Somebody who holds a key does not wait for each line."""
    focus(widget)
    windows.settle()
    area, runs = area_of(widget), windows.runs
    start = ida_kernwin.get_screen_ea()
    for _ in range(12):
        press(area, Key.Key_Down)
    require(ida_kernwin.get_screen_ea() != start, "the key moves the cursor")
    windows.check(ida_kernwin.BWN_DISASM)
    require(windows.runs - runs <= 2, "%d times for one key" % (windows.runs - runs))


def check_timeline(windows):
    """What the timeline shows moves the code, and nothing follows that."""
    timeline = windows.module.timeline
    timeline.follows_disassembly.setChecked(True)
    timeline.filter.forget()
    timeline.apply_filter()
    timeline.table.setFocus()
    windows.settle()
    runs = windows.runs
    for _ in range(20):
        timeline.table.change(lambda: timeline.table.move_current(1))
        windows.settle()
        address = places.database_address(event_row(windows.event()))
        if address is not None:
            wait_until(lambda: ida_kernwin.get_screen_ea() == address, "the code")  # noqa: B023
    require(windows.runs == runs, "the windows followed the timeline")
    require(not timeline.filter.place, "the timeline shows everything")
    # A click in the code goes on from there, and keeps all rows.
    widget = ida_kernwin.find_widget(VIEW)
    focus(widget)
    windows.settle()
    press(area_of(widget), Key.Key_Down)
    windows.settle()
    require(not timeline.filter.place, "all rows stay")
    row = event_row(windows.event())
    address = ida_kernwin.get_screen_ea()
    require(places.database_address(row) == address or windows.missed(), "the timeline follows")


def check_absent(windows, functions):
    """Code that did not run is not mixed up with the code that all windows show."""
    module = windows.module
    module.show_address(functions[0])
    widget = ida_kernwin.find_widget(VIEW)
    focus(widget)
    found = 0
    for function in functions:
        absent = [item for item in idautils.FuncItems(function) if not count_runs(item)]
        for address in absent[:2]:
            jump(address)
            require(not windows.check(ida_kernwin.BWN_DISASM), "%#x did not run" % address)
            require(not module.timeline.table.has_rows(), "no row for it")
            # What ran is found from there again.
            jump(function)
            require(windows.check(ida_kernwin.BWN_DISASM), "%#x ran" % function)
            found += 1
    require(found, "everything ran, so that this checks nothing")
    tell("%d instructions that did not run" % found)


def check_again(windows, functions):
    """A click where the cursor is already leads back to there."""
    timeline = windows.module.timeline
    timeline.follows_disassembly.setChecked(False)
    widget = ida_kernwin.find_widget(VIEW)
    ida_kernwin.set_view_renderer_type(widget, ida_kernwin.TCCRT_FLAT)
    focus(widget)
    jump(functions[1])
    area, point = area_of(widget), QtCore.QPoint(60, 200)
    click(area, point)
    require(windows.check(ida_kernwin.BWN_DISASM), "an instruction that ran")
    event, address = windows.event(), ida_kernwin.get_screen_ea()
    windows.hub.choose_event(windows.hub.active(), event + 1)
    windows.settle()
    require(ida_kernwin.get_screen_ea() == address, "the code stays")
    click(area, point)
    windows.settle()
    require(windows.event() == event, "event %d, not %d" % (event, windows.event()))
    timeline.follows_disassembly.setChecked(True)


def check_shown(windows, functions):
    """The windows keep what they have when one of them shows other code, until a click there."""
    widget = ida_kernwin.find_widget(VIEW)
    focus(widget)
    jump(functions[0])
    windows.settle()
    shown, runs = windows.shown(), windows.runs
    shows = [places.show_in_disassembly]
    if ida_hexrays.init_hexrays_plugin():
        shows.append(places.show_in_pseudocode)
    for show in shows:
        for address in functions[1:3]:
            require(show(address, True), "%#x is shown" % address)
            wait(200)
            windows.settle()
            require(focused_kind() in follower.CODE_WINDOWS, "the code has the focus")
            require(windows.shown() == shown and windows.runs == runs, "the windows moved, too")
    require(not places.is_showing_code, "nothing is shown any more")
    # The menu works there, although IDA often only knows the address after the user has moved.
    require(ida_kernwin.process_ui_action(view.HERE_ACTION), "the action")
    address = windows.module.timeline.filter.place["address"]
    require(places.function_at(address) == functions[2], "%#x is under the cursor" % address)
    focus(widget)
    click(area_of(widget), QtCore.QPoint(60, 200))
    windows.settle()
    require(windows.runs > runs, "a click is followed")


def find_calls():
    """Calls that ran, with the functions that they called, which are in the database."""
    rows = ask("events", 0, type="call", limit=3000)["rows"]
    for row in rows:
        address = places.database_address(row)
        if address is None:
            continue
        for target in idautils.CodeRefsFrom(address, False):
            function = ida_funcs.get_func(target)
            if function and function.start_ea == target and function.size() > 60:
                following = event_row(row["event"] + 1)
                if places.database_address(following) == target:
                    yield row["event"], address, target


def check_calls(windows):
    """Into a called function and back, and always the call that belongs to it."""
    module = windows.module
    widget = ida_kernwin.find_widget(VIEW)
    calls = list(find_calls())
    require(calls, "no call for this check")
    source = random.Random(4)
    for event, address, target in source.sample(calls, min(len(calls), 6)):
        # This begins with the first execution.
        module.show_address(address)
        windows.hub.choose_event(windows.hub.active(), event)
        focus(widget)
        jump(address)
        windows.settle()
        require(windows.event() == event, "the call %d, not %d" % (event, windows.event()))
        # A double-click is a click and then a jump, which can be sooner than the windows.
        for delay in (0, 300):
            jump(target)
            wait(delay)
            ida_kernwin.process_ui_action("Return")
            windows.settle()
            require(ida_kernwin.get_screen_ea() == address, "back at the call")
            require(windows.event() == event, "back at the same event")
        jump(target)
        windows.settle()
        require(windows.event() == event + 1, "the call that was looked at")
        require(windows.check(ida_kernwin.BWN_DISASM), "the called function")
    tell("%d calls and returns" % min(len(calls), 6))


def check_subjects(windows, functions):
    """Each window keeps what kind of thing it shows."""
    module, function = windows.module, functions[0]
    widget = ida_kernwin.find_widget(VIEW)
    focus(widget)
    jump(function)
    windows.settle()
    module.timeline.show_function(function)
    module.show_callers(function)
    module.show_strings(*places.used_by(function))
    module.show_code(*places.versions_of(function))
    module.show_differences(function)
    module.show_values({"address": "%#x" % function}, "rsp:after", function)
    module.show_memory("rsp")
    focus(widget)
    register = "rsp"
    for address in functions[1:4]:
        jump(address)
        windows.settle()
        # A jump keeps the column, where another register can be.
        _, spot = follower.Follower.spot()
        register = spot.register or register
        text = places.location_text(address)
        require(
            module.timeline.filter.place == places.function_place(address)[1],
            "the function in the timeline",
        )
        require(module.calls.functions.function == address, "its callers")
        require(module.strings.chosen == places.used_by(address), "its strings")
        require(module.code.chosen == places.versions_of(address), "its code")
        require(module.comparison.place.text() == places.typed_text(address), "what differs")
        title = module.values.source.title
        require(title == "%s:after at %s" % (register, text), "its values: " + title)
        require(module.memory.address.text() == "rsp", "the memory that somebody has typed")
    # Whoever typed something, or shows everything, keeps that.
    module.strings.clear()
    module.code.clear()
    module.comparison.place.setText("%#x:%#x" % (function, function + 4))
    module.show_values({"address": "%#x" % function}, "next", function)
    module.calls.functions.follows.setChecked(True)
    focus(widget)
    jump(function)
    windows.settle()
    require(module.strings.chosen is None and module.code.chosen is None, "everything stays")
    require(":" in module.comparison.place.text(), "a range stays")
    require(module.values.source.title.startswith("next at "), "destinations stay")
    module.comparison.Close(ida_kernwin.PluginForm.WCLS_SAVE)


def find_data(function):
    """Data that instructions of a function name, with these instructions."""
    for address in idautils.FuncItems(function):
        for target in idautils.DataRefsFrom(address):
            if ida_bytes.is_loaded(target) and not ida_funcs.get_func(target):
                yield address, target


def check_data(windows, functions):
    """The memory of data under the cursor, and otherwise what the instruction uses."""
    module = windows.module
    module.show_memory("")
    widget = ida_kernwin.find_widget(VIEW)
    found = next((pair for function in functions for pair in find_data(function)), None)
    require(found, "no data for this check")
    address, target = found
    focus(widget)
    for place, text in ((target, "%#x" % target), (address, "")):
        event = windows.event()
        jump(place)
        windows.settle()
        require(module.memory.address.text() == text, "memory: " + module.memory.address.text())
        if text:
            require(windows.event() == event, "data has no event")
            require(not windows.missed(), "data does not run")


def check_registers(windows, function):
    """The values of the register under the cursor."""
    module = windows.module
    widget = ida_kernwin.find_widget(VIEW)
    ida_kernwin.set_view_renderer_type(widget, ida_kernwin.TCCRT_FLAT)
    focus(widget)
    jump(function)
    module.show_values({"address": "%#x" % function}, "rsp", function)
    focus(widget)
    windows.settle()
    area = area_of(widget)
    found = set()
    for y in range(20, area.height() - 20, 12):
        for x in range(330, 520, 24):
            click(area, QtCore.QPoint(x, y))
            highlight = ida_kernwin.get_highlight(widget)
            if highlight and highlight[1] & ida_kernwin.HIF_REGISTER:
                windows.settle()
                address = ida_kernwin.get_screen_ea()
                wanted = [{"address": "%#x" % address, "of": highlight[0].lower()}]
                if ida_bytes.is_code(ida_bytes.get_flags(address)):
                    require(module.values.source.places == wanted, "values of %s" % wanted)
                    found.add(highlight[0])
    require(len(found) > 1, "no registers under the cursor")
    tell("values of the registers " + ", ".join(sorted(found)))


def check_pseudocode(windows, functions):
    module = windows.module
    if not ida_hexrays.init_hexrays_plugin():
        return
    timeline = module.timeline
    # Another window shows the same code.
    timeline.follows_disassembly.setChecked(True)
    timeline.follows_pseudocode.setChecked(False)
    for number, function in enumerate(functions[:3]):
        opened = ida_hexrays.open_pseudocode(function, 0)
        module.show_address(function)
        focus(opened.ct)
        area = area_of(opened.ct)
        press(area, Key.Key_Down)
        windows.settle()
        check_clicks(windows, opened.ct, ida_kernwin.BWN_PSEUDOCODE, "pseudocode %d" % number, 3)
        address = places.database_address(event_row(windows.event()))
        code = ida_kernwin.get_custom_viewer_place(ida_kernwin.find_widget(VIEW), False)[0]
        require(code.toea() == address, "the disassembly shows it, too")
    # The values that notes tell are those of the event, which makes the text again.
    module.choose_notes("historical")
    wait(300)
    check_clicks(windows, opened.ct, ida_kernwin.BWN_PSEUDOCODE, "pseudocode with notes", 3)
    wait(1500)
    runs, chosen = windows.runs, windows.chosen
    wait(1500)
    require((runs, chosen) == (windows.runs, windows.chosen), "the windows come to rest")
    module.choose_notes("off")
    wait(300)
    # Variables have their own values.
    module.show_values({"address": "%#x" % function}, "rsp", function)
    focus(opened.ct)
    names = {variable.name for variable in opened.cfunc.get_lvars() if variable.name}
    found = set()
    for y in range(10, area.height() - 10, 16):
        for x in range(30, 400, 40):
            click(area, QtCore.QPoint(x, y))
            _, spot = follower.Follower.spot()
            if spot and spot.variable and spot.variable not in found:
                windows.settle()
                source = module.values.source
                shown = source and source.variable and source.variable["name"]
                require(shown == spot.variable, "%s, not %s" % (spot.variable, shown))
                found.add(spot.variable)
    require(found and found <= names, "variables under the cursor: %s" % found)
    tell("values of %d variables" % len(found))
    take_picture(QtWidgets.QApplication.activeWindow() or area.window(), "follow-pseudocode")


def check_switch(windows, functions):
    """Following can be switched off, and IDA remembers that."""
    module = windows.module
    boxes = [window.follows_cursor for window in module.open_windows()]
    require(len(boxes) >= 7 and all(box.isChecked() for box in boxes), "all windows follow")
    widget = ida_kernwin.find_widget(VIEW)
    module.show_address(functions[0])
    focus(widget)
    jump(functions[0])
    windows.settle()
    require(ida_kernwin.process_ui_action(view.FOLLOW_ACTION), "the action does not work")
    require(not any(box.isChecked() for box in boxes), "all windows show that they do not")
    require(not follower.read_choice() and not windows.hub.follows_cursor, "it is remembered")
    before, runs = windows.shown(), windows.runs
    for address in functions[1:4]:
        jump(address)
        windows.settle()
    require(windows.shown() == before and windows.runs == runs, "nothing follows any more")
    # The windows show where the cursor is at once.
    boxes[0].click()
    require(all(box.isChecked() for box in boxes) and follower.read_choice(), "switched on")
    focus(widget)
    jump(functions[1])
    windows.settle()
    require(windows.module.timeline.filter.place == {"address": functions[1]}, "they follow again")
    focus(module.timeline.GetWidget())
    ida_kernwin.process_ui_action(view.FOLLOW_ACTION)
    focus(widget)
    jump(functions[2])
    windows.settle()
    ida_kernwin.process_ui_action(view.FOLLOW_ACTION)
    windows.settle()
    require(windows.module.timeline.filter.place == {"address": functions[2]}, "at once")


def check_speed(windows, functions):
    widget = ida_kernwin.find_widget(VIEW)
    focus(widget)
    times = []
    for address in functions[:20]:
        jump(address)
        windows.follower.pause.stop()
        start = time.perf_counter()
        windows.follower.follow()
        times.append(1000 * (time.perf_counter() - start))
        windows.settle()
    times.sort()
    middle = times[len(times) // 2]
    tell("following takes %.1f ms, at most %.1f ms" % (middle, times[-1]))
    require(middle < 100, "following takes %.1f ms" % middle)


def check_closed(windows, functions):
    """Without windows, nothing is asked."""
    module, runs = windows.module, windows.runs
    for window in module.open_windows():
        window.Close(ida_kernwin.PluginForm.WCLS_SAVE)
    require(not module.open_windows(), "all windows are closed")
    focus(ida_kernwin.find_widget(VIEW))
    for address in functions[:3]:
        jump(address)
        wait(200)
    require(windows.runs == runs, "nobody sees anything")
    module.show_address(functions[0])
    focus(ida_kernwin.find_widget(VIEW))
    jump(functions[1])
    windows.settle()
    require(module.timeline.filter.place == {"address": functions[1]}, "a new window follows")


def use_windows():
    module = view.TraceModule()
    module.open_timeline()
    module.timeline.parent.window().resize(1880, 1100)
    ask("import", recording, temporary=True)
    module.hub.refresh()
    wait_until(lambda: module.hub.current_event(), "the recording")
    rows = ask("coverage", 0, functions=True, limit=200)["rows"]
    functions = [int(row["address"], 16) for row in rows if 150 < row["size"] < 1500]
    require(len(functions) > 3, "too few functions ran")
    first = functions[0]

    # As with the menu of the code. From now on, the cursor is enough.
    module.show_address(first)
    windows = Windows(module)
    for opened in (module.open_registers, module.open_memory, module.open_values):
        opened()
    for opened in (module.open_calls, module.open_strings, module.open_code):
        opened()
    widget = ida_kernwin.find_widget(VIEW)
    for kind, name in ((ida_kernwin.TCCRT_FLAT, "text"), (ida_kernwin.TCCRT_GRAPH, "graph")):
        ida_kernwin.set_view_renderer_type(widget, kind)
        focus(widget)
        jump(first)
        if kind == ida_kernwin.TCCRT_GRAPH:
            ida_kernwin.process_ui_action("GraphZoom100")
        windows.settle()
        take_picture(module.timeline.parent.window(), "follow-" + name)
        check_clicks(windows, widget, ida_kernwin.BWN_DISASM, name, 5)
    check_buttons(module.timeline.parent)
    check_apart(module.timeline.parent, [module.timeline.follows_cursor, module.timeline.table])
    check_keys(windows, widget)
    check_timeline(windows)
    check_calls(windows)
    check_absent(windows, functions)
    check_again(windows, functions)
    check_shown(windows, functions)
    check_subjects(windows, functions)
    check_data(windows, functions)
    check_registers(windows, first)
    check_pseudocode(windows, functions)
    check_speed(windows, functions)
    check_switch(windows, functions)
    check_closed(windows, functions)


run_when_shown(use_windows, "trace-follow")
