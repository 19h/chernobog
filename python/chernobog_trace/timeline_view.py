"""The window that shows what ran in its order."""

import ida_kernwin
from PySide6 import QtCore, QtWidgets

from . import timeline_table as columns
from .bookmarks import BookmarkPanel
from .filter_bar import FilterBar
from .places import (
    database_address,
    function_place,
    function_range,
    instruction_place,
    show_in_disassembly,
    show_in_pseudocode,
)
from .question import TraceError, ask
from .recording_tabs import Recording
from .texts import context_name, count_text, number_text, sentence, space_name
from .timeline import Timeline
from .timeline_table import TimelineTable
from .widgets import TraceWindow, add_action, make_button, make_label, make_pair, show_menu

TITLE = "Execution Timeline"
Key = QtCore.Qt.Key
PLAIN = QtCore.Qt.KeyboardModifier.NoModifier
SHIFT = QtCore.Qt.KeyboardModifier.ShiftModifier
CONTROL = QtCore.Qt.KeyboardModifier.ControlModifier
# Members of "status" that decide what the rows are.
DECISIVE = ("recording", "key", "status", "mapping", "choice", "scope", "file")


class TimelineWindow(TraceWindow):
    def __init__(self, hub):
        super().__init__(hub)
        # The recording that is shown, or nothing for the active one.
        self.wanted = None
        self.number = None
        self.recording = None
        # What decided about the rows when they were loaded.
        self.state = None
        # What shall be shown first: an event, and options for the place.
        self.start = None
        # Events to which one can return.
        self.past = []
        self.future = []
        # The register or the address whose changes were looked for.
        self.value = None
        self.is_opening = False
        # Whether it goes to an event that another window has chosen.
        self.is_following = False

    # ---- Widgets ----

    def build(self):
        self.recordings = QtWidgets.QComboBox()
        self.recordings.setMinimumContentsLength(14)
        self.recordings.activated.connect(self.choose_recording)
        self.filter = FilterBar()
        self.filter.changed.connect(self.apply_filter)
        self.filter.failed.connect(lambda text: self.message.setText(sentence(text)))
        self.table = TimelineTable(self.attempt, self.keys())
        self.table.current_changed.connect(self.follow_soon)
        self.table.activated.connect(self.jump_to_disassembly)
        self.table.menu_wanted.connect(self.show_menu)
        self.place = QtWidgets.QLineEdit()
        self.place.setPlaceholderText("Number of an event")
        self.place.setToolTip("Go to this event (G)")
        self.place.returnPressed.connect(self.go_to_typed)
        self.follows_disassembly = QtWidgets.QCheckBox("Disassembly")
        self.follows_disassembly.setToolTip("Show the current instruction in the disassembly")
        self.follows_disassembly.setChecked(True)
        self.follows_pseudocode = QtWidgets.QCheckBox("Pseudocode")
        self.follows_pseudocode.setToolTip("Show the current instruction in the pseudocode")
        for box in (self.follows_disassembly, self.follows_pseudocode):
            box.toggled.connect(lambda _checked: self.follow())
        self.bookmarks_button = QtWidgets.QPushButton("Bookmarks")
        self.bookmarks_button.setCheckable(True)
        self.position = make_label()
        self.panel = BookmarkPanel(self)
        self.panel.chosen.connect(self.go_to)
        self.panel.hide()
        self.bookmarks_button.toggled.connect(self.panel.setVisible)
        # Somebody who holds a key does not wait for each instruction.
        self.pause = QtCore.QTimer(self.parent)
        self.pause.setSingleShot(True)
        self.pause.setInterval(120)
        self.pause.timeout.connect(self.follow)
        self.hub.event_chosen.connect(self.show_chosen)
        self.hub.has_timeline = True

        top = QtWidgets.QHBoxLayout()
        top.addWidget(self.recordings)
        top.addWidget(self.filter, 1)
        tools = QtWidgets.QHBoxLayout()
        tools.addWidget(QtWidgets.QLabel("Go to"))
        tools.addWidget(self.place)
        for text, callback, tips in (
            (
                "Occurrence",
                self.go_to_occurrence,
                (
                    "Previous execution of this instruction (Shift+O)",
                    "Next execution of this instruction (O)",
                ),
            ),
            ("Call", self.go_to_call, ("Previous call (Shift+C)", "Next call (C)")),
            (
                "Value",
                self.go_to_change,
                ("Previous change of a value (Shift+V)", "Next change of a value (V)"),
            ),
        ):
            tools.addWidget(make_pair(text, callback, tips))
        self.other_end = make_button(
            "Call ⇄ return", self.go_to_other_end, "The return of a call, or its call (R)"
        )
        tools.addWidget(self.other_end)
        tools.addStretch(1)
        self.follows_cursor = self.make_follow_box()
        tools.addWidget(self.follows_cursor)
        tools.addWidget(QtWidgets.QLabel("Show in"))
        tools.addWidget(self.follows_disassembly)
        tools.addWidget(self.follows_pseudocode)
        tools.addWidget(self.bookmarks_button)
        split = QtWidgets.QSplitter()
        split.addWidget(self.table)
        split.addWidget(self.panel)
        split.setStretchFactor(0, 1)
        split.setSizes([1000, 320])
        split.setChildrenCollapsible(False)
        layout = QtWidgets.QVBoxLayout(self.parent)
        layout.addLayout(top)
        layout.addLayout(tools)
        layout.addWidget(split, 1)
        layout.addWidget(self.position)
        layout.addWidget(self.missed)
        layout.addWidget(self.message)
        self.parent.resize(1200, 560)

    def keys(self):
        return {
            (Key.Key_O, PLAIN): lambda: self.go_to_occurrence(True),
            (Key.Key_O, SHIFT): lambda: self.go_to_occurrence(False),
            (Key.Key_C, PLAIN): lambda: self.go_to_call(True),
            (Key.Key_C, SHIFT): lambda: self.go_to_call(False),
            (Key.Key_V, PLAIN): lambda: self.go_to_change(True),
            (Key.Key_V, SHIFT): lambda: self.go_to_change(False),
            (Key.Key_R, PLAIN): self.go_to_other_end,
            (Key.Key_G, PLAIN): lambda: self.place.setFocus(),
            (Key.Key_B, PLAIN): self.edit_bookmark,
            (Key.Key_Return, PLAIN): self.jump_to_disassembly,
            (Key.Key_Enter, PLAIN): self.jump_to_disassembly,
            (Key.Key_F5, PLAIN): self.jump_to_pseudocode,
            (Key.Key_Escape, PLAIN): lambda: self.go_back(self.past, self.future),
            (Key.Key_Return, CONTROL): lambda: self.go_back(self.future, self.past),
            (Key.Key_C, CONTROL): lambda: self.table.copy_current(),
        }

    def OnClose(self, form):
        self.pause.stop()
        self.hub.event_chosen.disconnect(self.show_chosen)
        self.hub.has_timeline = False
        super().OnClose(form)

    # ---- The recording ----

    def show(self, number=None, event=None, place=None):
        """Shows a recording from an event on. `place` is a text and options for it."""
        if number is not None:
            self.wanted = None if number == self.hub.active() else number
        self.start = (event, place)
        self.state = None
        self.on_change()

    def refresh(self):
        self.show_recordings()
        row = self.hub.find(self.number)
        if not row or row["status"] not in ("ready", "partial"):
            self.show_absence(row)
            return
        status = self.attempt(lambda: ask("status", self.number))
        if status is None:
            return
        state = {name: status[name] for name in DECISIVE}
        state["program"] = status["program"]["database"]
        is_other = not self.recording or self.recording.status["key"] != status["key"]
        if state != self.state:
            recording = self.attempt(lambda: Recording(self.number))
            if not recording:
                return
            self.state, self.recording = state, recording
            self.show_recording(is_other)
        self.show_bookmarks()

    def show_recordings(self):
        rows = self.hub.rows
        if self.hub.find(self.wanted) is None:
            self.wanted = None
        self.number = self.wanted or self.hub.active()
        self.recordings.clear()
        for row in rows:
            self.recordings.addItem(row["name"])
        numbers = [row["recording"] for row in rows]
        self.recordings.setCurrentIndex(numbers.index(self.number) if self.number else -1)
        self.recordings.setEnabled(len(rows) > 1)

    def choose_recording(self, at):
        self.show(self.hub.rows[at]["recording"])

    def show_absence(self, row):
        self.recording = self.state = None
        self.filter.setEnabled(False)
        self.panel.show_rows([])
        if not row:
            text = "No recording is attached. Open Chernobog, Execution Traces to import one."
        elif row["status"] == "loading":
            text = "The recording is being loaded."
        else:
            text = sentence("the recording cannot be used: %s" % (row["failure"] or row["status"]))
        self.table.show_nothing(text)

    def show_recording(self, is_other):
        details = self.recording.status["details"]
        if is_other or not self.table.has_rows():
            number, event = self.hub.shown_event or (None, 0)
            is_known = number == self.number and event < details["instructions"]
            event = event if is_known else 0
        else:
            event = self.table.current[0]
        if is_other:
            self.past, self.future = [], []
            self.filter.forget()
        event, place = (event, None) if self.start is None else self.start
        if place:
            self.filter.forget()
            self.filter.set_place(*place)
        self.start = None
        self.filter.setEnabled(True)
        self.attempt(lambda: self.filter.show_recording(self.recording))
        self.table.modules = {
            row["module"]: row["path"] for row in self.recording.known_rows("modules")
        }
        self.table.mode, self.table.architecture = details["mode"], details["architecture"]
        self.show_columns(details)
        self.open(event or 0)

    def show_columns(self, details):
        """Hides columns that would have the same in every row."""
        is_system = details["mode"] == "system"
        self.table.titles.setHeaderData(
            columns.CONTEXT, QtCore.Qt.Orientation.Horizontal, "CPU" if is_system else "Thread"
        )
        processes = {row["process"] for row in self.recording.known_rows("contexts")}
        self.table.show_column(columns.PROCESS, len(processes) > 1)
        self.table.show_column(columns.WINDOW, details["windows"] > 1)

    def apply_filter(self):
        if self.recording:
            self.message.setText("")
            self.open(self.table.current[0])

    def open(self, event):
        """Loads the rows for the filter as it is now."""
        number = self.recording.number
        # Without rows, nothing else would tell why.
        problems = []

        def load(**options):
            try:
                return ask("events", number, **options)
            except TraceError as error:
                problems.append(sentence(str(error)))
                raise

        timeline = Timeline(load, self.filter.options())
        self.table.placeholder = "Nothing in the recording fits these conditions."
        count = self.recording.status["details"]["instructions"]
        self.is_opening = True
        self.table.show_timeline(timeline, count, event)
        if problems:
            self.table.show_nothing(problems[0])
        self.is_opening = False
        self.show_current()

    # ---- The current event ----

    def event(self):
        """The current row of the answers, or nothing."""
        row = self.table.current_row()
        return row.event if row else None

    def show_current(self):
        event = self.event()
        for widget in (self.other_end, self.place):
            widget.setEnabled(event is not None)
        if not event:
            self.position.setText("")
            return
        if not self.is_following:
            self.hub.choose_event(self.number, event["event"])
        details = self.recording.status["details"]
        parts = [
            "Event %s of %s" % (number_text(event["event"]), number_text(details["instructions"])),
            context_name(details["mode"], event["context"]),
        ]
        if event["space"] is not None:
            parts.append(space_name(event))
        if details["omitted"] is None:
            parts.append("omitted instructions: unknown")
        elif details["omitted"]:
            parts.append("%s omitted" % count_text(details["omitted"], "instruction"))
        if not details["closed"]:
            parts.append("the recorder was interrupted")
        if self.recording.status["scope"]:
            parts.append("only a part of the recording is used")
        self.position.setText(" · ".join(parts))
        self.other_end.setEnabled(self.other_end_of(event))

    def show_chosen(self):
        """Goes to the event that another window has chosen."""
        number, chosen = self.hub.shown_event
        event = self.event()
        is_here = number == self.number and self.recording is not None
        if self.is_following or (is_here and event and event["event"] == chosen):
            return
        # The conditions can hide the event, and then the windows show different ones.
        self.is_following = True
        try:
            if is_here:
                self.go_to(chosen, takes_focus=False)
            else:
                self.show(number, event=chosen)
        finally:
            self.is_following = False

    def follow_soon(self):
        """After the user has chosen another event, but not when rows were only loaded."""
        self.show_current()
        if not self.is_opening:
            self.pause.start()

    def follow(self):
        """Shows the current instruction in other windows of IDA."""
        event = self.event()
        address = database_address(event) if event else None
        if address is None or self.is_closed:
            return
        has_focus = self.table.hasFocus()
        # Nobody wants the cursor to move away from where it has just been put.
        origin = self.hub.cursor
        shows_disassembly = self.follows_disassembly.isChecked()
        shows_pseudocode = self.follows_pseudocode.isChecked()
        if shows_disassembly and origin != ida_kernwin.BWN_DISASM:
            show_in_disassembly(address)
        if shows_pseudocode and origin != ida_kernwin.BWN_PSEUDOCODE:
            if show_in_pseudocode(address) is None:
                # Try again later.
                self.pause.start()
        # IDA only knows the whole window.
        if has_focus and not self.table.hasFocus():
            self.table.setFocus()

    def jump_to_disassembly(self):
        self.jump(show_in_disassembly)

    def jump_to_pseudocode(self):
        self.jump(show_in_pseudocode)

    def jump(self, show):
        event = self.event()
        if not event:
            return
        self.pause.stop()
        address = database_address(event)
        if address is None:
            self.message.setText("This code is not in the database.")
        elif not show(address, True):
            self.message.setText("IDA cannot show this address there.")

    def follow_cursor(self, spot, row):
        """Shows the executions of what the cursor is on instead of those of other code.

        The other conditions stay. Without such a place, the event is enough.
        """
        place = self.place_like(spot) if self.recording else None
        if place is None or place[1] == self.filter.place:
            return
        self.filter.set_place(*place)
        self.message.setText("")
        self.is_following = True
        try:
            self.open(row["event"] if row else self.table.current[0])
        finally:
            self.is_following = False
        self.pause.start()

    def place_like(self, spot):
        """What the cursor is on, as the conditions have it now: an instruction or a function."""
        addresses = self.filter.place.get("address", self.filter.place.get("recorded_address"))
        if isinstance(addresses, list):
            return None if spot.function is None else function_place(spot.function)
        # Whoever has typed a range wants to see just that.
        is_range = isinstance(addresses, str) and ":" in addresses
        if addresses is None or is_range or spot.code is None:
            return None
        return instruction_place(spot.code)

    # ---- Navigation ----

    def go_to(self, number, takes_focus=True):
        """Makes an event the current one. One can return from there."""
        before = self.event()
        is_shown = self.table.change(lambda: self.table.reach(number))
        if is_shown is None:
            return
        if before and before["event"] != number:
            self.past.append(before["event"])
            self.future = []
        text = "" if is_shown else "The conditions hide event %s." % number_text(number)
        self.message.setText(text)
        if takes_focus:
            self.table.setFocus()

    def go_back(self, source, target):
        event = self.event()
        if source and event:
            target.append(event["event"])
            number = source.pop()
            self.table.change(lambda: self.table.reach(number))
            self.message.setText("")

    def go_to_typed(self):
        text = self.place.text().replace(",", "").replace(" ", "").replace("'", "")
        try:
            number = int(text, 0)
        except ValueError:
            self.message.setText("This is not the number of an event.")
            return
        count = self.recording.status["details"]["instructions"]
        if 0 <= number < count:
            self.go_to(number)
        else:
            self.message.setText("The last event is %s." % number_text(count - 1))

    def search(self, find, what):
        """Goes to the event that `find` returns."""
        event = self.event()
        if not event:
            return
        self.message.setText("")
        # The answer can be that there is none.
        found = self.attempt(lambda: (find(event),))
        if found and found[0] is None:
            self.message.setText("There is no %s." % what)
        elif found:
            self.go_to(found[0])

    def go_to_occurrence(self, is_forward):
        timeline = self.table.timeline
        self.search(
            lambda event: timeline.find_occurrence(event, event["event"], is_forward),
            "%s execution of this instruction" % ("later" if is_forward else "earlier"),
        )

    def go_to_last_occurrence(self, is_last):
        timeline, count = self.table.timeline, self.recording.status["details"]["instructions"]
        # The search begins after or before an event, which does not have to exist.
        start = count if is_last else -1
        self.search(
            lambda event: timeline.find_occurrence(event, start, not is_last), "such execution"
        )

    def go_to_call(self, is_forward):
        timeline = self.table.timeline
        self.search(
            lambda event: timeline.find_call(event["event"], is_forward),
            "%s call" % ("later" if is_forward else "earlier"),
        )

    def go_to_change(self, is_forward, value=None):
        value = value or self.value or self.ask_value()
        if not value:
            return
        self.value = value
        timeline = self.table.timeline
        self.search(
            lambda event: timeline.find_change(value, event, is_forward),
            "%s change of %s" % ("later" if is_forward else "earlier", value),
        )

    def ask_value(self):
        text, is_accepted = QtWidgets.QInputDialog.getText(
            self.parent, "Changes of a value", "Name of a register, or address in the recording"
        )
        self.value = text.strip() if is_accepted else None
        return self.value

    @staticmethod
    def other_end_of(event):
        return event["flow"] in ("call", "indirect-call", "return")

    def go_to_other_end(self):
        event = self.event()
        if not event or not self.other_end_of(event):
            self.message.setText("This is neither a call nor a return.")
            return
        answer = self.attempt(lambda: self.table.timeline.find_other_end(event))
        if not answer:
            return
        if answer["rows"]:
            self.go_to(answer["rows"][0]["event"])
        if answer["reason"]:
            self.message.setText(sentence(answer["reason"]))

    # ---- Filters ----

    def show_only(self, name, options):
        self.filter.use(name, options)

    def show_place(self, text, options):
        self.filter.set_place(text, options)
        self.apply_filter()

    def show_address(self, event):
        address = database_address(event)
        if address is None:
            options = {"recorded_address": event["address"]}
            if event["space"] is not None:
                options["space"] = event["space"]
            self.show_place(event["address"], options)
        else:
            self.show_place(*instruction_place(address))

    def show_function(self, address):
        place = function_place(address)
        if place:
            self.show_place(*place)

    # ---- Bookmarks ----

    def show_bookmarks(self):
        answer = self.attempt(lambda: ask("bookmarks", self.number))
        rows = answer["rows"] if answer else []
        self.table.bookmarks = {row["event"]: row for row in rows}
        self.table.viewport().update()
        self.panel.show_rows(rows)

    def change_bookmarks(self, **options):
        answer = self.attempt(lambda: ask("bookmarks", self.number, **options))
        self.hub.refresh()
        return answer

    def edit_bookmark(self):
        event = self.event()
        if event:
            self.panel.edit(event["event"])

    # ---- Menu ----

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, point)

    def make_menu(self):
        event = self.event()
        if not event:
            return None
        menu = QtWidgets.QMenu(self.table)
        add = add_action
        address = database_address(event)
        has_address = address is not None
        add(menu, "Show in the disassembly", self.jump_to_disassembly, "Enter", has_address)
        add(menu, "Show in the pseudocode", self.jump_to_pseudocode, "F5", has_address)
        menu.addSeparator()
        add(menu, "Next execution", lambda: self.go_to_occurrence(True), "O")
        add(menu, "Previous execution", lambda: self.go_to_occurrence(False), "Shift+O")
        add(menu, "First execution", lambda: self.go_to_last_occurrence(False))
        add(menu, "Last execution", lambda: self.go_to_last_occurrence(True))
        text = "Call of this return" if event["flow"] == "return" else "Return of this call"
        add(menu, text, self.go_to_other_end, "R", self.other_end_of(event))
        self.add_changes(menu.addMenu("Changes of"), event, add)
        self.add_windows(menu.addMenu("Go to window"), add)
        menu.addSeparator()
        only = menu.addMenu("Show only")
        add(only, "This address", lambda: self.show_address(event))
        function = has_address and bool(function_range(address))
        add(only, "This function", lambda: self.show_function(address), is_enabled=function)
        self.add_domains(only, event, add)
        add(menu, "Show everything", self.filter.clear, is_enabled=bool(self.filter.options()))
        menu.addSeparator()
        number = event["event"]
        marked = number in self.table.bookmarks
        add(menu, "Edit the bookmark…" if marked else "Bookmark…", self.edit_bookmark, "B")
        remove = self.change_bookmarks
        add(menu, "Remove the bookmark", lambda: remove(remove=number), is_enabled=marked)
        add(menu, "Copy", self.table.copy_current, "Ctrl+C")
        return menu

    def add_changes(self, menu, event, add):
        """What the instruction has changed, and anything else that has a name."""
        written = [
            access["address"] for access in event["accesses"] or () if access["kind"] == "write"
        ]
        for value in [*(event["registers"] or ()), *written]:
            for is_forward, text in ((True, "Next change of %s"), (False, "Previous change of %s")):
                add(
                    menu,
                    text % value,
                    lambda value=value, is_forward=is_forward: self.go_to_change(is_forward, value),
                )
        add(menu, "Something else…", lambda: self.ask_value() and self.go_to_change(True))

    def add_windows(self, menu, add):
        windows = {}
        has_few = self.number_of_windows() <= 100
        for row in self.recording.known_rows("windows") if has_few else []:
            first = min(windows.get(row["window"], row["first"]), row["first"])
            windows[row["window"]] = first
        for window, first in sorted(windows.items()):
            text = "%d, from event %s" % (window, number_text(first))
            add(menu, text, lambda first=first: self.go_to(first))
        add(menu, "Another one…", self.ask_window, is_enabled=self.number_of_windows() > 1)

    def number_of_windows(self):
        return self.recording.status["details"]["windows"]

    def ask_window(self):
        window, is_accepted = QtWidgets.QInputDialog.getInt(
            self.parent, "Recording window", "Number of the window", 0, 0
        )
        if is_accepted:
            self.go_to_window(window)

    def go_to_window(self, window):
        options = {"window": window, "limit": 1}
        answer = self.attempt(lambda: ask("events", self.number, **options))
        if answer and answer["rows"]:
            self.go_to(answer["rows"][0]["event"])
        elif answer:
            self.message.setText("Nothing ran in window %d." % window)

    def add_domains(self, menu, event, add):
        """Conditions for where the instruction ran."""
        mode = self.recording.status["details"]["mode"]
        if event["context"] is not None:
            options = {"lane": event["lane"], "context": event["context"]}
            text = context_name(mode, event["context"])
            add(menu, text, lambda: self.show_only("context", options))
        if event["process"] is not None:
            process = {"process": event["process"]}
            text = "Process %d" % event["process"]
            add(menu, text, lambda: self.show_only("context", process))
        elif event["space"] is not None:
            space = {"space": event["space"]}
            add(menu, space_name(event), lambda: self.show_only("context", space))
        if event["module"] is not None:
            module = {"module": event["module"]}
            add(menu, "This module", lambda: self.show_only("module", module))
        window = {"window": event["window"]}
        text = "Window %d" % event["window"]
        add(menu, text, lambda: self.show_only("window", window))
