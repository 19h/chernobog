"""The window that shows what a function does for every input, with labels from recordings."""

import html

import ida_funcs
import ida_kernwin
from PySide6 import QtCore, QtWidgets

from .fixed_values import FixedValues, data_inputs, variable_input
from .places import (
    database_address,
    find_address,
    function_at,
    location_text,
    number_size,
    show_in_disassembly,
    show_in_pseudocode,
)
from .question import TraceError, ask, ask_view
from .symbolic import (
    compared_text,
    contradiction_texts,
    explain_label,
    explain_variable,
    line_text,
    omission_texts,
    problem_text,
    progress_text,
    shorten,
    summary_text,
    variable_places,
)
from .symbolic_table import LineTable
from .texts import count_text, file_name, number_text
from .widgets import (
    TraceWindow,
    add_action,
    copy_text,
    make_button,
    make_label,
    make_pair,
    make_row,
    show_menu,
)

TITLE = "Z3 Pseudocode"
# The plugin works on a view for so long, in milliseconds. More time is a multiple of it.
LIMIT = 20000
MORE = 4
# Milliseconds between two looks at the work.
PAUSE = 30
# A view that took longer is not made again without being asked for.
SHORT = 1000
# Lines that are copied or saved at once.
PART = 10000
# Contradictions that are shown.
MOST_NOTES = 4
# Lines in a menu.
MOST_LINES = 20
MOST_STEPS = 100


class SymbolicWindow(TraceWindow):
    """`windows` opens the other ones: it has `show_event`, `show_address`, `show_values` and
    `show_values_at`."""

    title = TITLE
    # The text does not depend on any recording.
    needs_recording = False

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        self.fixed = FixedValues(self.change_fixed, lambda text: self.message.setText(text))
        self.forget()
        # The functions that were shown, each with an address in it, and which one it is now.
        self.steps = []
        self.step = -1

    def forget(self):
        """Nothing is shown."""
        # The number of the view, and the start of its function.
        self.view = None
        self.start = None
        self.status = None
        self.evidence = None
        # Of the text and the labels in the table.
        self.version = self.label_version = 0
        # The last variable somebody wanted to know about: the version of the text and its name,
        # and the answer.
        self.variable = None
        # Where the text shall be shown when there is one.
        self.wanted = None
        self.limit = LIMIT
        # The state of the database and of the recordings for which it was made.
        self.edits = self.revision = None
        self.is_old = False
        self.omissions = []

    # ---- Widgets ----

    def build(self):
        self.place = QtWidgets.QLineEdit()
        self.place.setPlaceholderText("Name or address of a function")
        self.place.returnPressed.connect(self.go_to_typed)
        tips = ("The function that was shown before", "The function that was shown after it")
        self.walks = make_pair("Function", self.walk, tips)
        self.summary = make_label()
        self.more_time = make_button(
            "More time", self.take_more_time, "Work on this function again, for longer"
        )
        self.update_button = make_button(
            "Update", self.load_again, "The database has changed. Make the text again"
        )
        self.stop_button = make_button("Stop", self.stop, "End the work, and keep what is there")
        # A text with nothing but a problem has no lines, and so no menu.
        self.fixed_button = make_button(
            "Fixed values…", self.show_fixed, "Change the values that you have given to inputs"
        )
        self.notes = make_label()
        self.notes.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextBrowserInteraction)
        self.notes.linkActivated.connect(self.open_link)
        self.table = LineTable(self.load_lines, self.name_recording)
        self.table.chosen.connect(self.open_line)
        self.table.menu_wanted.connect(self.show_menu)
        self.table.moved.connect(self.show_details)
        self.table.search_wanted.connect(self.search)
        self.pattern = QtWidgets.QLineEdit()
        self.pattern.setPlaceholderText("Find in the text")
        self.pattern.returnPressed.connect(lambda: self.search(True))
        tips = ("The line before with this text (Shift+F3)", "The next line with this text (F3)")
        self.searches = make_pair("Find", self.search, tips)
        self.save_button = make_button("Save…", self.save, "Write the text to a file")
        self.details = make_label()
        self.timer = QtCore.QTimer(self.parent)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.poll)
        self.pause = QtCore.QTimer(self.parent)
        self.pause.setSingleShot(True)
        self.pause.setInterval(50)
        self.pause.timeout.connect(self.follow_event)
        self.hub.event_chosen.connect(self.pause.start)
        layout = QtWidgets.QVBoxLayout(self.parent)
        row = make_row(self.walks, self.place, self.make_follow_box())
        row.setStretch(1, 1)
        layout.addLayout(row)
        row = make_row(
            self.summary, self.fixed_button, self.more_time, self.update_button, self.stop_button
        )
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.notes)
        layout.addWidget(self.table, 1)
        row = make_row(self.pattern, self.searches, self.save_button)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.details)
        layout.addWidget(self.message)
        self.parent.resize(900, 700)
        self.show_state()

    def OnClose(self, form):
        self.timer.stop()
        self.pause.stop()
        self.hub.event_chosen.disconnect(self.pause.start)
        self.close_view()
        super().OnClose(form)

    # ---- Which function ----

    def show_function(self, address):
        """Shows the function that contains an address, at the line for it."""
        start = function_at(address)
        if start is None:
            self.message.setText("There is no function at this address.")
            return
        if start != self.start:
            self.add_step(start, address)
            self.load(start, address)
            return
        line = self.table.current_line()
        if line is None or line["address"] != "%#x" % address:
            self.wanted = address
            self.find_wanted()
        self.steps[self.step] = (start, address)

    def add_step(self, start, address):
        del self.steps[self.step + 1 :]
        self.steps.append((start, address))
        del self.steps[:-MOST_STEPS]
        self.step = len(self.steps) - 1

    def walk(self, is_forward):
        """Shows the function before or after the current one in the order of somebody's visits."""
        step = self.step + (1 if is_forward else -1)
        if 0 <= step < len(self.steps):
            self.step = step
            self.load(*self.steps[step])

    def go_to_typed(self):
        address = find_address(self.place.text())
        if address is None:
            self.message.setText("There is nothing with this name or address.")
        else:
            self.show_function(address)
            self.table.setFocus()

    def follow_cursor(self, spot, _row):
        address = spot.function if spot.code is None else spot.code
        if spot.function is not None:
            self.show_function(address)

    def follow_event(self):
        """Shows the code of the event that all windows show."""
        # The cursor was there before the event.
        if self.hub.shown_event is None or self.hub.cursor is not None:
            return
        if not self.hub.follows_cursor:
            return
        number, event = self.hub.shown_event
        rows = self.attempt(
            lambda: ask("events", number, everything=True, limit=1, **{"from": event})["rows"]
        )
        address = database_address(rows[0]) if rows else None
        if function_at(address) is not None:
            self.show_function(address)

    # ---- The view ----

    def asking(self, work):
        """Like `attempt`. What the plugin itself changes in the database makes nothing old."""
        before = self.hub.edits
        result = self.attempt(work)
        if self.edits is not None:
            self.edits += self.hub.edits - before
        return result

    def load(self, start, address, limit=LIMIT):
        """Makes the text of another function, or of the same one again."""
        if self.is_asking:
            return
        self.message.setText("")
        self.close_view()
        self.forget()
        self.start, self.wanted, self.limit = start, address, limit
        self.edits, self.revision = self.hub.edits, self.hub.revision
        self.table.show_lines(0)
        self.place.setText(location_text(start) or "%#x" % start)
        options = self.fixed.options(start)
        answer = self.asking(lambda: ask_view("open", start, limit=limit, **options))
        if answer is not None:
            self.view = answer["view"]
            self.label()
            self.poll()
        self.show_state()

    def current_address(self):
        """The address of the current line, or the start of the function."""
        line = self.table.current_line()
        return self.start if line is None or not line["address"] else int(line["address"], 16)

    def load_again(self, limit=None):
        self.load(self.start, self.current_address(), limit or self.limit)

    def change_fixed(self, start, values):
        """Makes the text for other values of inputs. Nothing changes when one is not possible."""
        if self.is_asking or start != self.start:
            return
        address, limit, before = self.current_address(), self.limit, self.fixed.list(start)
        self.fixed.keep(start, values)
        self.load(start, address, limit)
        if self.view is None:
            problem = self.message.text()
            self.fixed.keep(start, before)
            self.load(start, address, limit)
            self.message.setText(problem)

    def take_more_time(self):
        self.load_again(self.limit * MORE)

    def label(self):
        """Compares the view with the recordings that are attached now."""
        self.revision = self.hub.revision
        answer = self.asking(lambda: ask_view("label", self.view))
        self.omissions = omission_texts(answer) if answer else []

    def close_view(self):
        if self.view is None:
            return
        try:
            ask_view("close", self.view)
        except TraceError:
            # The plugin has forgotten it.
            pass
        self.view = None

    def stop(self):
        self.asking(lambda: ask_view("cancel", self.view))
        self.timer.start(0)

    def refresh(self):
        """After recordings or the database were changed."""
        if self.start is None:
            address = ida_kernwin.get_screen_ea()
            if function_at(address) is not None:
                self.show_function(address)
            return
        if self.edits != self.hub.edits:
            if function_at(self.start) != self.start:
                self.close_view()
                self.forget()
                self.table.show_lines(0)
                self.message.setText("This function is not in the database any more.")
            elif self.status is None or self.time_used() < SHORT:
                self.load_again()
            else:
                self.is_old = True
        elif self.revision != self.hub.revision and self.view is not None:
            self.label()
            self.timer.start(0)
        self.show_state()

    def time_used(self):
        """Milliseconds until the text was there, or until now as far as anybody knows."""
        times = self.status["milliseconds"]
        return times.get("total", self.limit)

    def poll(self):
        """Takes what is new, and looks again while somebody works on it."""
        if self.view is None:
            return
        if self.is_asking:
            self.timer.start(PAUSE)
            return
        status = self.asking(lambda: ask_view("status", self.view))
        if status is None:
            self.show_state()
            return
        self.status = status
        labels = status["labels"] or {"working": False, "version": 0}
        if status["version"] != self.version:
            self.version, self.label_version = status["version"], labels["version"]
            self.keep_place()
            self.table.show_lines(status["lines"])
            self.find_wanted()
            self.evidence = None
        elif labels["version"] != self.label_version:
            self.label_version = labels["version"]
            self.table.lines.forget_labels()
        if labels["version"] and (self.evidence or {}).get("version") != labels["version"]:
            self.evidence = self.asking(lambda: ask_view("evidence", self.view))
        if status["waiting"]:
            self.timer.start(0)
        elif status["working"] or labels["working"]:
            self.timer.start(PAUSE)
        self.show_state()

    def keep_place(self):
        """A longer text shows the same code as the quick one."""
        line = self.table.current_line()
        if self.wanted is None and line is not None and line["address"]:
            self.wanted = int(line["address"], 16)

    def find_wanted(self):
        """Goes to the line for an address when there is a text."""
        if self.wanted is None or not self.table.lines.count:
            return
        wanted, self.wanted = self.wanted, None
        answer = self.asking(lambda: ask_view("find", self.view, address="%#x" % wanted))
        if answer and answer["line"] is not None:
            self.table.select_row(answer["line"])

    def load_lines(self, first, count):
        """Qt asks for them while it draws, where nobody can be told about problems."""
        if self.view is None:
            return []
        try:
            return ask_view("lines", self.view, count=count, **{"from": first})["lines"]
        except TraceError:
            return []

    # ---- What is known about it ----

    def name_recording(self, number):
        row = self.hub.find(number)
        return file_name(row["path"]) if row else "recording %d" % number

    def show_state(self):
        status = self.status
        is_working = status is not None and (
            status["working"] or bool(status["labels"] and status["labels"]["working"])
        )
        self.stop_button.setVisible(is_working)
        self.update_button.setVisible(self.is_old)
        self.fixed_button.setVisible(bool(self.fixed.list(self.start)))
        has_text = bool(self.table.lines.count)
        is_partial = status is not None and status["detail"] in ("quick", "partial")
        self.more_time.setVisible(is_partial and not status["working"])
        for widget in (self.pattern, self.searches, self.save_button):
            widget.setEnabled(has_text)
        self.walks.setEnabled(len(self.steps) > 1)
        text = ""
        if status is not None:
            parts = [summary_text(status, self.evidence), progress_text(status)]
            text = " · ".join(part for part in parts if part)
        elif self.view is not None:
            text = "Working on the function…"
        self.summary.setText(text)
        self.summary.setToolTip(compared_text(self.evidence))
        self.show_notes()
        self.show_details()

    def show_notes(self):
        """Contradictions, and why something is missing. They must not be overlooked."""
        found = contradiction_texts(self.evidence, self.name_recording)
        lines = []
        for text, event in found[:MOST_NOTES]:
            line = html.escape(text)
            if event is not None:
                line += ' <a href="%d:%d">Show the event</a>' % event
            lines.append("⚠ " + line)
        if len(found) > MOST_NOTES:
            lines.append("and %s more" % number_text(len(found) - MOST_NOTES))
        texts = [problem_text(self.status) if self.status else "", *self.omissions]
        lines += [html.escape(text) for text in texts if text]
        if self.is_old:
            lines.append("The database has changed since this text was made.")
        self.notes.setText("<br>".join(lines))
        self.notes.setVisible(bool(lines))

    def open_link(self, link):
        number, event = map(int, link.split(":"))
        self.windows.show_event(number, event)

    def show_details(self):
        line = self.table.current_line()
        rows = self.table.selected_rows()
        if line is None:
            self.details.setText("")
        elif len(rows) > 1:
            self.details.setText("%s selected" % count_text(len(rows), "line"))
        else:
            texts = [explain_label(line.get("label"), self.name_recording)]
            variable = self.find_variable(self.table.marked)
            if variable:
                texts.append(explain_variable(variable))
            self.details.setText("\n".join(text for text in texts if text))

    def find_variable(self, token):
        """What is known about a token when it is a variable of this text, or nothing."""
        if not token or token[0] != "variable" or self.view is None:
            return None
        wanted = self.version, token[1]
        if self.variable is None or self.variable[0] != wanted:
            try:
                answer = ask_view("variable", self.view, variable=token[1])
            except TraceError:
                # A newer text can have other variables.
                answer = None
            self.variable = wanted, answer
        return self.variable[1]

    # ---- What the user does ----

    def open_line(self, token, line):
        """Shows the function or the data of a token, or else the code of the line."""
        address = int(token[2], 16) if token and len(token) > 2 and token[2] else None
        if address is not None and function_at(address) == address:
            self.show_function(address)
            return
        if address is None and line["address"]:
            address = int(line["address"], 16)
        if address is not None:
            show_in_disassembly(address)

    def show_menu(self, token, point):
        show_menu(self.make_menu(token), point)

    def make_fixed_menu(self):
        menu = QtWidgets.QMenu(self.parent)
        self.fixed.add_list(menu, self.start)
        return menu

    def show_fixed(self):
        button = self.fixed_button
        show_menu(self.make_fixed_menu(), button.mapToGlobal(button.rect().bottomLeft()))

    def make_menu(self, token):
        line = self.table.current_line()
        menu = QtWidgets.QMenu(self.table)
        address = int(line["address"], 16) if line["address"] else None
        target = int(token[2], 16) if token and len(token) > 2 and token[2] else None
        if target is not None:
            function = ida_funcs.get_func(target)
            if function and function.start_ea == target:
                text = "Show what %s does" % token[1]
                add_action(menu, text, lambda: self.show_function(target))
            text = "Show %s in the disassembly" % token[1]
            add_action(menu, text, lambda: show_in_disassembly(target, True))
            size = number_size(target)
            if size:
                at_start, always = data_inputs(token[1], target, size)
                self.fixed.add_choice(menu, self.start, at_start, " at the start")
                self.fixed.add_choice(menu, self.start, always, " all the time")
            menu.addSeparator()
        variable = self.find_variable(token)
        if variable:
            self.add_variable(menu, variable)
            menu.addSeparator()
        for text, show in (
            ("Show the code in the disassembly", show_in_disassembly),
            ("Show the code in the pseudocode", show_in_pseudocode),
        ):
            add_action(
                menu,
                text,
                lambda show=show: show(address, True),
                is_enabled=address is not None,
            )
        menu.addSeparator()
        label = line.get("label") or {}
        is_recorded = label.get("label") == "recorded"
        add_action(
            menu,
            "Go to the first execution",
            lambda: self.windows.show_event(label["recording"], label["event"]),
            is_enabled=is_recorded,
        )
        is_known = address is not None and self.hub.current_event() is not None
        add_action(
            menu,
            "Show recorded executions",
            lambda: self.windows.show_address(address),
            is_enabled=is_known,
        )
        add_action(
            menu,
            "Show observed values",
            lambda: self.windows.show_values({"address": "%#x" % address}, "", address),
            is_enabled=is_known,
        )
        menu.addSeparator()
        add_action(menu, "Copy", self.table.copy, "Ctrl+C")
        add_action(menu, "Copy the whole text", self.copy_all)
        add_action(menu, "Save the text…", self.save)
        add_action(menu, "Save as formulas for solvers…", self.save_formulas)
        row, version = self.table.current_row(), self.version
        add_action(
            menu,
            "Save with the question how to get to this line…",
            lambda: self.save_formulas(row, version),
            is_enabled=address is not None or bool(label),
        )
        return menu

    def add_variable(self, menu, variable):
        """Where a variable gets its value, in the text and in recordings."""
        name, lines = variable["variable"], variable["set"]
        if len(lines) > 1:
            part = menu.addMenu("Lines that set %s" % name)
            for row in lines[:MOST_LINES]:
                text = shorten(line_text(self.table.lines.line(row)).strip())
                add_action(part, text, lambda row=row: self.table.select_row(row))
            if len(lines) > MOST_LINES:
                rest = "and %s more" % number_text(len(lines) - MOST_LINES)
                add_action(part, rest, None, is_enabled=False)
        elif lines:
            text = "Go to the line that sets %s" % name
            add_action(menu, text, lambda: self.table.select_row(lines[0]))
        places = variable_places(variable)
        here = variable_places(variable, self.table.current_row())
        choices = [("Show observed values of %s", places)]
        if here and here != places:
            choices.append(("Show observed values of %s from this line", here))
        title = "%s in %s" % (name, ida_funcs.get_func_name(self.start))
        for text, chosen in choices:
            add_action(
                menu,
                text % name,
                lambda chosen=chosen: self.windows.show_values_at(title, chosen, self.start),
                is_enabled=bool(chosen) and self.hub.current_event() is not None,
            )
        wanted = variable_input(variable)
        if wanted:
            self.fixed.add_choice(menu, self.start, wanted)

    def search(self, is_forward):
        """Goes to the next line with the text, or to the one before."""
        text = self.pattern.text()
        if not text or not self.table.lines.count:
            return
        self.message.setText("")
        row, count = self.table.current_row(), self.table.lines.count
        if row is None:
            first = 0 if is_forward else count - 1
        else:
            first = row + (1 if is_forward else -1)
        answer = {"line": None}
        if 0 <= first < count:
            options = {"text": text, "from": first, "backward": not is_forward}
            answer = self.asking(lambda: ask_view("find", self.view, **options))
        if not answer:
            return
        if answer["line"] is None:
            where = "below" if is_forward else "above"
            self.message.setText("There is no line with this text %s." % where)
        else:
            self.table.select_row(answer["line"])

    def whole_text(self):
        """All lines, or nothing after showing why there are none."""

        def read():
            lines = []
            while len(lines) < self.table.lines.count:
                part = ask_view("lines", self.view, count=PART, **{"from": len(lines)})["lines"]
                if not part:
                    break
                lines += [line_text(line) for line in part]
            return "\n".join(lines) + "\n"

        return self.asking(read)

    def copy_all(self):
        text = self.whole_text()
        if text:
            copy_text(text)

    def save(self):
        self.write_file(".txt", "Save the text of the function", self.whole_text())

    def save_formulas(self, line=None, version=None):
        """The text for solvers. With a line of a version, they have to find an input that leads
        there."""
        options = {} if line is None else {"line": line}
        answer = self.asking(lambda: ask_view("formulas", self.view, **options))
        if not answer:
            return
        if line is not None and answer["version"] != version:
            self.message.setText("There is a newer text. Choose the line again.")
            return
        title = "Save the formulas" if line is None else "Save the question about this line"
        self.write_file(".smt2", title, answer["formulas"])

    def write_file(self, ending, title, text):
        if not text:
            return
        name = ida_funcs.get_func_name(self.start) or "function"
        # Names can have characters that files cannot have.
        name = "".join(each if each.isalnum() or each in "_-." else "_" for each in name)[:80]
        path = ida_kernwin.ask_file(True, name + ending, title)
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as file:
                file.write(text)
        except OSError as error:
            self.message.setText("The file cannot be written: %s." % error.strerror)
        else:
            self.message.setText("The text was saved.")
