"""The window that shows which values something had."""

import json

from PySide6 import QtCore, QtWidgets

from .calls import scope_of
from .history import Around
from .places import (
    database_address,
    function_at,
    function_range,
    location_text,
    read_addresses,
    show_in_disassembly,
)
from .question import TraceError, ask
from .registers import values_by_name
from .state_window import StateWindow
from .texts import count_text, number_text, sentence
from .values import (
    FORMATS,
    SCOPES,
    STATES,
    Source,
    filter_options,
    format_value,
    group_by_call,
    missing_text,
    next_what,
    summary_text,
    variable_source,
)
from .widgets import (
    ROLE,
    add_action,
    add_row,
    copy_text,
    fit_columns,
    make_button,
    make_label,
    make_pair,
    make_row,
    make_table,
    show_menu,
)

TITLE = "Observed Values"
# Different values, and observations on each side of the current event.
MOST_VALUES = 1000
LIMIT = 200
HINT = (
    "Choose an instruction and what has the value: a register such as eax, eax:after, read, "
    "write, or next for where it goes. Or choose a variable of its function."
)


class ValuesWindow(StateWindow):
    """`windows` opens the other ones: it has `show_memory`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        self.source = None
        # An address in a function, its variables, and the recording for which they were
        # listed.
        self.function = None
        self.variables = []
        self.variables_of = None
        # Options for the executions that count.
        self.options = {}
        self.answer = None
        # Which values are in `answer`.
        self.loaded = None

    # ---- Widgets ----

    def add_widgets(self, layout):
        self.address = QtWidgets.QLineEdit()
        self.address.setPlaceholderText("Instruction: name or address")
        self.address.returnPressed.connect(self.show_typed)
        self.what = QtWidgets.QComboBox()
        self.what.setEditable(True)
        self.what.setMinimumContentsLength(12)
        self.what.lineEdit().setPlaceholderText("What has the value")
        self.what.lineEdit().returnPressed.connect(self.show_typed)
        self.what.activated.connect(lambda _index: self.show_typed())
        self.shows = make_button("Show", self.show_typed)
        self.names = QtWidgets.QComboBox()
        self.names.setToolTip("Variables of this function")
        self.names.activated.connect(self.choose_variable)
        self.scopes = QtWidgets.QComboBox()
        for scope, title in SCOPES:
            self.scopes.addItem(title, scope)
        self.scopes.setToolTip("Which executions count")
        self.scopes.activated.connect(lambda _index: self.on_change())
        self.formats = QtWidgets.QComboBox()
        for look, title in FORMATS:
            self.formats.addItem(title, look)
        self.formats.setToolTip("How values are shown")
        self.formats.activated.connect(lambda _index: self.show_all())
        tips = ("Previous observation", "Next observation")
        self.observations = make_pair("Observation", self.go_to_observation, tips)
        self.heading = make_label()
        self.summary = make_label()
        self.current = make_label()
        self.values = make_table(["Value", "Times", "Percent", "First event", "In the database"])
        self.values.itemActivated.connect(self.open_item)
        self.values.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.values.customContextMenuRequested.connect(self.show_menu)
        self.by_call = QtWidgets.QCheckBox("By call of the function")
        self.by_call.setToolTip("Put the observations of each call together")
        self.by_call.toggled.connect(lambda _checked: self.load_history())
        self.history = make_table(["Event", "Value", "Instruction", "In the database"])
        self.history.itemActivated.connect(self.open_item)
        self.history_page = QtWidgets.QWidget()
        column = QtWidgets.QVBoxLayout(self.history_page)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self.by_call)
        column.addWidget(self.history, 1)
        self.places = make_table(["Line", "Instruction", "Value", "Why it cannot be observed"])
        self.places.itemActivated.connect(self.open_place)
        self.tabs = QtWidgets.QTabWidget()
        self.tabs.addTab(self.values, "Values")
        self.tabs.addTab(self.history_page, "History")
        self.tabs.addTab(self.places, "Instructions")
        self.tabs.currentChanged.connect(lambda _index: self.load_history())
        layout.addLayout(make_row(self.address, self.what, self.shows))
        layout.addLayout(make_row(self.names, self.scopes, self.formats, self.observations, None))
        layout.addWidget(self.heading)
        layout.addWidget(self.summary)
        layout.addWidget(self.current)
        layout.addWidget(self.tabs, 1)
        self.parent.resize(720, 700)

    # ---- What has the values ----

    def show_place(self, place, what, function=None):
        """Shows the values of a register or something else at an instruction.

        `place` has its "address" in the database, or its "recorded_address". `function` is
        an address in the function whose variables are offered.
        """
        self.take_place(place, what, function)
        self.on_change()

    def show_places_of(self, title, places, function):
        """Shows the values of something that gets them at several instructions, all together.

        Each place has the "address" of an instruction, and "of" for what has the value there.
        """
        first = places[0]
        self.take_place({"address": first["address"]}, first["of"], function)
        if len(places) > 1:
            self.address.clear()
            self.what.setEditText("")
        self.source = Source(title, places)
        self.on_change()

    def take_place(self, place, what, function):
        name, address = next(iter(place.items()))
        text = location_text(int(address, 16)) if name == "address" else ""
        text = text or address
        self.address.setText(text)
        self.what.setEditText(what)
        self.names.setCurrentIndex(0)
        # Without a register, the user still has to say what is wanted.
        places = [{name: address, "of": what}]
        self.source = Source("%s at %s" % (what, text), places) if what else None
        if function is not None and function_range(function):
            self.function, self.variables_of = function, None

    def show_typed(self):
        what = self.what.currentText().strip()
        if not self.address.text().strip() or not what:
            self.message.setText(HINT)
            return
        try:
            place = read_addresses(self.address.text())
        except ValueError as error:
            self.message.setText(sentence(str(error)))
            return
        if ":" in next(iter(place.values())):
            self.message.setText("This has to be a single instruction.")
            return
        self.show_place(place, what)

    def show_variable(self, address, name):
        """Shows the values of a variable of the function with this address."""
        self.take_variable(address, name)
        self.on_change()

    def take_variable(self, address, name):
        self.function, self.variables_of = address, None
        # Its places are found with those of the others.
        self.source = Source(name, [], variable={"name": name})

    def aim(self, spot):
        """Takes the variable or register under the cursor, or else the same register there."""
        chosen = self.source.variable if self.source else None
        if spot.variable:
            is_same = chosen is not None and chosen["name"] == spot.variable
            if is_same and function_at(self.function) == spot.function:
                return False
            self.take_variable(spot.function, spot.variable)
            return True
        # A variable has no value at a single instruction.
        is_variable = bool(chosen) or bool(self.source and len(self.source.places) > 1)
        if spot.code is None or (is_variable and not spot.register):
            return False
        what = next_what("" if chosen else self.what.currentText().strip(), spot.register)
        place = {"address": "%#x" % spot.code, "of": what}
        if self.source and self.source.places == [place]:
            return False
        # The variables of this function are known.
        is_same = self.function is not None and function_at(self.function) == spot.function
        function = None if is_same else spot.function
        self.take_place({"address": place["address"]}, what, function)
        return True

    def read_variables(self):
        """Lists the variables of the function, and finds the chosen one again.

        They are those of the decompiler, and what can be observed depends on the recording.
        """
        variable = self.source.variable if self.source else None
        self.variables, self.variables_of = [], self.number
        self.names.clear()
        self.names.setEnabled(False)
        if variable:
            self.source = None
        try:
            rows = ask("variables", self.number, function=self.function)["rows"]
        except TraceError:
            # The values of an instruction need no decompiler.
            if variable:
                raise
            return
        self.names.addItem("No variable of %s" % location_text(self.function))
        for row in rows:
            self.names.addItem("%s: %s" % (row["name"], row["type"]))
        self.names.setEnabled(bool(rows))
        self.variables = rows
        found = [at for at, row in enumerate(rows) if variable and row["name"] == variable["name"]]
        if found:
            self.use_variable(found[0] + 1)

    def use_variable(self, at):
        """Makes a variable, counted from 1, the source of the values. 0 is for none."""
        self.source = variable_source(self.variables[at - 1]) if at else None
        self.names.setCurrentIndex(at)
        self.address.clear()
        self.what.setEditText("")

    def choose_variable(self, at):
        self.use_variable(at)
        self.on_change()

    def offer_places(self):
        """Lists what can have a value, once for each recording."""
        if self.what.count() or not self.has("registers"):
            return
        text = self.what.currentText()
        answer = ask("registers", self.number, event=self.event["event"], parts=True)
        self.what.addItems(["next", "read", "write", *values_by_name(answer, "before")])
        self.what.setEditText(text)

    # ---- Showing ----

    def show_nothing(self, text):
        self.answer = self.loaded = None
        for table in (self.values, self.history, self.places):
            table.clear()
        for label in (self.heading, self.summary, self.current):
            label.setText("")
        self.observations.setEnabled(False)
        self.message.setText(text)

    def show_state(self):
        self.offer_places()
        if self.function is not None and self.variables_of != self.number:
            self.read_variables()
        if not self.source:
            self.show_nothing(HINT)
            return
        source = self.source
        scope = self.scopes.currentData()
        is_call = scope == "invocation"
        self.options = self.call_options() if is_call else filter_options(scope, self.event)
        self.by_call.setEnabled(self.has("transitions"))
        wanted = (self.number, source, self.options)
        if self.reloads or wanted != self.loaded:
            answer = None
            if source.places:
                options = dict(self.options, limit=MOST_VALUES, **source.options())
                answer = ask("values", self.number, **options)
            self.show_nothing("")
            self.heading.setText(self.source_text())
            self.show_places()
            if not answer:
                self.message.setText("The recording cannot tell any value of it.")
                self.tabs.setCurrentWidget(self.places)
                return
            self.answer, self.loaded = answer, wanted
            self.observations.setEnabled(True)
        self.show_all()

    def call_options(self):
        """Options for the call of the source's function that contains the current event."""
        chain = ask("calls", self.number, at=self.event["event"])["rows"]
        places = [place["address"] for place in self.source.places if "address" in place]
        function = function_at(int(places[0], 16)) if places else None
        for row in chain:
            reached = row["database_address"], row["database_reached"]
            if function is None or "%#x" % function in reached:
                return scope_of(row) or {}
        raise TraceError("absent", "the current event is in no call of this function")

    def source_text(self):
        source, variable = self.source, self.source.variable
        if not variable:
            return source.title
        parts = ["%s: %s" % (variable["name"], variable["type"])]
        if variable["argument"]:
            parts.append("argument")
        if variable["location"]:
            parts.append("in %s" % variable["location"])
        if variable["address_taken"]:
            parts.append("other code can also change it, because its address is used")
        return " · ".join(parts)

    def look(self):
        look = self.formats.currentData()
        return self.source.look if look == "automatic" else look

    def show_all(self):
        """Shows the answer in the wanted way."""
        if not self.answer:
            return
        answer, look = self.answer, self.look()
        self.values.clear()
        for row in answer["rows"]:
            texts = [
                self.value_text(row, answer["size"], look),
                number_text(row["count"]),
                "%.3f" % float(row["percent"]),
                number_text(row["first"]),
                place_text(row),
            ]
            add_row(self.values, texts, {"event": row["first"], "row": row}, numbers=(1, 2, 3))
        fit_columns(self.values)
        self.summary.setText(summary_text(answer, look))
        self.message.setText(missing_text(answer))
        self.attempt_inside(self.show_current)
        self.load_history()

    @staticmethod
    def value_text(row, size, look):
        if row["value"] is None:
            return "+%s in its image" % row["offset"] if row["offset"] is not None else "?"
        return format_value(row["value"], size, look)

    def ask_history(self, **options):
        return ask("values", self.number, history=True, **self.source.options(), **options)

    def show_current(self):
        """The last observation in the thread of the current event."""
        event = self.event
        options = filter_options("thread", event)
        rows = self.ask_history(before=event["event"] + 1, limit=1, **options)["rows"]
        if not rows:
            self.current.setText("This thread has not reached it before the current event.")
            return
        row = rows[-1]
        text = "%s at event %s" % (self.observed_text(row), number_text(row["event"]))
        place = self.source.places[row["place"]]
        if len(self.source.places) > 1 and "address" in place:
            text += ", %s" % location_text(int(place["address"], 16))
        self.current.setText("Last observation of this thread: %s" % text)

    def observed_text(self, row):
        if row["state"] != "known":
            return STATES[row["state"]]
        return self.value_text(row, self.answer["size"], self.look())

    def load_history(self):
        if self.answer and self.tabs.currentWidget() is self.history_page:
            self.attempt_inside(self.show_history)

    def show_history(self):
        self.history.clear()
        event = self.event["event"]
        count = self.status["details"]["instructions"]
        has_calls = self.by_call.isEnabled() and self.by_call.isChecked()
        options = dict(self.options, invocations=True) if has_calls else self.options
        found = Around(lambda **part: self.ask_history(**part, **options), event, count, LIMIT)
        self.history.setRootIsDecorated(has_calls)
        items = []
        for number, rows in group_by_call(found.rows()) if has_calls else [(None, found.rows())]:
            parent = self.add_call(number, rows) if has_calls else None
            items += [self.add_observation(row, parent) for row in rows]
            if parent:
                parent.setExpanded(True)
        current = max(
            (item for item in items if item.data(0, ROLE)["event"] <= event),
            key=lambda item: item.data(0, ROLE)["event"],
            default=None,
        )
        fit_columns(self.history)
        if current:
            self.history.setCurrentItem(current)
            hint = QtWidgets.QAbstractItemView.ScrollHint.PositionAtCenter
            self.history.scrollToItem(current, hint)

    def add_observation(self, row, parent):
        place = self.source.places[row["place"]]
        address = place.get("address")
        where = location_text(int(address, 16)) if address else place["recorded_address"]
        texts = [number_text(row["event"]), self.observed_text(row), where, place_text(row)]
        data = {"event": row["event"], "row": row}
        return add_row(self.history, texts, data, numbers=(0,), parent=parent)

    def add_call(self, number, rows):
        """A row for all listed observations of one invocation."""
        name = "Unknown call" if number is None else "Call %s" % number_text(number)
        values = [self.observed_text(row) for row in rows]
        text = values[0] if len(set(values)) == 1 else "%s … %s" % (values[0], values[-1])
        texts = [name, text, count_text(len(rows), "observation"), ""]
        return add_row(self.history, texts, {"event": rows[0]["event"], "row": rows[0]})

    def show_places(self):
        """Where the values come from, and why some of them cannot be told."""
        variable = self.source.variable
        if variable:
            rows = [
                (entry["line"], entry["address"], entry["of"] or "", entry["problem"] or "")
                for entry in variable["definitions"]
            ]
        else:
            rows = [("", place.get("address"), place["of"], "") for place in self.source.places]
        for line, address, what, problem in rows:
            where = location_text(int(address, 16)) or address if address else ""
            texts = [line, where, what, sentence(problem) if problem else ""]
            add_row(self.places, texts, address, numbers=(0,))
        fit_columns(self.places)

    # ---- What the user does ----

    def go_to_observation(self, is_forward):
        if not self.answer:
            return

        def find(_timeline, event):
            options = {"from": event["event"] + 1} if is_forward else {"before": event["event"]}
            rows = self.ask_history(limit=1, **options, **self.options)["rows"]
            return rows[0]["event"] if rows else None

        self.search(find, "%s observation" % ("later" if is_forward else "earlier"))

    def open_item(self, item, _column=0):
        self.go_to(item.data(0, ROLE)["event"])

    @staticmethod
    def open_place(item, _column=0):
        address = item.data(0, ROLE)
        if address:
            show_in_disassembly(int(address, 16), True)

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, self.values.viewport().mapToGlobal(point))

    def make_menu(self):
        items = self.values.selectedItems()
        if not items:
            return None
        data = items[0].data(0, ROLE)
        row, size = data["row"], self.answer["size"]
        place = database_address(row)
        value = row["value"]
        menu = QtWidgets.QMenu(self.values)
        add_action(menu, "Go to the first event", lambda: self.go_to(data["event"]))
        add_action(
            menu,
            "Memory at this address",
            lambda: self.windows.show_memory(value, is_recorded=True),
            is_enabled=value is not None and "?" not in value and size in (4, 8),
        )
        add_action(
            menu,
            "Show in the disassembly",
            lambda: show_in_disassembly(place, True),
            is_enabled=place is not None,
        )
        menu.addSeparator()
        add_action(menu, "Copy the value", lambda: copy_text(items[0].text(0)))
        add_action(menu, "Copy as JSON", lambda: copy_text(json.dumps(row, indent=2)))
        return menu


def place_text(row):
    """Where a value is in the database if it is an address of the program."""
    address = database_address(row)
    return "" if address is None else location_text(address) or "%#x" % address
