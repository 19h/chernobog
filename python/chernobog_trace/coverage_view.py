"""The window that shows what ran of the database, and chooses the colors for it."""

from PySide6 import QtWidgets

from .coverage import SEVERAL, SOURCES, USABLE, Choice, summary
from .coverage_look import LookBar, legend_text, stored_look, usual_background
from .coverage_table import FunctionTable, address_of
from .filter_bar import MOST_WINDOWS, FilterBar, OptionList
from .places import function_range, show_in_disassembly, show_in_pseudocode
from .question import TraceError, ask
from .recording_tabs import MAPPINGS, Recording
from .texts import join_windows, number_text, sentence
from .widgets import (
    CHECKED,
    ROLE,
    UNCHECKED,
    TraceWindow,
    add_row,
    fit_columns,
    items_of,
    make_button,
    make_label,
    make_table,
    show_menu,
)

TITLE = "Execution Coverage"
# Functions of one answer.
PAGE = 50000


def load_functions(question, shows_all, has_first):
    """Counts, the number of functions in the database, and rows of functions."""
    number, options = question
    counts = ask("coverage", number, count=True, **options)["coverage"]
    rows, total, start = [], 0, 0
    while start is not None:
        page = ask(
            "coverage",
            number,
            functions=True,
            unobserved=shows_all,
            first=has_first,
            limit=PAGE,
            **{"from": start},
            **options,
        )
        rows += page["rows"]
        total, start = page["functions"], page["next"]
    return counts, total, rows


class CoverageWindow(TraceWindow):
    def __init__(self, hub, show_executions):
        super().__init__(hub)
        # Called with the number of a recording, the name of a place and options for it.
        self.show_executions = show_executions
        self.choice = Choice()
        # The question whose answer has colors because of this window, or nothing.
        self.applied = None
        # What the table was loaded for, and what the hub knew then.
        self.loaded = None
        self.revision = None
        # The lists of threads and windows are for this recording.
        self.listed = None
        # Recordings that the user has unchecked.
        self.unchecked = set()

    # ---- Widgets ----

    def build(self):
        self.colors_button = QtWidgets.QPushButton("Show colors")
        self.colors_button.setCheckable(True)
        self.colors_button.setToolTip(
            "Color the windows of IDA. The database and its own colors stay as they are."
        )
        self.colors_button.clicked.connect(self.switch_colors)
        self.sources = QtWidgets.QComboBox()
        for name, text in SOURCES:
            self.sources.addItem(text, name)
        self.sources.activated.connect(self.choose_source)
        self.parts = QtWidgets.QStackedWidget()
        self.parts.addWidget(QtWidgets.QWidget())
        self.parts.addWidget(self.build_interval())
        self.contexts = OptionList()
        self.contexts.activated.connect(self.choose_part)
        self.parts.addWidget(self.contexts)
        self.parts.setSizePolicy(
            QtWidgets.QSizePolicy.Policy.Expanding, QtWidgets.QSizePolicy.Policy.Fixed
        )
        self.look = LookBar()
        self.look.changed.connect(self.change_look)
        self.legend = make_label()
        self.recordings = make_table(["Recording", "Instructions", "Program"])
        self.recordings.itemChanged.connect(self.check_recording)
        self.wanted = QtWidgets.QLineEdit()
        self.wanted.setPlaceholderText("Name or address of a function")
        self.wanted.setClearButtonEnabled(True)
        self.shows_all = QtWidgets.QCheckBox("Also functions that did not run")
        self.shows_all.toggled.connect(lambda _checked: self.apply())
        self.table = FunctionTable()
        self.wanted.textChanged.connect(self.table.functions.set_wanted)
        self.table.chosen.connect(self.show_function)
        self.table.menu_wanted.connect(self.show_menu)
        self.summary = make_label()

        top = QtWidgets.QHBoxLayout()
        top.addWidget(QtWidgets.QLabel("What ran in"))
        top.addWidget(self.sources)
        top.addWidget(self.parts, 1)
        top.addWidget(self.colors_button)
        functions = QtWidgets.QWidget()
        column = QtWidgets.QVBoxLayout(functions)
        column.setContentsMargins(0, 0, 0, 0)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(self.wanted, 1)
        row.addWidget(self.shows_all)
        self.follows_cursor = self.make_follow_box()
        row.addWidget(self.follows_cursor)
        column.addLayout(row)
        column.addWidget(self.table, 1)
        split = QtWidgets.QSplitter()
        split.addWidget(self.recordings)
        split.addWidget(functions)
        split.setStretchFactor(1, 1)
        split.setSizes([330, 870])
        split.setChildrenCollapsible(False)
        layout = QtWidgets.QVBoxLayout(self.parent)
        layout.addLayout(top)
        layout.addWidget(self.look)
        layout.addWidget(self.legend)
        layout.addWidget(split, 1)
        layout.addWidget(self.summary)
        layout.addWidget(self.message)
        self.parent.resize(1200, 640)
        self.show_source()
        answer = self.attempt(lambda: ask("overlay"))
        if answer:
            # Somebody else can have chosen how it looks now.
            self.look.show_look(answer["look"], {} if answer["wanted"] else stored_look())

    def build_interval(self):
        self.first, self.end = QtWidgets.QLineEdit(), QtWidgets.QLineEdit()
        self.first.setPlaceholderText("The first event")
        self.end.setPlaceholderText("After the last event")
        for edit in (self.first, self.end):
            edit.editingFinished.connect(self.choose_part)
        self.windows = OptionList()
        self.windows.activated.connect(self.choose_part)
        widget = QtWidgets.QWidget()
        row = QtWidgets.QHBoxLayout(widget)
        row.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.windows, 1)
        row.addWidget(QtWidgets.QLabel("from"))
        row.addWidget(self.first, 1)
        tip = "The current event of the timeline"
        row.addWidget(make_button("Current", lambda: self.use_current(self.first, 0), tip))
        row.addWidget(QtWidgets.QLabel("to"))
        row.addWidget(self.end, 1)
        row.addWidget(make_button("Current", lambda: self.use_current(self.end, 1), tip))
        return widget

    # ---- What is known about the recordings ----

    def refresh(self):
        self.show_recordings()
        self.show_parts()
        # When the recordings are the same, the database was changed.
        is_changed = self.revision == self.hub.revision
        self.revision = self.hub.revision
        self.show_state()
        question = self.question()
        if question and self.applied and question != self.applied:
            self.show_colors(question)
        self.load(question, is_changed)

    def show_recordings(self):
        self.recordings.blockSignals(True)
        self.recordings.clear()
        self.choice.checked, self.choice.others = [], []
        for row in self.hub.rows:
            number = row["recording"]
            is_usable = row["mapping"] in USABLE and row["status"] in ("ready", "partial")
            state = MAPPINGS[row["mapping"]] if row["mapping"] else row["status"].capitalize()
            item = add_row(
                self.recordings,
                (row["name"], number_text(row["instructions"]), state),
                number,
                numbers=(1,),
            )
            item.setToolTip(0, row["path"])
            if not is_usable:
                item.setDisabled(True)
                continue
            is_checked = number not in self.unchecked
            item.setCheckState(0, CHECKED if is_checked else UNCHECKED)
            (self.choice.checked if is_checked else self.choice.others).append(number)
        fit_columns(self.recordings, 220)
        self.recordings.blockSignals(False)

    def show_parts(self):
        """Lists the threads and windows of the active recording when somebody needs them."""
        row = self.hub.find(self.hub.active())
        if self.choice.source not in ("interval", "context") or not row:
            return
        listed = (row["key"], row["status"])
        if listed == self.listed or row["status"] not in ("ready", "partial"):
            return
        recording = self.attempt(lambda: Recording(row["recording"]))
        if not recording:
            return
        self.listed = listed
        details = recording.status["details"]
        entries = FilterBar.context_entries(details["mode"], recording.known_rows("contexts"))
        self.contexts.fill([("Choose one", {})] + entries[1:])
        entries = [("Any window", {})]
        has_few = details["windows"] <= MOST_WINDOWS
        entries += [
            ("Window %d" % window["window"], {"window": window["window"]})
            for window in join_windows(recording.known_rows("windows") if has_few else [])
            if window["window"] is not None
        ]
        self.windows.fill(entries)
        self.windows.setVisible(len(entries) > 2)

    # ---- Choosing ----

    def show_source(self):
        """Shows only what the chosen executions need."""
        source = self.choice.source
        self.parts.setCurrentIndex({"interval": 1, "context": 2}.get(source, 0))
        self.recordings.setVisible(source in SEVERAL)

    def choose_source(self, at):
        self.choice.source = self.sources.itemData(at)
        self.show_source()
        self.show_parts()
        self.apply()

    def choose_part(self, _index=None):
        self.apply()

    def use_current(self, edit, distance):
        """Uses the current event of the timeline, which `distance` lets be the last one."""
        number, event = self.hub.shown_event or (None, None)
        if number is None or number != self.hub.active():
            self.message.setText("Choose an event of the active recording in the timeline.")
            return
        edit.setText(str(event + distance))
        self.apply()

    def check_recording(self, item):
        number = item.data(0, ROLE)
        if item.checkState(0) == CHECKED:
            self.unchecked.discard(number)
        else:
            self.unchecked.add(number)
        items = [entry for entry in items_of(self.recordings) if not entry.isDisabled()]
        for name, state in (("checked", CHECKED), ("others", UNCHECKED)):
            found = [entry.data(0, ROLE) for entry in items if entry.checkState(0) == state]
            setattr(self.choice, name, found)
        self.apply()

    def question(self):
        """What to ask, or nothing after showing what is missing."""
        choice = self.choice
        choice.first, choice.end = self.first.text(), self.end.text()
        choice.window, choice.context = self.windows.options(), self.contexts.options()
        self.look.allow_order(choice.is_single())
        try:
            return choice.question()
        except ValueError as error:
            self.message.setText(sentence(str(error)))
            return None

    def apply(self):
        """Shows what the user has chosen."""
        self.message.setText("")
        question = self.question()
        if question and self.colors_button.isChecked() and question != self.applied:
            self.show_colors(question)
        self.load(question)

    # ---- Functions ----

    def load(self, question, is_changed=False):
        wanted = (question, self.shows_all.isChecked(), self.hub.selection)
        if wanted == self.loaded and not is_changed:
            return
        self.loaded = wanted
        answer = None
        if question:
            self.message.setText("")
            answer = self.attempt(
                lambda: load_functions(
                    question, self.shows_all.isChecked(), self.choice.is_single()
                )
            )
        counts, total, rows = answer or (None, 0, [])
        self.table.show_rows(rows)
        if not counts:
            self.summary.setText("")
            return
        text = summary(counts, total, sum(row["addresses"] > 0 for row in rows))
        number, options = question
        used = options.get("recordings", [number or self.hub.active()])
        if any(self.hub.find(at)["status"] == "partial" for at in used if self.hub.find(at)):
            text += " · a recording is incomplete, and more can have run"
        self.summary.setText(text)

    def follow_cursor(self, spot, row):
        """Selects the function under the cursor if it is listed."""
        self.table.select(spot.function)

    def show_function(self, row, is_pseudocode):
        address = address_of(row)
        if not is_pseudocode:
            show_in_disassembly(address, True)
        elif not show_in_pseudocode(address, True):
            self.message.setText("This function cannot be decompiled.")

    def show_menu(self, row, point):
        menu = QtWidgets.QMenu(self.parent)
        for text, is_pseudocode in (("Show disassembly", False), ("Show pseudocode", True)):
            menu.addAction(text).triggered.connect(
                lambda _checked=False, way=is_pseudocode: self.show_function(row, way)
            )
        action = menu.addAction("Show recorded executions")
        action.setEnabled(bool(row["addresses"] or row["different"]))
        action.triggered.connect(lambda _checked=False: self.show_events(row))
        show_menu(menu, point)

    def show_events(self, row):
        """Opens the timeline with a recording that has the function."""
        number, options = self.loaded[0]
        place = {"address": function_range(address_of(row))}

        def find():
            for candidate in options["recordings"]:
                counts = ask("coverage", candidate, count=True, **place)["coverage"]
                if counts["executions"]:
                    return candidate
            return None

        if "recordings" in options:
            number = self.attempt(find)
        if number is not None:
            name = self.table.functions.name(row)
            self.show_executions(number or self.hub.active(), name, place)

    # ---- Colors ----

    def show_state(self):
        """What the windows of IDA show now, also when somebody else has chosen it."""
        try:
            self.show_answer(ask("overlay"))
        except TraceError as error:
            self.message.setText(sentence(str(error)))

    def show_answer(self, answer):
        self.colors_button.setChecked(answer["wanted"])
        if not answer["wanted"]:
            self.applied = None
        if answer["shown"]:
            self.legend.setText(legend_text(answer, usual_background()))
        elif answer["problem"]:
            self.legend.setText(
                "There are no colors now: %s." % answer["problem"]["message"].rstrip(".")
            )
        self.legend.setVisible(answer["wanted"])

    def options_of_look(self):
        return dict(self.look.look(), background=usual_background())

    def show_colors(self, question):
        number, coverage = question
        options = self.options_of_look()
        answer = self.attempt(lambda: ask("overlay", number, coverage=coverage, **options))
        if answer:
            self.applied = question
            self.show_answer(answer)
        else:
            text = self.message.text()
            self.show_state()
            self.message.setText(text)

    def switch_colors(self, is_wanted):
        self.message.setText("")
        if not is_wanted:
            answer = self.attempt(lambda: ask("overlay", 0, off=True))
            if answer:
                self.show_answer(answer)
            return
        question = self.question()
        if question:
            self.show_colors(question)
        else:
            self.colors_button.setChecked(False)

    def change_look(self):
        if not self.colors_button.isChecked():
            return
        self.message.setText("")
        options = self.options_of_look()
        answer = self.attempt(lambda: ask("overlay", 0, **options))
        if answer:
            self.show_answer(answer)
