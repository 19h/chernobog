"""The window that shows what differs between recordings."""

import json

from PySide6 import QtCore, QtWidgets

from .comparison import (
    COLUMNS,
    NUMBERS,
    OVERVIEW,
    PARTS,
    SIDES,
    TABLES,
    WITH_PLACES,
    choices,
    count_summary,
    default_sides,
    divergence_text,
    explain,
    make_question,
    overview_rows,
    part_options,
    recordings_of,
    row_texts,
    side_text,
    value_rows,
)
from .filter_bar import OptionList
from .places import (
    database_address,
    function_range,
    location_text,
    read_addresses,
    show_in_disassembly,
    show_in_pseudocode,
    typed_text,
)
from .question import ask
from .texts import sentence
from .widgets import (
    ROLE,
    TraceWindow,
    add_action,
    add_row,
    copy_text,
    fit_columns,
    make_button,
    make_choice,
    make_label,
    make_row,
    make_table,
    show_menu,
)

TITLE = "Compare Recordings"
# Rows that are asked for at once.
PAGE = 500
NO_RECORDING = "No recording is attached. Open Chernobog, Execution Traces to import two of them."


class SideBar(QtWidgets.QWidget):
    """Chooses what is on one side of the comparison."""

    changed = QtCore.Signal()

    def __init__(self, side):
        super().__init__()
        self.side = side
        self.recordings = OptionList()
        self.recordings.setToolTip("A recording, or all recordings with the same tag")
        self.recordings.activated.connect(lambda _index: self.changed.emit())
        self.parts = make_choice(
            [(name, title) for name, title, _ in PARTS], "Which part of it", self.choose_part
        )
        self.text = QtWidgets.QLineEdit()
        self.text.setMaximumWidth(220)
        self.text.editingFinished.connect(self.changed.emit)
        self.text.hide()
        row = make_row(QtWidgets.QLabel(side.upper()), self.recordings, self.parts, self.text)
        row.setContentsMargins(0, 0, 0, 0)
        row.setStretch(1, 1)
        self.setLayout(row)

    def choose_part(self):
        self.show_part(self.parts.currentData(), "")
        if self.parts.currentData():
            self.text.setFocus()
        self.changed.emit()

    def show_part(self, kind, text):
        self.parts.setCurrentIndex(self.parts.findData(kind))
        self.text.setVisible(bool(kind))
        self.text.setPlaceholderText(next(hint for name, _, hint in PARTS if name == kind))
        self.text.setText(text)

    def state(self):
        return self.recordings.options(), self.parts.currentData(), self.text.text()

    def show_state(self, state):
        choice, kind, text = state
        self.recordings.choose(choice)
        self.show_part(kind, text)

    def options(self):
        """Options for the part. Throws ValueError when something is missing."""
        return part_options(self.side, self.parts.currentData(), self.text.text())


class CompareWindow(TraceWindow):
    """`windows` shows things elsewhere: `show_event`, `choose_notes` and `follow_sides`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        # Recordings of both sides, as they were asked for.
        self.sides = ([], [])
        # The table whose rows are listed, or nothing.
        self.shown = None
        # The question for it, the answer, and where the list goes on.
        self.loaded = None
        self.answer = None
        self.next = None
        self.revision = None
        # The recordings that a user can have chosen from.
        self.has_choices = False

    # ---- Widgets ----

    def build(self):
        self.bars = {side: SideBar(side) for side in SIDES}
        for bar in self.bars.values():
            bar.changed.connect(self.apply_sides)
        swap = make_button("⇄", self.swap, "Exchange A and B")
        swap.setMaximumWidth(40)
        self.facts = make_label()
        self.first = make_button(
            "Show the first divergence",
            self.show_divergence,
            "Go to the last instruction that both sides ran before they part",
        )
        self.annotate = make_button(
            "Show in the pseudocode",
            lambda: self.windows.choose_notes("differential"),
            "Tell in the text of functions what differs between A and B, also when they change",
        )
        self.tabs = QtWidgets.QTabBar()
        self.tabs.setExpanding(False)
        self.tabs.setDrawBase(False)
        for name, title, _ in TABLES:
            self.tabs.setTabData(self.tabs.addTab(title), name)
        self.tabs.currentChanged.connect(lambda _index: self.apply())
        self.shows_same = QtWidgets.QCheckBox("Also what is the same")
        self.is_ranked = QtWidgets.QCheckBox("Greatest first")
        self.is_ranked.setToolTip("Otherwise the rows are in the order of the code")
        for box in (self.shows_same, self.is_ranked):
            box.toggled.connect(lambda _checked: self.apply())
        self.place = QtWidgets.QLineEdit()
        self.place.setPlaceholderText("Only this function, address or range")
        self.place.setClearButtonEnabled(True)
        self.place.setMaximumWidth(320)
        self.place.editingFinished.connect(self.apply)
        self.table = make_table(COLUMNS[OVERVIEW])
        self.table.itemActivated.connect(self.open_item)
        self.table.itemSelectionChanged.connect(self.show_selection)
        self.table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.state = make_label()
        self.more = make_button("More", self.load_more, "List more rows")
        self.details = make_label()
        layout = QtWidgets.QVBoxLayout(self.parent)
        bars = QtWidgets.QVBoxLayout()
        for bar in self.bars.values():
            bars.addWidget(bar)
        top = QtWidgets.QHBoxLayout()
        top.addLayout(bars, 1)
        top.addWidget(swap)
        layout.addLayout(top)
        row = make_row(self.facts, self.first, self.annotate)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.tabs)
        self.follows_cursor = self.make_follow_box()
        boxes = (self.shows_same, self.is_ranked, None, self.follows_cursor)
        layout.addLayout(make_row(self.place, *boxes))
        layout.addWidget(self.table, 1)
        row = make_row(self.state, self.more)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.details)
        layout.addWidget(self.message)
        self.parent.resize(1100, 700)

    # ---- What is compared ----

    def refresh(self):
        self.show_choices()
        # When the recordings are the same, the database was changed.
        is_changed = self.revision == self.hub.revision
        self.revision = self.hub.revision
        self.load(is_changed)

    def show_choices(self):
        entries = choices(self.hub.rows)
        for bar in self.bars.values():
            bar.recordings.fill(entries)
        if self.has_choices or not entries:
            self.has_choices = bool(entries)
            return
        self.has_choices = True
        active, other = default_sides(self.hub.rows, self.hub.active())
        self.bars["a"].recordings.choose({"recording": active})
        self.bars["b"].recordings.choose({"recording": active if other is None else other})

    def choose(self, recordings, parts=(("", ""), ("", ""))):
        """Compares two recordings, or parts of them: names of `PARTS` with their texts."""
        for bar, number, (kind, text) in zip(self.bars.values(), recordings, parts):
            bar.recordings.choose({"recording": number})
            bar.show_part(kind, text)
        self.apply_sides()

    def show_place(self, text):
        """Shows what differs at an address or in a function."""
        self.place.setText(text)
        if self.name() in WITH_PLACES:
            self.apply()
        else:
            self.open_table("code")

    def follow_cursor(self, spot, row):
        """Compares the function under the cursor when only one function is compared."""
        text = self.place.text().strip()
        if not text or spot.function is None:
            return
        try:
            place = self.read_place(text)
        except ValueError:
            return
        # Whoever has typed a range wants to see just that.
        if isinstance(place, list) and place != function_range(spot.function):
            self.place.setText(typed_text(spot.function))
            if self.name() in WITH_PLACES:
                self.apply()

    def choose_call(self, side, number, invocation):
        """Makes an invocation of a recording one of the sides."""
        bar = self.bars[side]
        bar.recordings.choose({"recording": number})
        bar.show_part("call", str(invocation))
        self.apply_sides()

    def swap(self):
        bars = self.bars["a"], self.bars["b"]
        states = [bar.state() for bar in bars]
        for bar, state in zip(bars, reversed(states)):
            bar.show_state(state)
        self.apply_sides()

    def recordings(self):
        """The numbers of the recordings of both sides."""
        return [
            recordings_of(bar.recordings.options(), self.hub.rows) for bar in self.bars.values()
        ]

    def chosen_sides(self):
        """The first recording, and the options that tell what is on both sides.

        Throws ValueError when something is missing.
        """
        sides = self.recordings()
        if not all(sides):
            raise ValueError(NO_RECORDING)
        return make_question(sides, [bar.options() for bar in self.bars.values()])

    def question(self):
        """The recording and the options for it, or nothing after telling what is missing."""
        try:
            number, options = self.chosen_sides()
            options.update(self.table_options())
        except ValueError as error:
            self.message.setText(sentence(str(error)))
            return None
        self.sides = self.recordings()
        return number, options

    def name(self):
        return self.tabs.tabData(self.tabs.currentIndex())

    def table_options(self):
        """Options for the rows of the chosen table. Throws ValueError for a wrong place."""
        name = self.name()
        options = {"show": name}
        if name in (OVERVIEW, "images"):
            return options
        options.update(all=self.shows_same.isChecked(), ranked=self.is_ranked.isChecked())
        if name == "code":
            options["ranges"] = True
        text = self.place.text().strip()
        if text and name in WITH_PLACES:
            options["address"] = self.read_place(text)
        return options

    @staticmethod
    def read_place(text):
        place = read_addresses(text).get("address")
        if place is None:
            raise ValueError("%s is not in this database" % text)
        # The name of a function stands for all of it.
        return place if ":" in place else function_range(int(place, 16)) or place

    # ---- Showing ----

    def apply(self):
        """Shows what the user has chosen."""
        self.load()

    def apply_sides(self):
        """The same for other sides, also in the pseudocode when it compares."""
        self.apply()
        self.windows.follow_sides()

    def show_nothing(self):
        self.shown = self.loaded = self.answer = self.next = None
        self.table.clear()
        for label in (self.facts, self.state, self.details):
            label.setText("")
        self.first.hide()
        self.more.setEnabled(False)

    def load(self, is_changed=False):
        if self.is_asking:
            self.is_late = True
            return
        name = self.name()
        for widget, is_used in (
            (self.place, name in WITH_PLACES),
            (self.shows_same, name not in (OVERVIEW, "images")),
            (self.is_ranked, name not in (OVERVIEW, "images")),
        ):
            widget.setEnabled(is_used)
        self.message.setText("")
        question = self.question()
        wanted = question and (question, self.hub.selection)
        if wanted and wanted == self.loaded and not is_changed:
            return
        # The same rows again, with other names for example.
        current = self.table.currentIndex().row() if wanted and wanted == self.loaded else 0
        self.show_nothing()
        if not question:
            return
        number, options = question
        if name not in (OVERVIEW, "images"):
            options = dict(options, limit=PAGE)
        self.message.setText("Comparing…")
        answer = self.attempt(lambda: ask("compare", number, **options))
        if not answer:
            return
        self.message.setText("")
        self.shown, self.loaded, self.answer = name, wanted, answer
        self.show_answer(answer)
        last = self.table.topLevelItemCount() - 1
        if last >= 0:
            self.table.setCurrentItem(self.table.topLevelItem(min(max(current, 0), last)))

    def show_answer(self, answer):
        name = self.shown
        texts = [side_text(side, answer[side]) for side in SIDES]
        self.table.setColumnCount(len(COLUMNS[name]))
        self.table.setHeaderLabels(COLUMNS[name])
        self.table.setRootIsDecorated(name in ("values", "memory"))
        if name == OVERVIEW:
            self.show_overview(answer)
            texts.append(divergence_text(answer, location_text))
        else:
            self.add_rows(answer)
        self.facts.setText("\n".join(text for text in (" · ".join(texts[:2]), *texts[2:]) if text))
        fit_columns(self.table)

    def show_overview(self, answer):
        for name, cells, problem in overview_rows(answer):
            item = add_row(self.table, cells, name, NUMBERS[OVERVIEW])
            item.setDisabled(bool(problem))
            if problem:
                item.setText(1, "?")
                item.setToolTip(0, problem)
                item.setToolTip(1, problem)
        self.first.setVisible(answer["path"].get("divergence") is not None)

    def add_rows(self, answer):
        name, numbers = self.shown, NUMBERS.get(self.shown, ())
        for row in answer["rows"]:
            item = add_row(self.table, row_texts(name, row, location_text), row, numbers)
            for cells, entry in value_rows(name, row, location_text):
                add_row(self.table, cells, entry, parent=item)
        self.next = answer["next"]
        self.more.setEnabled(self.next is not None)
        self.state.setText(count_summary(answer, self.table.topLevelItemCount()))

    def load_more(self):
        if self.next is None or not self.loaded:
            return
        (number, options), _ = self.loaded
        options = dict(options, limit=PAGE, **{"from": self.next})
        answer = self.attempt(lambda: ask("compare", number, **options))
        if answer:
            self.add_rows(answer)

    # ---- One row ----

    def selected(self):
        """The row of the table, and the value of it that is selected, or nothing."""
        items = self.table.selectedItems()
        if not items or self.shown in (None, OVERVIEW):
            return None, None
        data = items[0].data(0, ROLE)
        if items[0].parent():
            return items[0].parent().data(0, ROLE), data
        return data, None

    def show_selection(self):
        row, _ = self.selected()
        self.details.setText(explain(self.shown, row) if row else "")

    def open_item(self, item, _column=0):
        """Shows the code of a row, or the table of a row of the overview."""
        if self.shown == OVERVIEW:
            self.open_table(item.data(0, ROLE))
            return
        address = self.code_of(self.selected()[0], "database_address")
        if address is None:
            self.message.setText("This is not in the database.")
        else:
            self.message.setText("")
            show_in_disassembly(address, True)

    def open_table(self, name):
        names = [entry[0] for entry in TABLES]
        self.tabs.setCurrentIndex(names.index(name))

    @staticmethod
    def code_of(row, member):
        return database_address(row, member) if row and row.get(member) is not None else None

    def go_to(self, side, row, event):
        """Shows an event of a side. `row` tells which recording of a group has it."""
        numbers = self.sides[SIDES.index(side)]
        self.windows.show_event(numbers[row.get(side + "_part") or 0], event)

    def show_divergence(self):
        """Shows where both sides part, in the code and in the recording of A."""
        divergence = self.answer and self.answer["path"].get("divergence")
        if not divergence:
            return
        event = divergence["a_last"]
        self.go_to("a", divergence, divergence["a_event"] if event is None else event)
        address = self.code_of(divergence, "database_address")
        if address is not None:
            show_in_disassembly(address, True)

    # ---- Menu ----

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, self.table.viewport().mapToGlobal(point))

    def make_menu(self):
        row, value = self.selected()
        if not row or self.shown == "images":
            return None
        menu = QtWidgets.QMenu(self.table)
        address = self.code_of(row, "database_address")
        for text, show in (
            ("Show in the disassembly", show_in_disassembly),
            ("Show in the pseudocode", show_in_pseudocode),
        ):
            is_code = show is show_in_disassembly or self.shown != "memory"
            add_action(
                menu,
                text,
                lambda show=show: show(address, True),
                is_enabled=address is not None and is_code,
            )
        if self.shown == "calls":
            target = self.code_of(row, "database_target")
            add_action(
                menu,
                "Show what is called in the disassembly",
                lambda: show_in_disassembly(target, True),
                is_enabled=target is not None,
            )
        menu.addSeparator()
        self.add_events(menu, value or row, value is not None)
        menu.addSeparator()
        add_action(menu, "Copy as JSON", lambda: copy_text(json.dumps(value or row, indent=2)))
        return menu

    def add_events(self, menu, row, is_value):
        """Entries that go to the events of a row."""
        what = "Go to the first event with this value in %s" if is_value else "Go to it in %s"
        if self.shown == "consensus":
            return
        for side in SIDES:
            event = row.get(side + "_event")
            add_action(
                menu,
                what % side.upper(),
                lambda side=side, event=event: self.go_to(side, row, event),
                is_enabled=event is not None,
            )
        if self.shown == "path":
            calls = [row["a_call"], row["b_call"]]
            add_action(
                menu,
                "Compare only these invocations",
                lambda: self.compare_calls(calls),
                is_enabled=None not in calls,
            )

    def compare_calls(self, calls):
        recordings = [numbers[0] for numbers in self.sides]
        self.choose(recordings, [("call", str(call)) for call in calls])
