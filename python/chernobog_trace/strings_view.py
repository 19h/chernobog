"""The window that shows the texts that a recorded program used."""

import json

from PySide6 import QtCore, QtWidgets

from .calls import place_text
from .memory import mapping_text
from .places import (
    database_address,
    function_at,
    kept_in,
    location_text,
    show_in_disassembly,
    used_by,
)
from .question import TraceError, ask
from .state_window import StateWindow
from .strings import (
    ENCODINGS,
    SCOPES,
    agreement_text,
    change_text,
    end_text,
    interval_text,
    shown_text,
    use_text,
)
from .texts import context_name, count_text, number_text
from .values import filter_options
from .widgets import (
    ROLE,
    add_action,
    add_row,
    copy_text,
    fit_columns,
    items_of,
    make_button,
    make_choice,
    make_label,
    make_row,
    make_table,
    show_menu,
)

TITLE = "Runtime Strings"
# Texts that are asked for at once, and those at one address.
PAGE = 500
MOST_VERSIONS = 50
COLUMNS = [
    "Text",
    "First event",
    "Last use",
    "Encoding",
    "Address",
    "Used by",
    "Thread",
    "Call",
    "How",
    "At this address",
    "Other recordings",
]
NUMBERS = (1, 2, 7, 9)
OTHERS = 10


class StringsWindow(StateWindow):
    """`windows` opens the other ones: `open_calls` and `show_memory`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        # A title and options that only let some texts through, or nothing.
        self.chosen = None
        # The question whose texts are listed, and where the list goes on.
        self.loaded = None
        self.next = None
        # The text whose versions are listed.
        self.detailed = None

    # ---- Widgets ----

    def add_widgets(self, layout):
        self.wanted = QtWidgets.QLineEdit()
        self.wanted.setPlaceholderText("Only texts that contain this")
        self.wanted.setClearButtonEnabled(True)
        # Whoever types does not want to see each step.
        self.delay = QtCore.QTimer(self.parent)
        self.delay.setSingleShot(True)
        self.delay.setInterval(200)
        self.delay.timeout.connect(self.on_change)
        self.wanted.textChanged.connect(lambda _text: self.delay.start())
        reload = self.on_change
        encodings = [("", "Any encoding"), *ENCODINGS.items()]
        self.encodings = make_choice(encodings, "How the texts are encoded", reload)
        self.scopes = make_choice(SCOPES, "Whose texts are shown", self.choose_scope)
        self.only_complete = QtWidgets.QCheckBox("Only complete ones")
        self.only_complete.setToolTip("Only texts whose end the recording has")
        self.only_complete.toggled.connect(lambda _checked: reload())
        self.compares = QtWidgets.QCheckBox("Compare")
        self.compares.setToolTip("Look for the same texts in the other open recordings")
        self.compares.toggled.connect(lambda _checked: reload())
        self.filtered = make_label()
        self.clears = make_button("Show all", self.clear, "Show the texts of all code")
        self.table = make_table(COLUMNS)
        self.table.itemActivated.connect(self.open_item)
        self.table.itemSelectionChanged.connect(self.show_selection)
        self.table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.state = make_label()
        self.more = make_button("More", self.load_more, "List more texts")
        self.details = make_label()
        self.versions = make_table(["Events", "Text", "What became of it"])
        self.versions.itemActivated.connect(self.open_item)
        below = QtWidgets.QWidget()
        column = QtWidgets.QVBoxLayout(below)
        column.setContentsMargins(0, 0, 0, 0)
        column.addWidget(self.details)
        column.addWidget(self.versions, 1)
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(below)
        split.setStretchFactor(0, 1)
        split.setSizes([460, 200])
        split.setChildrenCollapsible(False)
        layout.addLayout(make_row(self.wanted, self.encodings, self.scopes))
        layout.addLayout(make_row(self.only_complete, self.compares, None))
        row = make_row(self.filtered, self.clears)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(split, 1)
        row = make_row(self.state, self.more)
        row.setStretch(0, 1)
        layout.addLayout(row)
        self.parent.resize(900, 760)

    def OnClose(self, form):
        self.delay.stop()
        super().OnClose(form)

    # ---- Which texts ----

    def show_only(self, title, options):
        """Shows only the texts that these options let through."""
        self.chosen = (title, options)
        self.scopes.setCurrentIndex(0)
        self.on_change()

    def aim(self, spot):
        """Takes the function or the data under the cursor when only such texts are shown."""
        options = self.chosen[1] if self.chosen else {}
        found = None
        if "function" in options:
            found = used_by(spot.function)
        elif "memory" in options and spot.data is not None:
            found = kept_in(spot.data)
        if found in (None, self.chosen):
            return False
        self.chosen = found
        return True

    def clear(self):
        self.chosen = None
        self.scopes.setCurrentIndex(0)
        self.on_change()

    def choose_scope(self):
        self.chosen = None
        self.on_change()

    def scope_options(self):
        """Options for the chosen code, seen from the current event."""
        scope = self.scopes.currentData()
        if scope == "thread":
            return filter_options("thread", self.event)
        if scope == "function":
            function = function_at(database_address(self.event))
            if function is None:
                raise TraceError("unmapped", "the database has no function at the current event")
            return {"function": "%#x" % function}
        if scope == "invocation":
            chain = ask("calls", self.number, at=self.event["event"])["rows"]
            return {"within": chain[0]["invocation"]} if chain else {}
        return {}

    def options(self):
        options = self.chosen[1] if self.chosen else self.scope_options()
        options = dict(options)
        if self.wanted.text():
            options["text"] = self.wanted.text()
        if self.encodings.currentData():
            options["encoding"] = self.encodings.currentData()
        for name, box in (("complete", self.only_complete), ("compare", self.compares)):
            if box.isChecked():
                options[name] = True
        return options

    # ---- Showing ----

    def show_nothing(self, text):
        self.loaded = self.next = None
        self.table.clear()
        self.show_versions(None)
        for label in (self.filtered, self.state):
            label.setText("")
        self.more.setEnabled(False)
        self.message.setText(text)

    def show_state(self):
        options, status = self.options(), self.status
        names = ("recording", "status", "mapping")
        others = [[row[name] for name in names] for row in self.hub.rows]
        wanted = (self.number, options, others, *self.source())
        if wanted == self.loaded:
            return
        self.read_modules()
        answer = ask("strings", self.number, limit=PAGE, **options)
        self.show_nothing("")
        self.loaded = wanted
        self.table.setColumnHidden(OTHERS, not self.compares.isChecked())
        mode = "CPU" if status["details"]["mode"] == "system" else "Thread"
        self.table.headerItem().setText(6, mode)
        self.filtered.setText("Only texts of %s." % self.chosen[0] if self.chosen else "")
        self.clears.setEnabled(self.chosen is not None or self.scopes.currentIndex() > 0)
        self.add_rows(answer)
        fit_columns(self.table)
        if answer["rows"]:
            self.table.setCurrentItem(self.table.topLevelItem(0))

    def add_rows(self, answer):
        for row in answer["rows"]:
            item = add_row(self.table, self.texts(row), row, NUMBERS)
            reason = end_text(row)
            if reason:
                item.setToolTip(0, reason)
                font = item.font(0)
                font.setItalic(True)
                item.setFont(0, font)
        self.next = answer["next"]
        self.more.setEnabled(self.next is not None)
        count, shown = answer["count"], self.table.topLevelItemCount()
        parts = [count_text(count, "text")]
        if shown < count:
            parts.append("%s are listed" % number_text(shown))
        if answer["runs"] is not None:
            parts.append("in %s of this function" % count_text(answer["runs"], "call"))
        if answer["limited"]:
            parts.append("there are more than can be found")
        self.state.setText(" · ".join(parts))

    def texts(self, row):
        names = {entry["recording"]: entry["name"] for entry in self.hub.rows}
        # In a function, that is where it used the text or called what did.
        call = row.get("database_call")
        user = location_text(int(call, 16)) if call else ""
        return [
            shown_text(row),
            number_text(row["first"]),
            number_text(row["last"]),
            ENCODINGS[row["encoding"]],
            self.place_of(row, "address"),
            user or self.place_of(row, "site"),
            context_name(self.status["details"]["mode"], row["context"]).split(" ")[-1],
            number_text(row["invocation"]),
            use_text(row),
            number_text(row["versions"]) if row["versions"] > 1 else "",
            agreement_text(row.get("others"), names),
        ]

    def place_of(self, row, name):
        return place_text(row, name, location_text, self.modules)

    def load_more(self):
        if self.next is None or not self.loaded:
            return
        options = dict(self.loaded[1], limit=PAGE, **{"from": self.next})
        answer = self.attempt(lambda: ask("strings", self.number, **options))
        if answer:
            self.add_rows(answer)

    # ---- One text ----

    def selected(self):
        items = self.table.selectedItems()
        return items[0].data(0, ROLE) if items else None

    def show_selection(self):
        self.attempt_inside(lambda: self.show_versions(self.selected()))

    def show_versions(self, row):
        """Shows everything about a text, and all texts that began at its address."""
        key = (row["address"], row["process"]) if row else None
        if key is None or key != self.detailed:
            self.versions.clear()
            self.detailed = None
        if row is None:
            self.details.setText("")
            return
        if self.detailed is None:
            address = int(row["address"], 16)
            place = "%#x:%#x" % (address, address + 1)
            answer = ask(
                "strings",
                self.number,
                recorded_memory=place,
                lifetime=True,
                everything=True,
                limit=MOST_VERSIONS,
            )
            for other in answer["rows"]:
                if (other["address"], other["process"]) != key:
                    continue
                texts = [interval_text(other), shown_text(other), change_text(other)]
                add_row(self.versions, texts, other)
            fit_columns(self.versions)
            self.detailed = key
        full = row
        for item in items_of(self.versions):
            other = item.data(0, ROLE)
            if (other["first"], other["encoding"]) == (row["first"], row["encoding"]):
                full = other
                self.versions.setCurrentItem(item)
        self.details.setText(self.detail_text(full))

    def detail_text(self, row):
        parts = [count_text(row["size"], "byte"), use_text(row), "events %s" % interval_text(row)]
        if row["invocation"] is not None:
            parts.append("invocation %s" % number_text(row["invocation"]))
        lines = [shown_text(row), " · ".join(parts), end_text(row)]
        if row.get("mapped"):
            lines.append(mapping_text(row["mapped"]))
        return "\n".join(line for line in lines if line)

    # ---- What the user does ----

    def open_item(self, item, _column=0):
        self.go_to(item.data(0, ROLE)["event"])

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, self.table.viewport().mapToGlobal(point))

    def make_menu(self):
        row = self.selected()
        if not row:
            return None
        menu = QtWidgets.QMenu(self.table)
        add_action(menu, "Go to the first event", lambda: self.go_to(row["first"]))
        add_action(menu, "Go to the last use", lambda: self.go_to(row["last"]))
        add_action(menu, "Memory at this address", lambda: self.show_memory(row))
        is_called = row["invocation"] is not None
        add_action(menu, "Its callers", lambda: self.show_callers(row), "", is_called)
        menu.addSeparator()
        for text, name in (
            ("Show the text in the disassembly", "database_address"),
            ("Show the instruction in the disassembly", "database_site"),
        ):
            place = database_address(row, name)
            add_action(
                menu,
                text,
                lambda place=place: show_in_disassembly(place, True),
                is_enabled=place is not None,
            )
        menu.addSeparator()
        add_action(menu, "Copy the text", lambda: copy_text(row["text"]))
        add_action(
            menu,
            "Copy as JSON",
            lambda: copy_text(json.dumps(row, indent=2, ensure_ascii=False)),
        )
        return menu

    def show_memory(self, row):
        self.go_to(row["last"])
        self.windows.show_memory(row["address"], is_recorded=True)

    def show_callers(self, row):
        self.go_to(row["event"])
        self.windows.open_calls()
