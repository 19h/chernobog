"""The window that shows code that a recorded program made or changed."""

import json

from PySide6 import QtCore, QtWidgets

from .calls import place_text
from .code_versions import (
    OPTIONS,
    VIEWS,
    explain_writer,
    gaps_text,
    interval_text,
    range_of,
    summary_text,
    writer_text,
)
from .places import (
    code_problem,
    database_address,
    instruction_text,
    location_text,
    show_in_disassembly,
    versions_of,
)
from .question import ask
from .state_window import StateWindow
from .texts import context_name, count_text, number_text
from .widgets import (
    ROLE,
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

TITLE = "Changed Code"
# Rows that are asked for at once.
PAGE = 500
COLUMNS = [
    "Address",
    "Code",
    "Written by",
    "Written at",
    "First run",
    "Last run",
    "Executions",
    "Versions",
    "Thread",
]
NUMBERS = (3, 4, 5, 6, 7)


class CodeWindow(StateWindow):
    """`windows` opens the other ones: `show_memory`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        # A title and options for the only code that is shown, or nothing.
        self.chosen = None
        # The question whose rows are listed, and where the list goes on.
        self.loaded = None
        self.next = None
        self.has_writes = True

    # ---- Widgets ----

    def add_widgets(self, layout):
        self.views = make_choice(VIEWS, "What a row is", self.choose_view)
        self.filtered = make_label()
        self.clears = make_button("Show all", self.clear, "Show all code that was made or changed")
        self.table = make_table(COLUMNS)
        self.table.itemActivated.connect(self.open_item)
        self.table.itemSelectionChanged.connect(self.show_selection)
        self.table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.state = make_label()
        self.more = make_button("More", self.load_more, "List more code")
        self.details = make_label()
        layout.addLayout(make_row(QtWidgets.QLabel("Show"), self.views, None))
        row = make_row(self.filtered, self.clears)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.table, 1)
        row = make_row(self.state, self.more)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.details)
        self.parent.resize(900, 640)

    # ---- Which code ----

    def view(self):
        return self.views.currentData()

    def show_only(self, title, options):
        """Shows only this code, also what was never changed."""
        self.chosen = (title, options)
        self.on_change()

    def aim(self, spot):
        """Takes the code under the cursor when only that at an address of the database is shown."""
        address = spot.data if spot.code is None else spot.code
        if address is None or not self.chosen or "address" not in self.chosen[1]:
            return False
        found = versions_of(address)
        if found == self.chosen:
            return False
        self.chosen = found
        return True

    def clear(self):
        self.chosen = None
        self.on_change()

    def choose_view(self):
        # Some code is always shown as it ran.
        self.clear()

    def options(self):
        return dict(self.chosen[1], unchanged=True) if self.chosen else OPTIONS[self.view()]

    def has_regions(self):
        return "regions" in self.options()

    # ---- Showing ----

    def show_nothing(self, text):
        self.loaded = self.next = None
        self.table.clear()
        for label in (self.filtered, self.state, self.details):
            label.setText("")
        self.more.setEnabled(False)
        self.message.setText(text)

    def show_state(self):
        options = self.options()
        wanted = (self.number, options, *self.source())
        if wanted == self.loaded and not self.reloads:
            return
        self.read_modules()
        answer = ask("code", self.number, limit=PAGE, **options)
        self.show_nothing(gaps_text(answer))
        self.loaded = wanted
        self.has_writes = answer["has_writes"]
        mode = "CPU" if self.is_machine() else "Thread"
        self.table.headerItem().setText(8, mode)
        self.filtered.setText("Only %s." % self.chosen[0] if self.chosen else "")
        self.clears.setEnabled(self.chosen is not None)
        self.add_rows(answer)
        fit_columns(self.table)
        if answer["rows"]:
            self.table.setCurrentItem(self.table.topLevelItem(0))

    def is_machine(self):
        return self.status["details"]["mode"] == "system"

    def add_rows(self, answer):
        for row in answer["rows"]:
            item = add_row(self.table, self.texts(row), row, NUMBERS)
            item.setToolTip(2, explain_writer(row, self.has_writes))
        self.next = answer["next"]
        self.more.setEnabled(self.next is not None)
        what = "region" if self.has_regions() else "instruction"
        self.state.setText(summary_text(answer, self.table.topLevelItemCount(), what))

    def texts(self, row):
        if "size" in row:
            count = count_text(row["instructions"], "instruction")
            code = "%s, %s" % (count_text(row["size"], "byte"), count)
        else:
            code = instruction_text(row)
        written = row["written"]
        return [
            self.place_of(row, "address"),
            code,
            writer_text(row, location_text, self.modules),
            "" if written is None else number_text(written),
            number_text(row["first"]),
            number_text(row["last"]),
            number_text(row["executions"]),
            number_text(row["versions"]) if row["versions"] > 1 else "",
            context_name(self.status["details"]["mode"], row["context"]).split(" ")[-1],
        ]

    def place_of(self, row, name):
        return place_text(row, name, location_text, self.modules)

    def load_more(self):
        if self.next is None or not self.loaded:
            return
        options = dict(self.loaded[1], limit=PAGE, **{"from": self.next})
        answer = self.attempt(lambda: ask("code", self.number, **options))
        if answer:
            self.add_rows(answer)

    # ---- One row ----

    def selected(self):
        items = self.table.selectedItems()
        return items[0].data(0, ROLE) if items else None

    def show_selection(self):
        row = self.selected()
        self.details.setText(self.detail_text(row) if row else "")

    def detail_text(self, row):
        parts = [
            "%s at %s" % (self.place_of(row, "address"), row["address"]),
            "events %s" % interval_text(row),
            "run %s" % count_text(row["executions"], "time"),
        ]
        if "size" in row:
            parts.append("began to run at %s" % self.place_of(row, "entry"))
        if row["versions"] > 1:
            what = "some of this memory" if "size" in row else "this memory"
            parts.append("%s had %s" % (what, count_text(row["versions"], "version")))
        lines = [" · ".join(parts), explain_writer(row, self.has_writes)]
        if "size" not in row:
            lines.append(code_problem(row))
        return "\n".join(line for line in lines if line)

    # ---- What the user does ----

    def open_item(self, item, _column=0):
        self.go_to(item.data(0, ROLE)["first"])

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, self.table.viewport().mapToGlobal(point))

    def make_menu(self):
        row = self.selected()
        if not row:
            return None
        menu = QtWidgets.QMenu(self.table)
        add_action(menu, "Go to the first execution", lambda: self.go_to(row["first"]))
        add_action(menu, "Go to the last execution", lambda: self.go_to(row["last"]))
        is_written = row["written"] is not None
        add_action(menu, "Go to what wrote it", lambda: self.go_to(row["written"]), "", is_written)
        menu.addSeparator()
        add_action(menu, "All versions of this code", lambda: self.show_versions(row))
        has_memory = self.has("reads", "writes")
        add_action(menu, "Memory at this address", lambda: self.show_memory(row), "", has_memory)
        menu.addSeparator()
        for text, name in (
            ("Show the code in the disassembly", "database_address"),
            ("Show what wrote it in the disassembly", "database_site"),
        ):
            place = database_address(row, name)
            add_action(
                menu,
                text,
                lambda place=place: show_in_disassembly(place, True),
                is_enabled=place is not None,
            )
        menu.addSeparator()
        add_action(menu, "Copy as JSON", lambda: copy_text(json.dumps(row, indent=2)))
        return menu

    def show_versions(self, row):
        """Lists every instruction that ran at the addresses of a row."""
        options = {"recorded_address": range_of(row)}
        if row["process"] is not None:
            options["process"] = row["process"]
        self.show_only("the code at %s" % self.place_of(row, "address"), options)

    def show_memory(self, row):
        self.go_to(row["first"])
        self.windows.show_memory(row["address"], is_recorded=True)
