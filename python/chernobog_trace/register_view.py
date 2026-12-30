"""The window that shows the registers at an event."""

import json

from PySide6 import QtCore, QtWidgets

from .places import database_address, location_text, show_in_disassembly
from .question import ask
from .registers import LANES, entries_of, is_wanted
from .state_window import StateWindow
from .widgets import ROLE, add_action, copy_text, make_pair, make_row, show_menu

TITLE = "Execution Registers"
NAME, BEFORE, AFTER, MEANING = range(4)


def place_text(address):
    return "" if address is None else location_text(address) or "%#x" % address


def data_of(item):
    """The name of the register of a line, and the number of its part or nothing."""
    # Qt can make a list of it.
    return tuple(item.data(0, ROLE))


def meaning_text(entry):
    """What the new value of a register is about."""
    if entry.kind == "flags":
        fields = [part for part in entry.parts if part.after not in ("0", "?")]
        return ", ".join(
            part.name if part.after == "1" else "%s = %s" % (part.name, part.after)
            for part in fields
        )
    return place_text(entry.places[1])


class RegisterWindow(StateWindow):
    """`windows` opens the other ones: it has `show_memory` and `show_values`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        self.answer = None
        self.entries = []
        # Names of registers whose parts can be seen, and the line that was selected last.
        self.expanded = set()
        self.chosen = None

    def add_widgets(self, layout):
        self.wanted = QtWidgets.QLineEdit()
        self.wanted.setPlaceholderText("Find a register")
        self.wanted.setClearButtonEnabled(True)
        self.wanted.textChanged.connect(self.show_entries)
        self.only_set = QtWidgets.QCheckBox("Only set here")
        self.only_set.setToolTip("Registers that this instruction sets, even to the same value")
        self.vectors = QtWidgets.QCheckBox("Vectors")
        self.lanes = QtWidgets.QComboBox()
        for _, title in LANES:
            self.lanes.addItem(title)
        self.lanes.setToolTip("How the parts of vectors are shown")
        self.lanes.activated.connect(lambda _index: self.on_change())
        for box in (self.only_set, self.vectors):
            box.toggled.connect(lambda _checked: self.show_entries())
        tips = (
            "Previous change of the selected register by this thread",
            "Next change of the selected register by this thread",
        )
        self.changes = make_pair("Change", self.go_to_change, tips)
        self.table = QtWidgets.QTreeWidget()
        self.table.setHeaderLabels(["Register", "Before", "After", "Meaning"])
        self.table.setUniformRowHeights(True)
        self.table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_menu)
        self.table.itemSelectionChanged.connect(self.choose_line)
        self.table.itemExpanded.connect(lambda item: self.expanded.add(data_of(item)[0]))
        self.table.itemCollapsed.connect(lambda item: self.expanded.discard(data_of(item)[0]))
        layout.addLayout(make_row(self.wanted, self.only_set, self.changes))
        layout.addLayout(make_row(self.vectors, self.lanes, None))
        layout.addWidget(self.table, 1)
        self.parent.resize(620, 700)

    # ---- Registers ----

    def show_nothing(self, text):
        self.entries = []
        self.answer = None
        self.show_entries()
        self.message.setText(text)

    def show_state(self):
        self.answer = ask("registers", self.number, event=self.event["event"], parts=True)
        self.entries = entries_of(self.answer, LANES[self.lanes.currentIndex()][0])
        has_vectors = any(entry.kind == "vector" for entry in self.entries)
        for widget in (self.vectors, self.lanes):
            widget.setVisible(has_vectors)
        self.show_entries()
        if not self.answer["certain"]:
            self.message.setText("The recording does not have everything that changes registers.")

    def show_entries(self, _text=None):
        """Shows the registers that somebody wants to see."""
        position = self.table.verticalScrollBar().value()
        self.table.blockSignals(True)
        self.table.clear()
        options = (self.wanted.text(), self.only_set.isChecked(), self.vectors.isChecked())
        for entry in self.entries:
            if not is_wanted(entry, *options):
                continue
            item = self.add_line(self.table, entry, (entry.name, None), meaning_text(entry))
            items = [item]
            for number, part in enumerate(entry.parts):
                items.append(self.add_line(item, part, (entry.name, number), part.tip))
            item.setExpanded(entry.name in self.expanded)
            for item in items:
                if self.chosen == data_of(item):
                    self.table.setCurrentItem(item)
        for column in (NAME, BEFORE, AFTER):
            self.table.resizeColumnToContents(column)
            self.table.setColumnWidth(column, min(self.table.columnWidth(column) + 10, 260))
        self.table.blockSignals(False)
        self.table.verticalScrollBar().setValue(position)
        self.update_buttons()

    @staticmethod
    def add_line(parent, line, data, meaning):
        item = QtWidgets.QTreeWidgetItem(parent, [line.title, line.before, line.after, meaning])
        item.setData(0, ROLE, data)
        item.setToolTip(NAME, line.tip)
        for column in (BEFORE, AFTER):
            item.setToolTip(column, item.text(column))
        if line.is_changed():
            font = item.font(AFTER)
            font.setBold(True)
            for column in (NAME, AFTER):
                item.setFont(column, font)
        return item

    def selected(self):
        """The name of the selected register, and the number of its part if that is selected."""
        items = self.table.selectedItems()
        return data_of(items[0]) if items else None

    def selected_lines(self):
        """The selected register, and what is selected in it."""
        name, number = self.selected()
        entry = next(entry for entry in self.entries if entry.name == name)
        return entry, entry if number is None else entry.parts[number]

    def choose_line(self):
        """Remembers what the user has selected, also while it cannot be seen."""
        self.chosen = self.selected() or self.chosen
        self.update_buttons()

    def update_buttons(self):
        self.changes.setEnabled(self.selected() is not None)

    # ---- What the user does ----

    def go_to_change(self, is_forward):
        name = self.selected()[0]
        self.search(
            lambda timeline, event: timeline.find_change(name, event, is_forward),
            "%s change of %s" % ("later" if is_forward else "earlier", name),
        )

    def show_values(self, entry, line):
        # Flags are no values of their own.
        name = line.name if entry.kind != "flags" and line.name else entry.name
        address = database_address(self.event)
        place = {"recorded_address": self.event["address"]}
        if address is not None:
            place = {"address": "%#x" % address}
        self.windows.show_values(place, name, address)

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, self.table.viewport().mapToGlobal(point))

    def make_menu(self):
        if not self.selected():
            return None
        entry, line = self.selected_lines()
        menu = QtWidgets.QMenu(self.table)
        add_action(menu, "Next change", lambda: self.go_to_change(True))
        add_action(menu, "Previous change", lambda: self.go_to_change(False))
        add_action(menu, "Its values here", lambda: self.show_values(entry, line))
        menu.addSeparator()
        is_number = entry.kind == "scalar"
        add_action(
            menu,
            "Memory at this address",
            lambda: self.windows.show_memory(entry.name),
            is_enabled=is_number,
        )
        place = entry.places[1] if entry.places[1] is not None else entry.places[0]
        add_action(
            menu,
            "Show in the disassembly",
            lambda: show_in_disassembly(place, True),
            is_enabled=place is not None,
        )
        menu.addSeparator()
        add_action(menu, "Copy the value", lambda: copy_text(line.after))
        add_action(menu, "Copy as JSON", lambda: self.copy_row(entry.name))
        return menu

    def copy_row(self, name):
        row = next(row for row in self.answer["rows"] if row["register"] == name)
        copy_text(json.dumps(dict(row, event=self.event["event"]), indent=2))
