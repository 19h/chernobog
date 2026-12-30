"""Choosing which events of a recording are shown."""

from PySide6 import QtCore, QtWidgets

from .places import read_addresses
from .texts import (
    HAPPENING_TYPES,
    INSTRUCTION_TYPES,
    OUTCOME_TYPES,
    context_name,
    file_name,
    join_windows,
)

# With more of them, a list helps nobody.
MOST_WINDOWS = 1000
MOST_CONTEXTS = 5000


class OptionList(QtWidgets.QComboBox):
    """A list of texts that stand for options. The first one has none."""

    def __init__(self):
        super().__init__()
        self.entries = []
        self.setMinimumContentsLength(12)
        self.setSizeAdjustPolicy(
            QtWidgets.QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )

    def fill(self, entries):
        """What was chosen stays when it is still there. No options stand for a line."""
        chosen = self.options()
        self.entries = [options for _, options in entries]
        self.blockSignals(True)
        self.clear()
        for text, options in entries:
            if options is None:
                self.insertSeparator(self.count())
            else:
                self.addItem(text)
        self.choose(chosen)
        self.blockSignals(False)

    def options(self):
        at = self.currentIndex()
        return self.entries[at] if 0 <= at < len(self.entries) else {}

    def choose(self, options):
        """Whether there is an entry with these options, which is then the chosen one."""
        has_entry = options in self.entries
        self.setCurrentIndex(self.entries.index(options) if has_entry else 0)
        return has_entry


class FilterBar(QtWidgets.QWidget):
    """Lists for what recordings have, and more conditions, which can be removed."""

    changed = QtCore.Signal()
    failed = QtCore.Signal(str)

    # Conditions that need a number or a name: the option, the text of the menu and what to
    # ask for.
    CONDITIONS = (
        ("changes", "Changes of a register…", "Name of the register"),
        ("reads", "Reads of memory…", "Address, or range A:B of the recording"),
        ("writes", "Writes to memory…", "Address, or range A:B of the recording"),
        ("accesses", "Reads and writes of memory…", "Address, or range A:B of the recording"),
        ("space", "An address space…", "Number of the address space"),
        ("window", "A recording window…", "Number of the window"),
        ("events", "Events…", "Range A:B of events; one of them can be left out"),
    )
    NAMES = {
        "changes": "changes",
        "reads": "reads",
        "writes": "writes",
        "accesses": "uses",
        "space": "address space",
        "window": "window",
        "events": "events",
    }

    def __init__(self):
        super().__init__()
        self.lists = {}
        for name in ("type", "context", "module", "window"):
            self.lists[name] = OptionList()
            self.lists[name].activated.connect(lambda _index: self.changed.emit())
        self.address = QtWidgets.QLineEdit()
        self.address.setPlaceholderText("Any address")
        self.address.setToolTip("A name, an address or a range A:B. Press Enter to use it.")
        self.address.setClearButtonEnabled(True)
        self.address.editingFinished.connect(self.read_address)
        # The text that `place` was made from, and options for one or more places.
        self.address_text = ""
        self.place = {}
        # Options without a list, and buttons that remove them.
        self.conditions = {}
        self.buttons = []
        self.more = QtWidgets.QToolButton()
        self.more.setText("More")
        self.more.setToolTip("Add another condition")
        self.more.setPopupMode(QtWidgets.QToolButton.ToolButtonPopupMode.InstantPopup)
        menu = QtWidgets.QMenu(self.more)
        for name, text, prompt in self.CONDITIONS:
            menu.addAction(text).triggered.connect(
                lambda _checked=False, name=name, prompt=prompt: self.ask_condition(name, prompt)
            )
        self.more.setMenu(menu)
        self.reset = QtWidgets.QToolButton()
        self.reset.setText("Show all")
        self.reset.setToolTip("Remove all conditions")
        self.reset.clicked.connect(lambda _checked=False: self.clear())
        self.row = QtWidgets.QHBoxLayout(self)
        self.row.setContentsMargins(0, 0, 0, 0)
        for choice in self.lists.values():
            self.row.addWidget(choice, 2)
        self.row.addWidget(self.address, 3)
        self.row.addWidget(self.more)
        self.row.addWidget(self.reset)
        self.fill_types()

    # ---- Lists ----

    def fill_types(self):
        entries = [("All events", {})]
        for types in (INSTRUCTION_TYPES, OUTCOME_TYPES, HAPPENING_TYPES):
            entries.append(("", None))
            entries += [(text, {"type": name}) for name, text in types]
        self.lists["type"].fill(entries)

    def show_recording(self, recording):
        """Lists what a recording has."""
        details = recording.status["details"]
        contexts = recording.known_rows("contexts")
        self.lists["context"].fill(self.context_entries(details["mode"], contexts))
        program = recording.status["program"]
        entries = [("All code", {})]
        if program and program["state"] in ("verified", "manual"):
            entries.append(("The program", {"program": True}))
        entries += [
            ("%d: %s" % (row["module"], file_name(row["path"])), {"module": row["module"]})
            for row in recording.known_rows("modules")
        ]
        self.lists["module"].fill(entries)
        entries = [("All windows", {})]
        has_few = details["windows"] <= MOST_WINDOWS
        entries += [
            ("Window %d" % row["window"], {"window": row["window"]})
            for row in join_windows(recording.known_rows("windows") if has_few else [])
            if row["window"] is not None
        ]
        self.lists["window"].fill(entries)
        self.lists["window"].setVisible(len(entries) > 2)

    @staticmethod
    def context_entries(mode, rows):
        kind = "CPUs" if mode == "system" else "threads"
        entries = [("All %s" % kind, {})]
        processes = sorted({row["process"] for row in rows if row["process"] is not None})
        if len(processes) > 1:
            entries += [("Process %d" % number, {"process": number}) for number in processes]
            entries.append(("", None))
        for row in rows[:MOST_CONTEXTS]:
            if row["context"] is None:
                continue
            text = context_name(mode, row["context"])
            if len(processes) > 1 and row["process"] is not None:
                text += " of process %d" % row["process"]
            entries.append((text, {"lane": row["lane"], "context": row["context"]}))
        return entries

    # ---- Conditions ----

    def options(self):
        """The options of the question "events"."""
        options = {}
        for choice in self.lists.values():
            options.update(choice.options())
        options.update(self.place)
        options.update(self.conditions)
        return options

    def set_place(self, text, options):
        """Shows only these addresses. The text is for people."""
        self.address_text, self.place = text, options
        self.address.setText(text)

    def read_address(self):
        text = self.address.text().strip()
        if text == self.address_text:
            return
        try:
            place = read_addresses(text) if text else {}
        except ValueError as error:
            self.failed.emit(str(error))
            return
        self.address_text, self.place = text, place
        self.changed.emit()

    def ask_condition(self, name, prompt):
        text, is_accepted = QtWidgets.QInputDialog.getText(self, "Filter", prompt)
        if is_accepted and text.strip():
            self.set_condition(name, text.strip())
            self.changed.emit()

    def set_condition(self, name, value):
        self.conditions[name] = value
        self.show_conditions()

    def remove_condition(self, name):
        del self.conditions[name]
        self.show_conditions()
        self.changed.emit()

    def show_conditions(self):
        for button in self.buttons:
            self.row.removeWidget(button)
            button.deleteLater()
        self.buttons = []
        for name, value in self.conditions.items():
            button = QtWidgets.QToolButton()
            button.setText("%s %s ✕" % (self.NAMES.get(name, name), value))
            button.setToolTip("Remove this condition")
            button.clicked.connect(lambda _checked=False, name=name: self.remove_condition(name))
            self.row.insertWidget(self.row.indexOf(self.more), button)
            self.buttons.append(button)

    def forget(self):
        """Removes all conditions without telling anybody."""
        for choice in self.lists.values():
            choice.setCurrentIndex(0)
        self.set_place("", {})
        self.conditions = {}
        self.show_conditions()

    def clear(self):
        if self.options():
            self.forget()
            self.changed.emit()

    def use(self, name, options):
        """Chooses an entry of a list. A condition takes its place when there is none."""
        if not self.lists[name].choose(options):
            for option, value in options.items():
                self.set_condition(option, value)
        self.changed.emit()
