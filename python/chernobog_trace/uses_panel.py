"""The list of what used some memory, beside the memory itself."""

from PySide6 import QtCore, QtWidgets

from .history import USES, Around, stored_value
from .places import database_address, location_text
from .texts import context_name, count_text, number_text
from .widgets import ROLE, add_row, fit_columns, make_label, make_table

# Rows on each side of the current event.
LIMIT = 200


class UsesPanel(QtWidgets.QWidget):
    """What read and changed the selected bytes, around the current event."""

    chosen = QtCore.Signal(object)
    # Something else is wanted.
    changed = QtCore.Signal()

    def __init__(self):
        super().__init__()
        self.title = make_label()
        self.only_changes = QtWidgets.QCheckBox("Only changes")
        self.only_changes.toggled.connect(lambda _checked: self.changed.emit())
        self.table = make_table(["Event", "Use", "Instruction", "Value", "Bytes", "Thread"])
        self.table.itemActivated.connect(self.open_item)
        self.state = make_label()
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.title)
        layout.addWidget(self.only_changes)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.state)

    def show_nothing(self, title=""):
        self.title.setText(title)
        self.state.setText("")
        self.table.clear()

    def load(self, title, ask, event, events, mode):
        """`ask` gets options that choose a part of the list."""
        self.show_nothing(title)
        complete = []

        def ask_part(**options):
            answer = ask(**options)
            complete.append(answer["complete"])
            return answer

        found = Around(ask_part, event, events, LIMIT)
        self.table.headerItem().setText(5, "CPU" if mode == "system" else "Thread")
        current = None
        for row in found.rows():
            is_access = row["instruction"] is not None
            place = database_address(row)
            texts = [
                number_text(row["event"]) or "End",
                USES[row["kind"]],
                (place and location_text(place)) or row["instruction"] or "",
                stored_value(row["bytes"]) if row["kind"] != "gap" else "",
                "" if row["size"] is None else number_text(row["size"]),
                context_name(mode, row["context"]) if is_access else "",
            ]
            item = add_row(self.table, texts, row["event"], numbers=(0, 4))
            if row["event"] is not None and row["event"] <= event:
                current = item
        if current:
            # The last one that the current event knows about.
            font = current.font(0)
            font.setBold(True)
            for column in range(self.table.columnCount()):
                current.setFont(column, font)
            self.table.scrollToItem(
                current, QtWidgets.QAbstractItemView.ScrollHint.PositionAtCenter
            )
        fit_columns(self.table, 260)
        self.state.setText(self.state_text(found, all(complete)))

    def state_text(self, found, is_complete):
        count = count_text(len(found.rows()), "use")
        parts = ["%s around this event" % count if self.is_part(found) else count]
        if self.is_part(found):
            sides = [("earlier", found.has_earlier), ("later", found.has_later)]
            names = [name for name, is_there in sides if is_there]
            parts.append("there are more %s" % " and ".join(names))
        if not is_complete:
            parts.append("others can use this memory without a trace")
        return " · ".join(parts)

    @staticmethod
    def is_part(found):
        return found.has_earlier or found.has_later

    def open_item(self, item, _column=0):
        event = item.data(0, ROLE)
        if event is not None:
            self.chosen.emit(event)
