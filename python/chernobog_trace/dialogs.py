"""Dialogs of the windows about recordings."""

from PySide6 import QtCore, QtGui, QtWidgets

from .question import TraceError, ask
from .texts import number_text, size_text
from .widgets import ROLE, add_row, fit_columns, make_button, make_label, make_row, make_table


class KnownDialog(QtWidgets.QDialog):
    """Recordings that other databases use."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Attach recordings")
        self.resize(820, 420)
        self.table = make_table(["Recording", "Tags", "File", "Databases"], is_multiple=True)
        buttons = QtWidgets.QDialogButtonBox()
        self.accept_button = buttons.addButton(
            "Attach", QtWidgets.QDialogButtonBox.ButtonRole.AcceptRole
        )
        buttons.addButton(QtWidgets.QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.table.itemDoubleClicked.connect(lambda *_arguments: self.accept())
        self.table.itemSelectionChanged.connect(self.update_button)
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(make_label("Recordings that you have used before:"))
        layout.addWidget(self.table, 1)
        layout.addWidget(buttons)
        for row in ask("known")["rows"]:
            if row["recording"] is not None:
                continue
            path = row["path"] if row["file"] == "present" else row["path"] + " (missing)"
            texts = (row["name"], ", ".join(row["tags"]), path, row["databases"])
            item = add_row(self.table, texts, row["path"], numbers=(3,))
            item.setDisabled(not row["usable"])
        fit_columns(self.table)
        self.update_button()

    def update_button(self):
        self.accept_button.setEnabled(bool(self.table.selectedItems()))

    def paths(self):
        return [item.data(0, ROLE) for item in self.table.selectedItems()]


class CacheDialog(QtWidgets.QDialog):
    """What was derived from recordings, and can be made again."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Cache of execution traces")
        self.resize(820, 420)
        self.state = make_label()
        self.table = make_table(["File", "Format", "Instructions", "Size"], is_multiple=True)
        self.table.itemSelectionChanged.connect(self.update_buttons)
        self.remove = make_button("Remove", self.remove_selected)
        self.remove_stale = make_button(
            "Remove unused",
            lambda: self.change(remove_stale=True),
            "Entries whose files are missing or were changed",
        )
        self.remove_all = make_button("Remove all", lambda: self.change(remove_all=True))
        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(self.state)
        layout.addWidget(self.table, 1)
        layout.addWidget(
            make_label("Everything here can be made again. Recordings are never removed.")
        )
        layout.addLayout(
            make_row(
                self.remove,
                self.remove_stale,
                self.remove_all,
                None,
                make_button("Close", self.accept),
            )
        )
        self.change()

    def change(self, **options):
        try:
            answer = ask("cache", **options)
        except TraceError as error:
            self.state.setText("The cache cannot be used: %s" % error)
            return
        self.table.clear()
        for row in answer["rows"]:
            files = [
                source["path"] + ("" if source["state"] == "present" else " (%s)" % source["state"])
                for source in row["sources"]
            ]
            texts = (
                ", ".join(files),
                row["format"],
                number_text(row["instructions"]),
                size_text(row["size"]),
            )
            add_row(self.table, texts, row["key"], numbers=(2, 3))
        size = sum(row["size"] for row in answer["rows"])
        self.state.setText("%s in %s" % (size_text(size), answer["place"]))
        fit_columns(self.table)
        self.update_buttons()

    def update_buttons(self):
        self.remove.setEnabled(bool(self.table.selectedItems()))
        for button in (self.remove_stale, self.remove_all):
            button.setEnabled(self.table.topLevelItemCount() > 0)

    def remove_selected(self):
        for key in [item.data(0, ROLE) for item in self.table.selectedItems()]:
            self.change(remove=key)


class BookmarkDialog(QtWidgets.QDialog):
    """Name, group, color and note of a bookmark."""

    def __init__(self, parent, event, bookmark, groups):
        super().__init__(parent)
        self.setWindowTitle("Bookmark for event %s" % number_text(event))
        self.color = bookmark["color"]
        self.name = QtWidgets.QLineEdit(bookmark["name"])
        self.group = QtWidgets.QComboBox()
        self.group.setEditable(True)
        self.group.addItems(groups)
        self.group.setCurrentText(bookmark["group"])
        self.note = QtWidgets.QPlainTextEdit(bookmark["note"])
        self.color_button = make_button("", self.choose_color, "Choose a color")
        self.no_color = make_button("No color", lambda: self.set_color(None))
        buttons = QtWidgets.QDialogButtonBox(
            QtWidgets.QDialogButtonBox.StandardButton.Ok
            | QtWidgets.QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form = QtWidgets.QFormLayout()
        form.addRow("Name", self.name)
        form.addRow("Group", self.group)
        form.addRow("Color", make_row(self.color_button, self.no_color, None))
        form.addRow("Note", self.note)
        layout = QtWidgets.QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)
        self.resize(460, 320)
        self.set_color(self.color)
        self.name.setFocus()

    def set_color(self, color):
        self.color = color
        self.color_button.setText(color or "None")
        self.color_button.setIcon(color_icon(color) if color else QtGui.QIcon())

    def choose_color(self):
        start = QtGui.QColor(self.color) if self.color else QtGui.QColor("#e0a030")
        color = QtWidgets.QColorDialog.getColor(start, self, "Color of the bookmark")
        if color.isValid():
            self.set_color(color.name())

    def result_members(self):
        return {
            "name": self.name.text().strip(),
            "group": self.group.currentText().strip(),
            "color": self.color or "",
            "note": self.note.toPlainText(),
        }


def color_icon(color):
    """A filled square."""
    pixmap = QtGui.QPixmap(QtCore.QSize(14, 14))
    pixmap.fill(QtGui.QColor(color))
    return QtGui.QIcon(pixmap)
