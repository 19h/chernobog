"""The list of bookmarks beside the timeline."""

import json

from PySide6 import QtCore, QtWidgets

from .dialogs import BookmarkDialog, color_icon
from .places import location_text
from .question import ask
from .texts import count_text, number_text
from .widgets import ROLE, make_button, make_row

EMPTY = {"name": "", "note": "", "color": None, "group": ""}


def exported(number):
    """The bookmarks of a recording as the text of a file."""
    portable = ask("bookmarks", number, export=True)["export"]
    return json.dumps(portable, indent=2, ensure_ascii=False) + "\n"


def bookmark_text(row):
    return row["name"] or row["note"].partition("\n")[0] or "Event %s" % number_text(row["event"])


class BookmarkPanel(QtWidgets.QWidget):
    """Bookmarks in their groups. `owner` has `change_bookmarks` and `attempt`."""

    chosen = QtCore.Signal(object)

    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        self.rows = []
        self.tree = QtWidgets.QTreeWidget()
        self.tree.setHeaderLabels(["Bookmark", "Event", "Location"])
        self.tree.setUniformRowHeights(True)
        self.tree.itemActivated.connect(self.open_item)
        self.tree.itemSelectionChanged.connect(self.update_buttons)
        self.edit_button = make_button("Edit…", self.edit)
        self.remove_button = make_button("Remove", self.remove, "Remove a bookmark or a group")
        self.import_button = make_button("Import…", self.import_file)
        self.export_button = make_button("Export…", self.export_file, "For use elsewhere")
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(self.tree, 1)
        layout.addLayout(make_row(self.edit_button, self.remove_button, None))
        layout.addLayout(make_row(self.import_button, self.export_button, None))
        self.update_buttons()

    def show_rows(self, rows):
        self.rows = rows
        chosen = self.current()
        self.tree.clear()
        parents = {"": self.tree.invisibleRootItem()}
        groups = sorted({row["group"] for row in rows} - {""}, key=str.casefold)
        for group in groups:
            parents[group] = QtWidgets.QTreeWidgetItem(self.tree, [group])
            parents[group].setData(0, ROLE, {"group": group})
            if chosen == {"group": group}:
                self.tree.setCurrentItem(parents[group])
        for row in rows:
            address = row["database_address"]
            place = location_text(int(address, 16)) if address else row["address"]
            texts = [bookmark_text(row), number_text(row["event"]), place]
            item = QtWidgets.QTreeWidgetItem(parents[row["group"]], texts)
            item.setData(0, ROLE, {"event": row["event"]})
            item.setToolTip(0, row["note"])
            if row["color"]:
                item.setIcon(0, color_icon(row["color"]))
            if chosen == {"event": row["event"]}:
                self.tree.setCurrentItem(item)
        self.tree.expandAll()
        for column in range(2):
            self.tree.resizeColumnToContents(column)
        self.update_buttons()

    def groups(self):
        return sorted({row["group"] for row in self.rows} | {""}, key=str.casefold)

    def current(self):
        """What is selected: the event of a bookmark, or a group."""
        items = self.tree.selectedItems()
        return items[0].data(0, ROLE) if items else {}

    def update_buttons(self):
        chosen = self.current()
        self.edit_button.setEnabled("event" in chosen)
        self.remove_button.setEnabled(bool(chosen))
        self.export_button.setEnabled(bool(self.rows))

    def open_item(self, item, _column=0):
        chosen = item.data(0, ROLE)
        if "event" in chosen:
            self.chosen.emit(chosen["event"])

    # ---- What the user does ----

    def find(self, event):
        return next((row for row in self.rows if row["event"] == event), None)

    def edit(self, event=None):
        """Changes the bookmark of an event, or makes one."""
        event = self.current()["event"] if event is None else event
        bookmark = self.find(event) or EMPTY
        dialog = BookmarkDialog(self, event, bookmark, self.groups())
        if dialog.exec():
            self.owner.change_bookmarks(set=event, **dialog.result_members())

    def remove(self):
        chosen = self.current()
        if "event" in chosen:
            self.owner.change_bookmarks(remove=chosen["event"])
        elif "group" in chosen:
            self.owner.change_bookmarks(remove_group=chosen["group"])

    def export_file(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "Export bookmarks", "bookmarks.json", "Bookmarks (*.json);;All files (*)"
        )
        if path:
            self.write_file(path)

    def write_file(self, path):
        text = self.owner.attempt(lambda: exported(self.owner.number))
        if text is None:
            return
        try:
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(text)
        except OSError as error:
            self.owner.message.setText("The file cannot be written: %s" % error)
            return
        self.owner.message.setText("%s exported." % count_text(len(self.rows), "bookmark"))

    def import_file(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Import bookmarks", "", "Bookmarks (*.json);;All files (*)"
        )
        if path:
            self.read_file(path)

    def read_file(self, path):
        try:
            with open(path, encoding="utf-8") as stream:
                portable = json.load(stream)
        except (OSError, ValueError) as error:
            self.owner.message.setText("The file cannot be read: %s" % error)
            return
        answer = self.owner.change_bookmarks(**{"import": portable})
        if answer is None:
            return
        text = "%s imported." % count_text(answer["changed"], "bookmark")
        if answer["kept"]:
            text += " %s already had another one, which stays." % count_text(
                answer["kept"], "event"
            )
        self.owner.message.setText(text)
