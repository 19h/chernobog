"""The functions of the database with what is known about their executions."""

import ida_name
from PySide6 import QtCore, QtWidgets

from .coverage import make_columns, sort_rows

Qt = QtCore.Qt
NAME, ADDRESS, COVERED = range(3)
COMPLETED, FIRST = 7, 8


def address_of(row):
    return int(row["address"], 16)


def name_of(row):
    return ida_name.get_short_name(address_of(row)) or "sub_%X" % address_of(row)


class FunctionModel(QtCore.QAbstractTableModel):
    """Rows of functions. There can be many, so that only visible ones become text."""

    def __init__(self):
        super().__init__()
        self.names = {}
        self.columns = make_columns(self.name)
        self.rows = []
        # Those that fit the text, in the order of a column.
        self.shown = []
        self.wanted = ""
        self.order = (COVERED, True)

    def name(self, row):
        address = row["address"]
        if address not in self.names:
            self.names[address] = name_of(row)
        return self.names[address]

    def set_rows(self, rows):
        self.names = {}
        self.rows = rows
        self.arrange()

    def set_wanted(self, text):
        """Shows only functions whose name or address contains the text."""
        self.wanted = text.strip().lower()
        self.arrange()

    def arrange(self):
        rows = self.rows
        if self.wanted:
            rows = [
                row
                for row in rows
                if self.wanted in self.name(row).lower() or self.wanted in row["address"]
            ]
        column, is_descending = self.order
        self.beginResetModel()
        self.shown = sort_rows(rows, self.columns[column], is_descending)
        self.endResetModel()

    # ---- What Qt asks ----

    def rowCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self.shown)

    def columnCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(self.columns)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return self.columns[index.column()].text(self.shown[index.row()])
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() != NAME:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section].title
        if role == Qt.ItemDataRole.ToolTipRole:
            return self.columns[section].tip or None
        return None

    def sort(self, column, order=Qt.SortOrder.AscendingOrder):
        self.order = (column, order == Qt.SortOrder.DescendingOrder)
        self.arrange()


class FunctionTable(QtWidgets.QTableView):
    # The row of a function that the user wants to see, and whether as pseudocode.
    chosen = QtCore.Signal(dict, bool)
    menu_wanted = QtCore.Signal(dict, QtCore.QPoint)

    def __init__(self):
        super().__init__()
        self.functions = FunctionModel()
        self.setModel(self.functions)
        self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().hide()
        # All rows are alike, so that Qt need not look at each of them.
        self.verticalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 6)
        titles = self.horizontalHeader()
        titles.setHighlightSections(False)
        titles.setSortIndicator(COVERED, Qt.SortOrder.DescendingOrder)
        self.setSortingEnabled(True)
        for column in range(self.functions.columnCount()):
            width = self.fontMetrics().horizontalAdvance("0" * (30 if column == NAME else 13))
            self.setColumnWidth(column, width)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self.want_menu)
        self.doubleClicked.connect(lambda index: self.choose(index, False))

    def show_rows(self, rows):
        """The function that was selected stays selected."""
        address = self.selected()
        self.functions.set_rows(rows)
        self.setColumnHidden(COMPLETED, not any(row["retired"] is not None for row in rows))
        self.setColumnHidden(FIRST, not any("first" in row for row in rows))
        self.select(address)

    def selected(self):
        """The address of the selected function, or nothing."""
        index = self.currentIndex()
        return address_of(self.functions.shown[index.row()]) if index.isValid() else None

    def select(self, address):
        """Selects the function that begins at an address, if it is shown."""
        if address in (None, self.selected()):
            return
        for number, row in enumerate(self.functions.shown):
            if address_of(row) == address:
                self.selectRow(number)
                break

    def choose(self, index, is_pseudocode):
        if index.isValid():
            self.chosen.emit(self.functions.shown[index.row()], is_pseudocode)

    def want_menu(self, point):
        index = self.indexAt(point)
        if index.isValid():
            row = self.functions.shown[index.row()]
            self.menu_wanted.emit(row, self.viewport().mapToGlobal(point))

    # ---- Keys ----

    KEYS = {Qt.Key.Key_Return: False, Qt.Key.Key_Enter: False, Qt.Key.Key_F5: True}

    def event(self, event):
        # IDA has shortcuts with the same keys.
        if event.type() == QtCore.QEvent.Type.ShortcutOverride and event.key() in self.KEYS:
            event.accept()
            return True
        return super().event(event)

    def keyPressEvent(self, event):
        if event.key() in self.KEYS:
            self.choose(self.currentIndex(), self.KEYS[event.key()])
        else:
            super().keyPressEvent(event)
