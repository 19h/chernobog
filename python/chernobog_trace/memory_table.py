"""The table that shows memory at an event."""

from PySide6 import QtCore, QtGui, QtWidgets

from .memory import DIRECT, LATER, MISSING
from .places import location_text
from .timeline_table import mix
from .units import character, unit_text

# Bytes in one row.
WIDTH = 16
Role = QtCore.Qt.ItemDataRole
Alignment = QtCore.Qt.AlignmentFlag


class MemoryModel(QtCore.QAbstractTableModel):
    """Units of some memory, and the characters or the targets of each row behind them."""

    def __init__(self, view):
        super().__init__(view)
        self.view = view
        self.memory = None
        # The same memory at another event, or nothing.
        self.other = None
        self.first = 0
        self.kind, self.size = "hex", 1
        # Where numbers in the memory lead in the database, by their offsets.
        self.pointers = {}

    def show(self, memory, first, kind="hex", size=1, other=None):
        """`first` is the address of the first byte."""
        self.beginResetModel()
        self.memory, self.first, self.kind, self.size = memory, first, kind, size
        self.other = other
        self.pointers = memory.pointers if memory else {}
        self.endResetModel()

    # ---- Cells ----

    def rowCount(self, _parent=None):
        return (len(self.memory) + WIDTH - 1) // WIDTH if self.memory else 0

    def columnCount(self, _parent=None):
        return WIDTH // self.size + 1

    def is_unit(self, column):
        return column < WIDTH // self.size

    def span(self, index):
        """The offsets of the bytes in a cell. The end is not included."""
        begin, size = index.row() * WIDTH, WIDTH
        if self.is_unit(index.column()):
            begin, size = begin + index.column() * self.size, self.size
        return min(begin, len(self.memory)), min(begin + size, len(self.memory))

    def headerData(self, section, orientation, role=Role.DisplayRole):
        if role != Role.DisplayRole:
            return None
        if orientation == QtCore.Qt.Orientation.Vertical:
            return "%#x" % (self.first + section * WIDTH)
        if self.is_unit(section):
            return "%X" % (section * self.size)
        return "Points to" if self.kind == "pointer" else "Text"

    def data(self, index, role=Role.DisplayRole):
        begin, end = self.span(index)
        if begin == end:
            return None
        is_unit = self.is_unit(index.column())
        if role == Role.DisplayRole:
            return self.text(begin, end, is_unit)
        if role == Role.TextAlignmentRole:
            side = Alignment.AlignRight if is_unit else Alignment.AlignLeft
            return int(side | Alignment.AlignVCenter)
        if not is_unit:
            return None
        if role == Role.ToolTipRole:
            return self.tip(begin, end)
        if role == Role.FontRole:
            return self.font(begin, end)
        palette = self.view.palette()
        if role == Role.ForegroundRole and self.has(MISSING, begin, end):
            disabled = QtGui.QPalette.ColorGroup.Disabled
            return palette.color(disabled, QtGui.QPalette.ColorRole.Text)
        if role == Role.BackgroundRole and self.is_different(begin, end):
            return mix(palette.base().color(), palette.highlight().color(), 0.35)
        return None

    def text(self, begin, end, is_unit):
        data = self.memory.data[begin:end]
        if is_unit:
            return unit_text(data, self.kind) if len(data) == self.size else ""
        if self.kind != "pointer":
            return "".join(map(character, data))
        places = [self.pointers.get(at) for at in range(begin, end, self.size)]
        return ", ".join(
            "" if place is None else location_text(place) or "%#x" % place for place in places
        ).strip(", ")

    def has(self, state, begin, end):
        return any(self.memory.state(at) == state for at in range(begin, end))

    def is_different(self, begin, end):
        if not self.other:
            return False
        return any(self.memory.compare(at, self.other) is False for at in range(begin, end))

    def font(self, begin, end):
        font = QtGui.QFont(self.view.font())
        # The instruction has used it, or it is only known from what comes later.
        font.setBold(self.has(DIRECT, begin, end))
        font.setItalic(self.has(LATER, begin, end))
        return font

    def tip(self, begin, end):
        texts = [self.memory.text(at) for at in range(begin, end)]
        lines = ["%#x: %s" % (self.first + begin, texts[0])]
        lines += [
            "%#x: %s" % (self.first + begin + at, text)
            for at, text in enumerate(texts)
            if at and text != texts[at - 1]
        ]
        if self.is_different(begin, end):
            unit = self.other.data[begin:end]
            kind = "hex" if self.kind == "text" else self.kind
            lines.append("At event %d: %s" % (self.other.event, unit_text(unit, kind)))
        return "\n".join(lines)


class MemoryTable(QtWidgets.QTableView):
    """Shows memory, and tells which bytes are selected."""

    chosen = QtCore.Signal()
    menu_wanted = QtCore.Signal(QtCore.QPoint)

    def __init__(self):
        super().__init__()
        self.setFont(QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont))
        self.memory = MemoryModel(self)
        self.setModel(self.memory)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setCornerButtonEnabled(False)
        for header in (self.horizontalHeader(), self.verticalHeader()):
            header.setFont(self.font())
            header.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(self.fontMetrics().height() + 4)
        self.horizontalHeader().setStretchLastSection(True)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.ContiguousSelection)
        self.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(
            lambda point: self.menu_wanted.emit(self.viewport().mapToGlobal(point))
        )
        self.selectionModel().selectionChanged.connect(self.keep_selection)
        # The addresses of the bytes that were selected last, also while they cannot be
        # seen. The end is not included.
        self.kept = None

    def keep_selection(self, _selected=None, _deselected=None):
        span = self.selected_span()
        if span:
            self.kept = tuple(at + self.memory.first for at in span)
        self.chosen.emit()

    def show_memory(self, memory, first, kind="hex", size=1, other=None):
        """Shows memory. The same bytes stay selected when they can be seen."""
        position = self.verticalScrollBar().value()
        self.memory.show(memory, first, kind, size, other)
        self.fit_columns()
        self.verticalScrollBar().setValue(position)
        begin, end = (at - first for at in self.kept or (first, first))
        if memory and 0 <= begin < end <= len(memory):
            self.select_span(begin, end)
        self.chosen.emit()

    def fit_columns(self):
        """Makes all units as wide as the widest one, which is quick for equal digits."""
        memory = self.memory
        if not memory.memory:
            return
        rows, columns = memory.rowCount(), memory.columnCount() - 1
        longest = max(
            len(memory.data(memory.index(row, column)) or "")
            for row in range(rows)
            for column in range(columns)
        )
        # Bold digits can be wider.
        font = QtGui.QFont(self.font())
        font.setBold(True)
        text = "0" * max(longest, 2)
        width = QtGui.QFontMetrics(font).horizontalAdvance(text) + 10
        for column in range(columns):
            self.setColumnWidth(column, width)

    # ---- The selection ----

    def selected_span(self):
        """The offsets of the selected bytes, or nothing. The end is not included."""
        indexes = self.selectionModel().selectedIndexes() if self.memory.memory else []
        spans = [self.memory.span(index) for index in indexes]
        spans = [span for span in spans if span[0] < span[1]]
        return (min(spans)[0], max(span[1] for span in spans)) if spans else None

    def select_span(self, begin, end):
        """Selects these bytes, or the rows that contain them when they are in several."""
        size, last = self.memory.size, end - 1
        first_column, last_column = begin % WIDTH // size, last % WIDTH // size
        if begin // WIDTH != last // WIDTH:
            first_column, last_column = 0, WIDTH // size - 1
        first = self.memory.index(begin // WIDTH, first_column)
        selection = QtCore.QItemSelection(first, self.memory.index(last // WIDTH, last_column))
        flags = QtCore.QItemSelectionModel.SelectionFlag
        self.selectionModel().setCurrentIndex(first, flags.NoUpdate)
        self.selectionModel().select(selection, flags.ClearAndSelect)
