"""The lines of a view with their labels. Only those that can be seen are asked for and drawn."""

from PySide6 import QtCore, QtGui, QtWidgets

from .symbolic import (
    COLORS,
    INDENT,
    LABEL_TINT,
    LINE_TINT,
    SELECTED_TINT,
    TINTS,
    explain_label,
    label_text,
    line_text,
)
from .timeline_table import mix

Qt = QtCore.Qt
LABEL, ADDRESS, TEXT = range(3)
TITLES = (
    ("Executed", "How often a recording shows the line, or what is known without one"),
    ("Address", "The instruction from which the line comes"),
    ("What the function does", ""),
)
# Lines that are asked for at once.
PAGE = 250


class LineModel(QtCore.QAbstractTableModel):
    """`load` gets the number of a line and how many are wanted, and returns them."""

    def __init__(self, load, name_recording):
        super().__init__()
        self.load = load
        self.name_recording = name_recording
        self.count = 0
        self.pages = {}

    def show_lines(self, count):
        """Another text."""
        self.beginResetModel()
        self.count, self.pages = count, {}
        self.endResetModel()

    def forget_labels(self):
        """The same text has other labels."""
        self.pages = {}
        if self.count:
            self.dataChanged.emit(self.index(0, 0), self.index(self.count - 1, TEXT))

    def line(self, row):
        """A line, or nothing when the plugin does not have it any more."""
        number, place = divmod(row, PAGE)
        if number not in self.pages:
            self.pages[number] = self.load(number * PAGE, PAGE)
        page = self.pages[number]
        return page[place] if place < len(page) else None

    # ---- What Qt asks ----

    def rowCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else self.count

    def columnCount(self, parent=None):
        return 0 if parent is not None and parent.isValid() else len(TITLES)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        line = self.line(index.row()) if index.isValid() else None
        if line is None:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            if index.column() == LABEL:
                return label_text(line.get("label"))
            return (line["address"] or "") if index.column() == ADDRESS else line_text(line)
        if role == Qt.ItemDataRole.ToolTipRole and index.column() == LABEL:
            return explain_label(line.get("label"), self.name_recording) or None
        if role == Qt.ItemDataRole.TextAlignmentRole and index.column() != TEXT:
            return Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        return None

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return TITLES[section][0]
        if role == Qt.ItemDataRole.ToolTipRole:
            return TITLES[section][1] or None
        return None


class LineDelegate(QtWidgets.QStyledItemDelegate):
    """Draws the lines of a `LineTable`."""

    def __init__(self, table):
        super().__init__(table)
        self.table = table

    def paint(self, painter, option, index):
        line = self.table.lines.line(index.row())
        if line is None:
            return
        palette = option.palette
        base = palette.color(QtGui.QPalette.ColorRole.Base)
        is_selected = bool(option.state & QtWidgets.QStyle.StateFlag.State_Selected)
        is_text = index.column() == TEXT
        label = line.get("label")
        color = base
        if label:
            color = mix(base, TINTS[label["label"]], LINE_TINT if is_text else LABEL_TINT)
        if is_selected:
            color = mix(color, palette.color(QtGui.QPalette.ColorRole.Highlight), SELECTED_TINT)
        painter.save()
        painter.fillRect(option.rect, color)
        painter.setFont(self.table.font())
        painter.setPen(palette.color(QtGui.QPalette.ColorRole.Text))
        if is_text:
            self.draw_tokens(painter, option.rect, line, base.lightness() < 128)
        else:
            flags = Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            area = option.rect.adjusted(4, 0, -6, 0)
            painter.drawText(area, flags, index.data())
        painter.restore()

    def draw_tokens(self, painter, area, line, is_dark):
        usual = painter.pen().color()
        marked = self.table.marked
        # Nobody sees the rest of a very long line.
        end = self.table.viewport().width()
        for token, left, width in self.table.place_tokens(line, area.left()):
            if left > end:
                break
            if left + width < 0:
                continue
            cell = QtCore.QRectF(left, area.top(), width, area.height())
            if marked is not None and marked == tuple(token[:2]):
                painter.fillRect(cell, mix(TINTS["proved"], usual, 0.2))
                painter.fillRect(cell.adjusted(1, 1, -1, -1), mix(usual, TINTS["proved"], 0.5))
            colors = COLORS.get(token[0])
            painter.setPen(QtGui.QColor(colors[is_dark]) if colors else usual)
            flags = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
            painter.drawText(cell, flags | Qt.TextFlag.TextDontClip, token[1])


class LineTable(QtWidgets.QTableView):
    # The user wants to see where a token, or nothing, and a line lead to.
    chosen = QtCore.Signal(object, dict)
    menu_wanted = QtCore.Signal(object, QtCore.QPoint)
    # Another line has the cursor.
    moved = QtCore.Signal()
    search_wanted = QtCore.Signal(bool)

    def __init__(self, load, name_recording):
        super().__init__()
        font = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
        self.setFont(font)
        self.metrics = QtGui.QFontMetricsF(font)
        self.lines = LineModel(load, name_recording)
        self.setModel(self.lines)
        self.setItemDelegate(LineDelegate(self))
        # The kind and the text of what was clicked. It is marked wherever it occurs.
        self.marked = None
        self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.ContiguousSelection)
        self.setHorizontalScrollMode(QtWidgets.QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.verticalHeader().hide()
        # All rows are alike, so that Qt need not look at each of them.
        self.verticalHeader().setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setDefaultSectionSize(int(self.metrics.height()) + 2)
        titles = self.horizontalHeader()
        titles.setHighlightSections(False)
        titles.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for column, width in ((LABEL, 11), (ADDRESS, 12), (TEXT, 100)):
            self.setColumnWidth(column, int(self.metrics.horizontalAdvance("0" * width)))
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self.want_menu)
        self.selectionModel().currentRowChanged.connect(lambda *_rows: self.moved.emit())
        self.verticalScrollBar().valueChanged.connect(self.fit)

    # ---- Lines ----

    def show_lines(self, count):
        """Shows another text, at its beginning."""
        self.marked = None
        self.lines.show_lines(count)
        self.scrollToTop()
        self.fit()

    def current_row(self):
        index = self.currentIndex()
        return index.row() if index.isValid() else None

    def current_line(self):
        row = self.current_row()
        return None if row is None else self.lines.line(row)

    def select_row(self, row):
        """Selects a line, and shows it with some others around it when it is out of sight."""
        index = self.lines.index(row, TEXT)
        is_visible = self.is_shown(index, self.viewport().height())
        horizontal = self.horizontalScrollBar().value()
        self.selectionModel().setCurrentIndex(
            index,
            QtCore.QItemSelectionModel.SelectionFlag.ClearAndSelect
            | QtCore.QItemSelectionModel.SelectionFlag.Rows,
        )
        if not is_visible:
            self.scrollTo(index, self.ScrollHint.PositionAtCenter)
        # A long line would move everything to the left.
        self.horizontalScrollBar().setValue(horizontal)

    def is_shown(self, index, height):
        """Whether all of a line is in the window when that has this height."""
        area = self.visualRect(index)
        return area.top() >= 0 and area.bottom() < height

    def selected_rows(self):
        return sorted(index.row() for index in self.selectionModel().selectedRows(TEXT))

    def fit(self, *_arguments):
        """Gives the longest line that can be seen enough place."""
        first = max(self.rowAt(0), 0)
        last = self.rowAt(self.viewport().height() - 1)
        last = self.lines.count - 1 if last < 0 else last
        widest = self.viewport().width() - self.columnViewportPosition(TEXT)
        for row in range(first, last + 1):
            line = self.lines.line(row)
            if line is not None:
                width = self.metrics.horizontalAdvance(line_text(line)) + 24
                widest = max(widest, int(width))
        # Nothing jumps while somebody scrolls.
        if widest > self.columnWidth(TEXT):
            self.setColumnWidth(TEXT, widest)

    def resizeEvent(self, event):
        index = self.currentIndex()
        was_shown = index.isValid() and self.is_shown(index, event.oldSize().height())
        super().resizeEvent(event)
        # A label below the table can need another line, and then the last line is hidden.
        if was_shown and not self.is_shown(index, self.viewport().height()):
            horizontal = self.horizontalScrollBar().value()
            self.scrollTo(index)
            self.horizontalScrollBar().setValue(horizontal)
        self.fit()

    # ---- Tokens ----

    def place_tokens(self, line, left):
        """Each token of a line with where it begins, and how wide it is."""
        left += 6 + self.metrics.horizontalAdvance(INDENT) * line["indent"]
        for token in line["tokens"]:
            width = self.metrics.horizontalAdvance(token[1])
            yield token, left, width
            left += width

    def token_at(self, point):
        """The token under a point of the window, or nothing."""
        index = self.indexAt(point)
        line = self.lines.line(index.row()) if index.isValid() else None
        if line is None or index.column() != TEXT:
            return None
        for token, left, width in self.place_tokens(line, self.visualRect(index).left()):
            if left <= point.x() < left + width:
                return token if token[1].strip() else None
        return None

    def mark(self, token):
        """Marks a variable, a name or a number in all lines."""
        kinds = ("variable", "name", "field", "number", "label")
        self.marked = tuple(token[:2]) if token and token[0] in kinds else None
        self.viewport().update()

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        self.mark(self.token_at(event.position().toPoint()))
        # Something else is marked, perhaps in the same line.
        self.moved.emit()

    def mouseDoubleClickEvent(self, event):
        line = self.current_line()
        if event.button() == Qt.MouseButton.LeftButton and line is not None:
            self.chosen.emit(self.token_at(event.position().toPoint()), line)

    def want_menu(self, point):
        if self.current_line() is not None:
            self.menu_wanted.emit(self.token_at(point), self.viewport().mapToGlobal(point))

    # ---- Keys ----

    def key_command(self, event):
        """What a key does here, or nothing."""
        modifiers = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
        key = event.key()
        control, shift = Qt.KeyboardModifier.ControlModifier, Qt.KeyboardModifier.ShiftModifier
        if modifiers == control and key == Qt.Key.Key_C:
            return self.copy
        if key == Qt.Key.Key_F3 and modifiers in (shift, Qt.KeyboardModifier.NoModifier):
            return lambda: self.search_wanted.emit(modifiers != shift)
        if modifiers == Qt.KeyboardModifier.NoModifier and key in (
            Qt.Key.Key_Return,
            Qt.Key.Key_Enter,
        ):
            return self.open_current
        return None

    def event(self, event):
        # IDA has shortcuts with the same keys.
        if event.type() == QtCore.QEvent.Type.ShortcutOverride and self.key_command(event):
            event.accept()
            return True
        return super().event(event)

    def keyPressEvent(self, event):
        command = self.key_command(event)
        if command:
            command()
        else:
            super().keyPressEvent(event)

    def open_current(self):
        line = self.current_line()
        if line is not None:
            self.chosen.emit(None, line)

    def copy(self):
        """Copies the selected lines as text."""
        lines = [self.lines.line(row) for row in self.selected_rows()]
        text = "\n".join(line_text(line) for line in lines if line is not None)
        if text:
            QtWidgets.QApplication.clipboard().setText(text)
