"""The table of the timeline, which draws only the rows that can be seen."""

from PySide6 import QtCore, QtGui, QtWidgets

from .places import (
    bytes_text,
    code_problem,
    database_address,
    instruction_text,
    location_text,
)
from .texts import file_name, happening_text, number_text, observation_text
from .widgets import show_menu

Qt = QtCore.Qt
EVENT, PROCESS, CONTEXT, WINDOW, ADDRESS, LOCATION, INSTRUCTION, OBSERVATION = range(8)
# Titles, and widths as a number of characters.
COLUMNS = (
    ("Event", 14),
    ("Process", 9),
    ("Thread", 9),
    ("Window", 8),
    ("Address", 19),
    ("Location", 26),
    ("Instruction", 40),
    ("Observation", 40),
)
NUMBERS = (EVENT, PROCESS, CONTEXT, WINDOW)
# Something that happened is drawn from here to the end of its row.
FIRST_TEXT = ADDRESS
# How the background of something that happened is tinted.
TINTS = {"gap": "#e08a00", "exception": "#d03030", "system-call": None, "system-return": None}
OTHER_TINT = "#3f7fbf"
# The scroll bar of Qt has fewer positions than a recording has events.
MOST_POSITIONS = 10**9
# Instructions that do not tell themselves where they go.
INDIRECT = ("indirect-call", "indirect-jump", "return")


def mix(first, second, part):
    """A color between two, with this part of the second one."""
    first, second = QtGui.QColor(first), QtGui.QColor(second)
    return QtGui.QColor.fromRgbF(
        *(
            a + (b - a) * part
            for a, b in zip(
                (first.redF(), first.greenF(), first.blueF()),
                (second.redF(), second.greenF(), second.blueF()),
            )
        )
    )


class TimelineTable(QtWidgets.QAbstractScrollArea):
    """Shows a `Timeline` around the row `top`, with the current row in it."""

    current_changed = QtCore.Signal()
    activated = QtCore.Signal()
    menu_wanted = QtCore.Signal(QtCore.QPoint)

    def __init__(self, attempt, commands):
        """`attempt` runs what asks questions. `commands` has a callback for each key."""
        super().__init__()
        self.attempt = attempt
        self.commands = commands
        self.timeline = None
        # The number of events in the recording, which the scroll bar stands for.
        self.events = 0
        self.top = self.current = (0, 0)
        # What the windows say about the recording.
        self.mode = None
        self.architecture = None
        self.modules = {}
        self.bookmarks = {}
        # What is shown when there are no rows.
        self.placeholder = ""
        self.wheel = 0

        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName("Execution timeline")
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        font = QtGui.QFontDatabase.systemFont(QtGui.QFontDatabase.SystemFont.FixedFont)
        self.setFont(font)
        metrics = QtGui.QFontMetrics(font)
        self.row_height = metrics.height() + 4
        self.header = QtWidgets.QHeaderView(Qt.Orientation.Horizontal, self)
        self.titles = QtGui.QStandardItemModel(0, len(COLUMNS), self)
        self.titles.setHorizontalHeaderLabels([title for title, _ in COLUMNS])
        self.header.setModel(self.titles)
        self.header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.header.setStretchLastSection(True)
        for column, (_, width) in enumerate(COLUMNS):
            self.header.resizeSection(column, metrics.averageCharWidth() * width)
        self.header.sectionResized.connect(self.update_columns)
        self.header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.header.customContextMenuRequested.connect(self.choose_columns)
        self.setViewportMargins(0, self.header.sizeHint().height(), 0, 0)
        self.verticalScrollBar().actionTriggered.connect(self.scroll)

    # ---- Contents ----

    def show_timeline(self, timeline, events, event):
        """Shows another timeline around an event."""
        self.timeline, self.events = timeline, events
        # What happened before the instruction can be seen, too.
        self.top = (event, float("-inf"))
        self.change(lambda: self.reach(event))

    def show_nothing(self, reason):
        self.timeline, self.events, self.placeholder = None, 0, reason
        self.change(lambda: None)

    def change(self, work):
        """Does something that can load rows or choose another one."""
        before = self.current_row()
        result = self.attempt(work)
        self.update_scroll_bar()
        self.viewport().update()
        after = self.current_row()
        if before is not after:
            self.current_changed.emit()
        return result

    def has_rows(self):
        return bool(self.timeline and self.timeline.rows)

    def current_row(self):
        return self.timeline.row(self.current) if self.timeline else None

    def lines(self):
        """How many rows can be seen as a whole."""
        return max(self.viewport().height() // self.row_height, 1)

    # These do what `change` needs.

    def reach(self, event):
        """Makes an event the current one, or else the next one that is shown."""
        if not self.timeline.has(event):
            self.timeline.open(event)
        if self.has_rows():
            at = self.timeline.position((event, 0))
            self.current = self.timeline.keys[at]
            self.reveal(self.lines() // 3)
        return self.has_rows() and self.current == (event, 0)

    def reveal(self, distance):
        """Scrolls to the current row unless it can be seen, to this line of the window."""
        at, top = self.timeline.position(self.current), self.timeline.position(self.top)
        if not top <= at < top + self.lines():
            self.top = self.timeline.shifted(self.current, -distance)
        self.settle()

    def settle(self):
        """Leaves no space below the last row."""
        if not self.has_rows():
            return
        lines = self.lines()
        part = self.timeline.part(self.top, lines + 1)
        if len(part) < lines:
            self.top = self.timeline.shifted(part[-1].key, 1 - lines)
        else:
            self.top = part[0].key

    def move_current(self, count):
        self.current = self.timeline.shifted(self.current, count)
        self.reveal(self.lines() - 1 if count > 0 else 0)

    def go_to_end(self, is_last):
        self.timeline.open(self.events if is_last else 0)
        if self.has_rows():
            self.current = self.timeline.keys[-1 if is_last else 0]
            self.reveal(self.lines() - 1 if is_last else 0)

    def scroll_rows(self, count):
        if self.has_rows():
            self.top = self.timeline.shifted(self.top, count)
            self.settle()

    def scroll_to(self, event):
        if not self.timeline.has(event):
            self.timeline.open(event)
        if self.has_rows():
            self.top = self.timeline.keys[self.timeline.position((event, float("-inf")))]
            self.settle()

    # ---- Scroll bars ----

    def positions(self):
        return min(max(self.events - 1, 0), MOST_POSITIONS)

    def update_scroll_bar(self):
        bar = self.verticalScrollBar()
        positions = self.positions() if self.has_rows() else 0
        bar.setRange(0, positions)
        bar.setPageStep(max(min(self.lines(), positions // 10), 1))
        if positions:
            # Unlike `setSliderPosition`, this is not an action that scrolls the rows again.
            bar.setValue(self.top[0] * positions // (self.events - 1))

    def scroll(self, action):
        """The user has done something with the scroll bar."""
        actions = QtWidgets.QAbstractSlider.SliderAction
        page = max(self.lines() - 1, 1)
        steps = {
            actions.SliderSingleStepAdd: 1,
            actions.SliderSingleStepSub: -1,
            actions.SliderPageStepAdd: page,
            actions.SliderPageStepSub: -page,
        }
        # With Qt for Python this is a number.
        action = actions(action)
        if not self.has_rows():
            return
        if action in steps:
            self.change(lambda: self.scroll_rows(steps[action]))
            return
        position = self.verticalScrollBar().sliderPosition()
        positions = max(self.positions(), 1)
        event = position * (self.events - 1) // positions
        self.attempt(lambda: self.scroll_to(event))
        self.viewport().update()

    def scrollContentsBy(self, _dx, _dy):
        self.header.setOffset(self.horizontalScrollBar().value())
        self.viewport().update()

    def update_columns(self, *_arguments):
        bar = self.horizontalScrollBar()
        width = self.viewport().width()
        bar.setRange(0, max(self.header.length() - width, 0))
        bar.setPageStep(width)
        self.header.setOffset(bar.value())
        self.viewport().update()

    def choose_columns(self, point):
        menu = QtWidgets.QMenu(self)
        for column in range(len(COLUMNS)):
            action = menu.addAction(self.titles.headerData(column, Qt.Orientation.Horizontal))
            action.setCheckable(True)
            action.setChecked(not self.header.isSectionHidden(column))
            action.toggled.connect(
                lambda is_shown, column=column: self.show_column(column, is_shown)
            )
        show_menu(menu, self.header.mapToGlobal(point))

    def show_column(self, column, is_shown):
        self.header.setSectionHidden(column, not is_shown)
        self.update_columns()

    # ---- Texts ----

    def module_place(self, event):
        """The place of code that is not in the database."""
        if event["module"] is None:
            return ""
        name = self.modules.get(event["module"], "module %d" % event["module"])
        return "%s+%s" % (file_name(name), event["offset"])

    def target_text(self, event):
        address = database_address(event, "database_target")
        if address is None:
            return event["target"]
        return location_text(address) or "%#x" % address

    def texts(self, row):
        """The text of each column."""
        event = row.event
        if row.happening:
            texts = [""] * len(COLUMNS)
            context = row.happening.get("context")
            texts[CONTEXT] = "" if context is None else str(context)
            texts[FIRST_TEXT] = happening_text(row.happening, self.mode, self.architecture)
            return texts
        address = database_address(event)
        instruction = instruction_text(event)
        is_foreign = address is None or event["code"] == "different"
        shows_target = event["flow"] in INDIRECT or is_foreign
        has_target = shows_target and event["target"] and event["taken"] is None
        numbers = [event[name] for name in ("process", "context", "window")]
        return [
            number_text(event["event"]),
            *("" if number is None else str(number) for number in numbers),
            event["address"] if address is None else "%#x" % address,
            self.module_place(event) if address is None else location_text(address),
            instruction,
            observation_text(event, self.target_text(event) if has_target else None),
        ]

    def tip(self, row, column):
        """More about a cell than fits into it."""
        event = row.event
        if column == EVENT and event["event"] in self.bookmarks and not row.happening:
            bookmark = self.bookmarks[event["event"]]
            return "\n".join(text for text in (bookmark["name"], bookmark["note"]) if text)
        if not row.happening and column == ADDRESS and event["database_address"]:
            return "%s in the recording" % event["address"]
        if not row.happening and column == INSTRUCTION and event["bytes"]:
            return code_problem(event) or bytes_text(event["bytes"])
        if row.happening and column >= FIRST_TEXT:
            column = FIRST_TEXT
        return self.texts(row)[column]

    def copy_current(self):
        row = self.current_row()
        if row:
            text = "\t".join(self.texts(row)).rstrip("\t")
            QtWidgets.QApplication.clipboard().setText(text)

    # ---- Drawing ----

    def background(self, row, base, current):
        """The color behind a row that is not the current one."""
        if row.happening:
            tint = TINTS.get(row.happening["kind"], OTHER_TINT)
            return mix(base, tint, 0.2) if tint else base
        if current and not current.happening and row.event["address"] == current.event["address"]:
            return mix(base, self.viewport().palette().highlight().color(), 0.2)
        return base

    def paintEvent(self, _event):
        painter = QtGui.QPainter(self.viewport())
        try:
            self.draw(painter)
        finally:
            # Qt ends the program when a painter outlives what it draws on.
            painter.end()

    def draw(self, painter):
        palette = self.viewport().palette()
        base = palette.color(self.viewport().backgroundRole())
        area = self.viewport().rect()
        painter.fillRect(area, base)
        if not self.has_rows():
            painter.setPen(palette.color(self.viewport().foregroundRole()))
            flags = Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap
            painter.setFont(QtWidgets.QApplication.font())
            painter.drawText(area.adjusted(20, 10, -20, -10), flags, self.placeholder)
            return
        first = self.timeline.position(self.top)
        rows = self.timeline.rows[first : first + self.lines() + 1]
        current = self.current_row()
        for line, row in enumerate(rows):
            rect = QtCore.QRect(0, line * self.row_height, area.width(), self.row_height)
            self.draw_row(painter, row, rect, self.background(row, base, current))

    def draw_row(self, painter, row, rect, color):
        palette = self.viewport().palette()
        pen = palette.color(self.viewport().foregroundRole())
        if row.key == self.current:
            groups = QtGui.QPalette.ColorGroup
            group = groups.Active if self.hasFocus() else groups.Inactive
            color = palette.color(group, QtGui.QPalette.ColorRole.Highlight)
            pen = palette.color(group, QtGui.QPalette.ColorRole.HighlightedText)
        painter.fillRect(rect, color)
        painter.setPen(pen)
        font = self.font()
        font.setItalic(row.happening is not None)
        painter.setFont(font)
        bookmark = None if row.happening else self.bookmarks.get(row.event["event"])
        if bookmark:
            mark = QtGui.QColor(bookmark["color"] or palette.highlight().color())
            left = self.header.sectionViewportPosition(EVENT)
            painter.fillRect(left, rect.top() + 1, 6, rect.height() - 2, mark)
        for column, text in enumerate(self.texts(row)):
            if text and not self.header.isSectionHidden(column):
                self.draw_text(painter, row, column, text, rect)

    def draw_text(self, painter, row, column, text, rect):
        left = self.header.sectionViewportPosition(column)
        width = self.header.sectionSize(column)
        if row.happening and column == FIRST_TEXT:
            width = self.header.length() - self.header.offset() - left
        cell = QtCore.QRect(left + 8, rect.top(), width - 12, rect.height())
        is_number = column in NUMBERS
        side = Qt.AlignmentFlag.AlignRight if is_number else Qt.AlignmentFlag.AlignLeft
        shown = painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, cell.width())
        flags = side | Qt.AlignmentFlag.AlignVCenter | Qt.TextFlag.TextSingleLine
        painter.drawText(cell, flags, shown)

    # ---- What the user does ----

    def row_at(self, point):
        if not self.has_rows():
            return None
        at = self.timeline.position(self.top) + point.y() // self.row_height
        return self.timeline.rows[at] if at < len(self.timeline.rows) else None

    def choose(self, row):
        def work():
            self.current = row.key

        self.change(work)

    def mousePressEvent(self, event):
        row = self.row_at(event.position().toPoint())
        if row:
            self.choose(row)

    def mouseDoubleClickEvent(self, event):
        if self.row_at(event.position().toPoint()):
            self.activated.emit()

    def contextMenuEvent(self, event):
        if self.has_rows():
            self.menu_wanted.emit(event.globalPos())

    def wheelEvent(self, event):
        delta = event.angleDelta()
        if abs(delta.x()) > abs(delta.y()):
            super().wheelEvent(event)
            return
        # One notch of a wheel has 120 units. Others send smaller ones.
        self.wheel += -3 * delta.y()
        count = int(self.wheel / 120)
        if count:
            self.wheel -= 120 * count
            self.change(lambda: self.scroll_rows(count))
        event.accept()

    def key_command(self, event):
        """What a key does here, or nothing."""
        modifiers = event.modifiers() & ~Qt.KeyboardModifier.KeypadModifier
        command = self.commands.get((event.key(), modifiers))
        if command or modifiers != Qt.KeyboardModifier.NoModifier:
            return command
        page = max(self.lines() - 1, 1)
        moves = {
            Qt.Key.Key_Up: lambda: self.move_current(-1),
            Qt.Key.Key_Down: lambda: self.move_current(1),
            Qt.Key.Key_PageUp: lambda: self.move_current(-page),
            Qt.Key.Key_PageDown: lambda: self.move_current(page),
            Qt.Key.Key_Home: lambda: self.go_to_end(False),
            Qt.Key.Key_End: lambda: self.go_to_end(True),
        }
        move = moves.get(event.key())
        return (lambda: self.has_rows() and self.change(move)) if move else None

    def event(self, event):
        # The menus of IDA have the same keys.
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

    def viewportEvent(self, event):
        if event.type() == QtCore.QEvent.Type.ToolTip:
            row = self.row_at(event.pos())
            column = self.header.logicalIndexAt(event.pos().x())
            text = self.tip(row, column) if row and column >= 0 else ""
            QtWidgets.QToolTip.showText(event.globalPos(), text, self)
            return True
        return super().viewportEvent(event)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        area = self.viewport().geometry()
        height = self.header.sizeHint().height()
        self.header.setGeometry(area.left(), area.top() - height, area.width(), height)
        self.update_columns()
        if not self.has_rows():
            return
        # A label below the table can need another line, and then the last row is hidden.
        lines = max(event.oldSize().height() // self.row_height, 1)
        at, top = self.timeline.position(self.current), self.timeline.position(self.top)
        was_shown = top <= at < top + lines
        self.change(lambda: self.reveal(self.lines() - 1) if was_shown else self.settle())

    def focusInEvent(self, event):
        super().focusInEvent(event)
        self.viewport().update()

    def focusOutEvent(self, event):
        super().focusOutEvent(event)
        self.viewport().update()
