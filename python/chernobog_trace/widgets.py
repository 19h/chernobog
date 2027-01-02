"""What the windows about recordings have in common. Only the graphical IDA has them."""

import ida_idp
import ida_kernwin
from PySide6 import QtCore, QtWidgets

from . import follower
from .question import TraceError, ask
from .texts import sentence

ROLE = QtCore.Qt.ItemDataRole.UserRole
CHECKED = QtCore.Qt.CheckState.Checked
UNCHECKED = QtCore.Qt.CheckState.Unchecked
# States of a recording that can answer questions.
USABLE = ("ready", "partial")

# ---- Making widgets ----


def make_table(columns, is_multiple=False):
    table = QtWidgets.QTreeWidget()
    table.setHeaderLabels(columns)
    table.setRootIsDecorated(False)
    table.setUniformRowHeights(True)
    # Themes of IDA do not always have a readable color for every second row.
    table.setAlternatingRowColors(False)
    modes = QtWidgets.QAbstractItemView.SelectionMode
    table.setSelectionMode(modes.ExtendedSelection if is_multiple else modes.SingleSelection)
    return table


def add_row(table, texts, data=None, numbers=(), parent=None):
    """`numbers` are the columns that are aligned as numbers. `parent` is a row above it."""
    item = QtWidgets.QTreeWidgetItem([str(text) for text in texts])
    item.setData(0, ROLE, data)
    for column in numbers:
        item.setTextAlignment(
            column,
            QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter,
        )
    if parent:
        parent.addChild(item)
    else:
        table.addTopLevelItem(item)
    return item


def items_of(table):
    return [table.topLevelItem(index) for index in range(table.topLevelItemCount())]


def fit_columns(table, widest=420):
    for column in range(table.columnCount()):
        table.resizeColumnToContents(column)
        table.setColumnWidth(column, min(table.columnWidth(column) + 12, widest))


def make_button(text, callback, tip=""):
    button = QtWidgets.QPushButton(text)
    # A click has an argument that nobody wants.
    button.clicked.connect(lambda _checked=False: callback())
    button.setToolTip(tip)
    return button


def make_choice(entries, tip, callback):
    """A list of values with their titles."""
    box = QtWidgets.QComboBox()
    for value, title in entries:
        box.addItem(title, value)
    box.setToolTip(tip)
    box.activated.connect(lambda _index: callback())
    return box


def make_label(text=""):
    label = QtWidgets.QLabel(text)
    label.setWordWrap(True)
    label.setTextInteractionFlags(QtCore.Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


def make_row(*widgets):
    """Widgets beside each other. Nothing stands for free space."""
    row = QtWidgets.QHBoxLayout()
    for widget in widgets:
        if widget is None:
            row.addStretch(1)
        else:
            row.addWidget(widget)
    return row


def make_pair(text, callback, tips):
    """Buttons for the previous and the next one of something, with its name between them."""
    widget = QtWidgets.QWidget()
    row = QtWidgets.QHBoxLayout(widget)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(2)
    buttons = []
    for arrow, is_forward, tip in zip(
        (QtCore.Qt.ArrowType.LeftArrow, QtCore.Qt.ArrowType.RightArrow), (False, True), tips
    ):
        button = QtWidgets.QToolButton()
        button.setArrowType(arrow)
        button.setToolTip(tip)
        button.setAccessibleName(tip)
        button.clicked.connect(lambda _checked=False, is_forward=is_forward: callback(is_forward))
        buttons.append(button)
    row.addWidget(buttons[0])
    row.addWidget(QtWidgets.QLabel(text))
    row.addWidget(buttons[1])
    return widget


def add_action(menu, text, callback, key="", is_enabled=True):
    """Adds an entry to a menu. Its key is only shown, because a table looks for it itself."""
    action = menu.addAction("%s\t%s" % (text, key) if key else text)
    action.triggered.connect(lambda _checked=False: callback())
    action.setEnabled(is_enabled)
    return action


def show_menu(menu, point):
    """Shows a menu once. Its parent would keep it, and whatever its entries refer to."""
    menu.exec(point)
    menu.deleteLater()


def copy_text(text):
    QtWidgets.QApplication.clipboard().setText(text)


# ---- Windows ----


class DatabaseHooks(ida_idp.IDB_Hooks):
    """Tells when the database was changed in a way that windows show: code, names and types."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def byte_patched(self, _address, _old_value):
        self.callback()

    def renamed(self, *_arguments):
        self.callback()

    def ti_changed(self, *_arguments):
        self.callback()


class Hub(QtCore.QObject):
    """Watches the recordings of a database for all windows that show them."""

    # Something else than the progress of what goes on.
    changed = QtCore.Signal()
    progressed = QtCore.Signal()
    # Another event is the one that all windows show.
    event_chosen = QtCore.Signal()
    # Whether windows follow the cursor in code, and why they could not, or an empty text.
    following_changed = QtCore.Signal(bool)
    cursor_missed = QtCore.Signal(str)

    def __init__(self):
        super().__init__()
        # From the last answer to "list".
        self.rows = []
        self.problem = None
        self.revision = None
        self.selection = None
        # The recording and the number of the event that all windows show, or nothing.
        self.shown_event = None
        # The type of the window with code whose cursor has chosen it, or nothing. That one
        # stays where it is.
        self.cursor = None
        self.follows_cursor = follower.read_choice()
        # Whether the timeline is open, which also shows the code of this event.
        self.has_timeline = False
        self.widgets = []
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.poll)
        # Much can change at once.
        self.pause = QtCore.QTimer(self)
        self.pause.setSingleShot(True)
        self.pause.setInterval(300)
        self.pause.timeout.connect(self.changed.emit)
        # How often the database was changed in a way that windows show.
        self.edits = 0
        self.hooks = DatabaseHooks(self.count_edit)

    def count_edit(self):
        self.edits += 1
        self.pause.start()

    def watch(self, widget):
        """Looks for changes as long as somebody can see one of these."""
        if not self.widgets:
            self.hooks.hook()
            self.timer.start(200)
        self.widgets.append(widget)

    def forget(self, widget):
        self.widgets.remove(widget)
        if not self.widgets:
            self.timer.stop()
            self.pause.stop()
            self.hooks.unhook()

    def poll(self):
        if any(widget.isVisible() for widget in self.widgets):
            self.refresh()

    def refresh(self):
        try:
            answer = ask("list")
        except TraceError:
            self.timer.setInterval(2000)
            return
        rows, revision = answer["rows"], answer["revision"]
        is_loading = any(row["status"] == "loading" for row in rows)
        self.timer.setInterval(200 if is_loading else 1500)
        has_progress = rows != self.rows
        has_changed = revision != self.revision
        before = self.active()
        self.rows, self.revision, self.problem = rows, revision, answer["problem"]
        self.selection = answer["selection"]
        active = self.active()
        # The timeline can stay at another recording than the active one, and then decides.
        if active not in (None, before) and self.shown_event and not self.has_timeline:
            self.choose_event(active, 0)
        if has_changed:
            self.changed.emit()
        elif has_progress:
            self.progressed.emit()

    def choose_event(self, number, event, cursor=None):
        """Makes an event of a recording the one that all windows show.

        `cursor` is the type of a window with code if its cursor is where this event is.
        """
        if self.shown_event != (number, event):
            self.shown_event, self.cursor = (number, event), cursor
            self.event_chosen.emit()

    def switch_following(self, is_wanted):
        """Switches for all windows whether they follow the cursor in code."""
        if is_wanted != self.follows_cursor:
            self.follows_cursor = is_wanted
            follower.store_choice(is_wanted)
            self.following_changed.emit(is_wanted)
            self.cursor_missed.emit("")

    def current_event(self):
        """The recording and the event that windows show now, or nothing.

        It is the first event of the active recording when nobody has chosen one.
        """
        if self.shown_event and self.is_usable(self.shown_event[0]):
            return self.shown_event
        active = self.active()
        return (active, 0) if self.is_usable(active) else None

    def is_usable(self, number):
        row = self.find(number)
        return row is not None and row["status"] in USABLE

    def find(self, number):
        return next((row for row in self.rows if row["recording"] == number), None)

    def active(self):
        return next((row["recording"] for row in self.rows if row["active"]), None)


class TraceWindow(ida_kernwin.PluginForm):
    """A window of IDA that asks questions about recordings.

    It has `build`, which makes the widgets with `message` among them, and `refresh`,
    which shows what the hub knows and everything else again.
    """

    # Whether there is nothing to show without a recording.
    needs_recording = True

    def __init__(self, hub):
        super().__init__()
        self.hub = hub
        self.is_closed = False
        self.is_asking = False
        # Whether something was changed while a question was asked.
        self.is_late = False
        self.parent = None

    def open_near_code(self, title, others, is_below=True):
        """Shows the window below or beside the disassembly, or with another open window.

        What leads to code must not cover it. `others` are titles of windows that can have
        the same place.
        """
        if self.parent is not None:
            ida_kernwin.activate_widget(self.GetWidget(), True)
            return
        # Otherwise IDA makes a tab of it, whatever else is wanted.
        self.Show(title, options=self.WOPN_CREATE_ONLY)
        place = self.WOPN_DP_TAB
        neighbor = next((other for other in others if ida_kernwin.find_widget(other)), None)
        if neighbor is None:
            codes = (ida_kernwin.find_widget("IDA View-%s" % letter) for letter in "ABCDEFGH")
            code = next((widget for widget in codes if widget is not None), None)
            place = self.WOPN_DP_BOTTOM if is_below else self.WOPN_DP_RIGHT
            neighbor = ida_kernwin.get_widget_title(code) if code is not None else None
        ida_kernwin.display_widget(
            self.GetWidget(), self.WOPN_PERSIST | self.WOPN_RESTORE | place, neighbor
        )

    def make_follow_box(self):
        """Switches whether windows follow the cursor. All windows have the same choice."""
        box = QtWidgets.QCheckBox("Follow the cursor")
        box.setToolTip("Show what the cursor in the disassembly or the pseudocode is on")
        box.setChecked(self.hub.follows_cursor)
        box.clicked.connect(self.hub.switch_following)
        self.hub.following_changed.connect(box.setChecked)
        return box

    def follow_cursor(self, spot, row):
        """Shows what the cursor is on instead of something else of this kind.

        `spot` is a `Spot` of the actions, and `row` the event to which all windows go then, or
        nothing when the code did not run.
        """

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.message = make_label()
        # Why the window does not show what the cursor is on.
        self.missed = make_label()
        self.hub.cursor_missed.connect(self.missed.setText)
        self.build()
        self.hub.watch(self.parent)
        self.hub.refresh()
        self.hub.changed.connect(self.on_change)
        self.refresh()

    def OnClose(self, _form):
        self.is_closed = True
        self.hub.changed.disconnect(self.on_change)
        self.hub.forget(self.parent)

    def on_change(self):
        if self.is_asking:
            self.is_late = True
        elif not self.is_closed:
            self.refresh()

    def attempt(self, work):
        """The result of `work`, or nothing after showing why there is none."""
        # While a question takes long, IDA still calls timers.
        if self.is_asking:
            return None
        self.is_asking = True
        try:
            return work()
        except TraceError as error:
            self.message.setText(sentence(str(error)))
            return None
        finally:
            self.is_asking = False
            if self.is_late:
                self.is_late = False
                QtCore.QTimer.singleShot(0, self.on_change)

    def attempt_inside(self, work):
        """Like `attempt`, but also for work that is a part of something that is attempted."""
        if not self.is_asking:
            self.attempt(work)
            return
        try:
            work()
        except TraceError as error:
            self.message.setText(sentence(str(error)))
