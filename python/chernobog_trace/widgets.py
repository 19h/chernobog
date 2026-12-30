"""What the windows about recordings have in common. Only the graphical IDA has them."""

import ida_idp
import ida_kernwin
from PySide6 import QtCore, QtWidgets

from .question import TraceError, ask
from .texts import sentence

ROLE = QtCore.Qt.ItemDataRole.UserRole
CHECKED = QtCore.Qt.CheckState.Checked
UNCHECKED = QtCore.Qt.CheckState.Unchecked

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


def add_row(table, texts, data=None, numbers=()):
    """`numbers` are the columns that are aligned as numbers."""
    item = QtWidgets.QTreeWidgetItem([str(text) for text in texts])
    item.setData(0, ROLE, data)
    for column in numbers:
        item.setTextAlignment(
            column,
            QtCore.Qt.AlignmentFlag.AlignRight | QtCore.Qt.AlignmentFlag.AlignVCenter,
        )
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


# ---- Windows ----


class DatabaseHooks(ida_idp.IDB_Hooks):
    """Tells when the code of the database was changed."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def byte_patched(self, _address, _old_value):
        self.callback()


class Hub(QtCore.QObject):
    """Watches the recordings of a database for all windows that show them."""

    # Something else than the progress of what goes on.
    changed = QtCore.Signal()
    progressed = QtCore.Signal()

    def __init__(self):
        super().__init__()
        # From the last answer to "list".
        self.rows = []
        self.problem = None
        self.revision = None
        self.selection = None
        # The recording and the number of the event that the timeline shows, or nothing.
        self.shown_event = None
        self.widgets = []
        self.timer = QtCore.QTimer(self)
        self.timer.timeout.connect(self.poll)
        # Many bytes can be patched at once.
        self.pause = QtCore.QTimer(self)
        self.pause.setSingleShot(True)
        self.pause.setInterval(300)
        self.pause.timeout.connect(self.changed.emit)
        self.hooks = DatabaseHooks(self.pause.start)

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
        self.rows, self.revision, self.problem = rows, revision, answer["problem"]
        self.selection = answer["selection"]
        if has_changed:
            self.changed.emit()
        elif has_progress:
            self.progressed.emit()

    def find(self, number):
        return next((row for row in self.rows if row["recording"] == number), None)

    def active(self):
        return next((row["recording"] for row in self.rows if row["active"]), None)


class TraceWindow(ida_kernwin.PluginForm):
    """A window of IDA that asks questions about recordings.

    It has `build`, which makes the widgets with `message` among them, and `refresh`,
    which shows what the hub knows and everything else again.
    """

    def __init__(self, hub):
        super().__init__()
        self.hub = hub
        self.is_closed = False
        self.is_asking = False
        # Whether something was changed while a question was asked.
        self.is_late = False
        self.parent = None

    def open_below_code(self, title, other=None):
        """Shows the window below the disassembly, or in the place of another open window.

        What leads to code must not cover it.
        """
        if self.parent is not None:
            ida_kernwin.activate_widget(self.GetWidget(), True)
            return
        # Otherwise IDA makes a tab of it, whatever else is wanted.
        self.Show(title, options=self.WOPN_CREATE_ONLY)
        place, neighbor = self.WOPN_DP_TAB, other
        if other is None or ida_kernwin.find_widget(other) is None:
            codes = (ida_kernwin.find_widget("IDA View-%s" % letter) for letter in "ABCDEFGH")
            code = next((widget for widget in codes if widget is not None), None)
            place = self.WOPN_DP_BOTTOM
            neighbor = ida_kernwin.get_widget_title(code) if code is not None else None
        ida_kernwin.display_widget(
            self.GetWidget(), self.WOPN_PERSIST | self.WOPN_RESTORE | place, neighbor
        )

    def OnCreate(self, form):
        self.parent = self.FormToPyQtWidget(form)
        self.message = make_label()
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
