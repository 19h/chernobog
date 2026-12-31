"""The window with the recordings that are attached to a database."""

from PySide6 import QtCore, QtWidgets

from .dialogs import CacheDialog, KnownDialog
from .question import ask
from .recording_tabs import MAPPINGS, MappingTab, ModulesTab, PropertiesTab, Recording, ScopeTab
from .texts import number_text
from .widgets import (
    ROLE,
    TraceWindow,
    add_row,
    fit_columns,
    items_of,
    make_button,
    make_row,
    make_table,
)

TITLE = "Execution Traces"
MODES = {"user": "User", "system": "System"}


def status_text(row):
    """What a row of the list says about the state of its recording."""
    text = row["status"].capitalize()
    progress = row["progress"]
    if progress and progress["total"]:
        text += " %d%%" % (100 * progress["done"] // progress["total"])
    if row["file"] != "present" and row["status"] != "failed":
        text += ", file %s" % row["file"]
    return text


class TraceManager(TraceWindow):
    """The list of recordings, with everything about the selected one below it.

    `windows` opens other ones: it has `open_timeline` and `compare`.
    """

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        # The recording that is selected, and its number.
        self.selected = None
        self.recording = None
        # Recordings that have an item in the table.
        self.listed = []
        # Tabs that show the selected one, and tabs that still show another one.
        self.shown = set()
        self.others = set()

    def build(self):
        self.table = make_table(
            ["Recording", "Mode", "Architecture", "Instructions", "Status", "Program"]
        )
        self.table.itemSelectionChanged.connect(self.select)
        self.table.itemDoubleClicked.connect(lambda *_arguments: self.activate())
        self.is_temporary = QtWidgets.QCheckBox("Only for this session")
        self.is_temporary.setToolTip("Do not remember new recordings for this database")
        self.activate_button = make_button(
            "Activate", self.activate, "Use this recording wherever one is shown"
        )
        self.timeline_button = make_button(
            "Timeline", self.open_timeline, "Show what ran in its order"
        )
        self.compare_button = make_button(
            "Compare", self.open_comparison, "Show what differs between recordings"
        )
        self.reload_button = make_button("Reload", self.reload, "Read the file again")
        self.cancel_button = make_button("Cancel", self.cancel, "Stop loading")
        self.detach_button = make_button(
            "Detach", self.detach, "Remove it from this database; the file stays"
        )
        buttons = make_row(
            make_button("Import…", self.choose_files, "Open recordings or older traces"),
            make_button("Attach…", self.choose_known, "Recordings that you have used before"),
            self.is_temporary,
            None,
            self.timeline_button,
            self.compare_button,
            self.activate_button,
            self.reload_button,
            self.cancel_button,
            self.detach_button,
            make_button("Cache…", self.show_cache),
        )
        self.properties = PropertiesTab(self)
        self.mapping = MappingTab(self)
        self.scope = ScopeTab(self)
        self.modules = ModulesTab(self)
        self.tabs = QtWidgets.QTabWidget()
        self.tabs.addTab(self.properties, "Properties")
        self.tabs.addTab(self.mapping, "Mapping")
        self.tabs.addTab(self.scope, "Scope")
        self.tabs.addTab(self.modules, "Modules")
        self.tabs.currentChanged.connect(lambda _index: self.show_tab())
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.tabs)
        split.setSizes([220, 460])
        layout = QtWidgets.QVBoxLayout(self.parent)
        layout.addLayout(buttons)
        layout.addWidget(split, 1)
        layout.addWidget(self.message)
        self.hub.progressed.connect(self.show_rows)

    def OnClose(self, form):
        self.hub.progressed.disconnect(self.show_rows)
        super().OnClose(form)

    def refresh(self):
        if self.hub.problem:
            self.message.setText("This list will be forgotten: %s." % self.hub.problem)
        self.show_rows()
        self.show_selected()

    def change(self, question, **options):
        """Changes the selected recording and shows the result."""
        if self.selected is None:
            return
        self.message.setText("")
        self.attempt(lambda: ask(question, self.selected, **options))
        self.hub.refresh()

    # ---- The list ----

    def show_rows(self):
        rows = self.hub.rows
        numbers = [row["recording"] for row in rows]
        is_other = numbers != self.listed
        self.listed = numbers
        self.table.blockSignals(True)
        if is_other:
            self.table.clear()
            for number in numbers:
                add_row(self.table, [""] * self.table.columnCount(), number, (3,))
        if self.selected not in numbers:
            self.selected = self.hub.active()
        for item, row in zip(items_of(self.table), rows):
            self.fill_item(item, row)
            if row["recording"] == self.selected:
                self.table.setCurrentItem(item)
        if is_other:
            fit_columns(self.table)
        self.table.blockSignals(False)

    def fill_item(self, item, row):
        texts = (
            ("● " if row["active"] else "    ") + row["name"],
            MODES.get(row["mode"], ""),
            row["architecture"] or "",
            number_text(row["instructions"]),
            status_text(row),
            MAPPINGS[row["mapping"]],
        )
        for column, text in enumerate(texts):
            item.setText(column, text)
        item.setToolTip(0, row["path"])
        item.setToolTip(4, row["failure"] or "")
        font = item.font(0)
        font.setBold(row["active"])
        item.setFont(0, font)

    def select(self):
        item = self.table.currentItem()
        number = item.data(0, ROLE) if item else None
        if number != self.selected:
            self.selected = number
            self.message.setText("")
            self.show_selected()

    def show_selected(self):
        if self.is_asking:
            self.is_late = True
            return
        before = self.recording.number if self.recording else None
        row = self.hub.find(self.selected)
        self.recording = self.attempt(lambda: Recording(self.selected)) if row else None
        self.shown = set()
        if (self.recording.number if self.recording else None) != before:
            self.others = {self.tabs.widget(index) for index in range(self.tabs.count())}
        self.show_tab()
        is_loading = bool(row and row["status"] == "loading")
        self.activate_button.setEnabled(bool(row) and not row["active"])
        is_usable = self.hub.is_usable(self.selected)
        self.timeline_button.setEnabled(is_usable)
        self.compare_button.setEnabled(is_usable)
        self.reload_button.setEnabled(bool(row) and not is_loading)
        self.cancel_button.setEnabled(is_loading)
        self.detach_button.setEnabled(bool(row))

    def show_tab(self):
        """Fills a tab when it is looked at."""
        tab = self.tabs.currentWidget()
        if tab in self.shown:
            return
        if self.is_asking:
            self.is_late = True
            return
        self.shown.add(tab)
        self.attempt(lambda: tab.show_recording(self.recording, tab in self.others))
        self.others.discard(tab)

    # ---- What the user does ----

    def import_files(self, paths, is_temporary=False):
        self.message.setText("")
        for path in paths:
            answer = self.attempt(lambda: ask("import", path, temporary=is_temporary))
            if answer:
                self.selected = answer["recording"]
        self.hub.refresh()

    def choose_files(self):
        paths, _ = QtWidgets.QFileDialog.getOpenFileNames(
            self.parent,
            "Import recordings",
            "",
            "Recordings (*.rxt);;Older traces (*.txt *.log *.trace *.bin);;All files (*)",
        )
        self.import_files(paths, self.is_temporary.isChecked())

    def choose_known(self):
        dialog = self.attempt(lambda: KnownDialog(self.parent))
        if dialog and dialog.exec():
            self.import_files(dialog.paths(), self.is_temporary.isChecked())

    def show_cache(self):
        CacheDialog(self.parent).exec()

    def activate(self):
        self.change("select")

    def open_timeline(self):
        self.windows.open_timeline(self.selected)

    def open_comparison(self):
        self.windows.compare(self.selected)

    def cancel(self):
        self.change("cancel")

    def detach(self):
        self.change("detach")

    def reload(self):
        row = self.hub.find(self.selected)
        if row:
            self.import_files([row["path"]], row["temporary"])
