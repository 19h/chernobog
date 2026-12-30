"""IDA companion: the execution recordings that are attached to a database.

The C++ plugin reads recordings and answers questions about them with JSON. This
module shows the answers. It changes neither the database nor a recording.
"""

import json
import weakref

import ida_expr
import ida_idaapi
import ida_kernwin

ACTION = "chernobog:traces"
MENU = "ChernobogMenu"
TITLE = "Execution Traces"

MAPPINGS = {
    None: "",
    "verified": "Verified",
    "manual": "Chosen by you",
    "ambiguous": "Ambiguous",
    "unmapped": "Not found",
    "stale": "Outdated",
}
MODES = {"user": "User", "system": "System"}
END_REASONS = {
    "completed": "completed",
    "end-address": "reached the end address",
    "instruction-limit": "reached the limit of instructions",
    "size-limit": "reached the limit of the file size",
    "window-limit": "reached the limit of windows",
    "cancelled": "was cancelled",
    "guest-exit": "ran until the program ended",
    "failed": "failed",
    "never-triggered": "never reached the start address",
    "unsupported": "met something that cannot be recorded",
    "unknown": "ended for an unknown reason",
    None: "was interrupted",
}


class TraceError(RuntimeError):
    """Why the plugin did not answer; `code` is one of those in the documentation."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def ask(name, /, *arguments, **options):
    """The answer of chernobog_trace_NAME, with its options as keywords."""
    # IDC does not know all escapes of JSON, but takes other characters as they are.
    texts = [json.dumps(argument, ensure_ascii=False) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    value = ida_expr.idc_value_t()
    expression = "chernobog_trace_%s(%s)" % (name, ", ".join(texts))
    error = ida_expr.eval_idc_expr(value, ida_idaapi.BADADDR, expression)
    if error or value.vtype != ida_expr.VT_STR:
        raise TraceError("missing", "the Chernobog plugin is not loaded in this database")
    answer = json.loads(value.c_str())
    if "error" in answer:
        raise TraceError(answer["error"]["code"], answer["error"]["message"])
    return answer


# ---- Texts ----


def size_text(size):
    for unit in ("bytes", "KiB", "MiB"):
        if size < 1024:
            return "%d %s" % (size, unit) if unit == "bytes" else "%.1f %s" % (size, unit)
        size /= 1024
    return "%.1f GiB" % size


def number_text(number):
    return "" if number is None else f"{number:,}"


def status_text(row):
    """What a row of the list says about the state of its recording."""
    text = row["status"].capitalize()
    progress = row["progress"]
    if progress and progress["total"]:
        text += " %d%%" % (100 * progress["done"] // progress["total"])
    if row["file"] != "present" and row["status"] != "failed":
        text += ", file %s" % row["file"]
    return text


def context_name(mode, context):
    if context is None:
        return "Unknown"
    return "%s %d" % ("CPU" if mode == "system" else "Thread", context)


def space_name(row):
    """An address space of a machine is not a process of its operating system."""
    if row["space"] is None:
        return "Whole recording"
    if row["process"] is not None:
        return "Process %d" % row["process"]
    return "Address space %d" % row["space"]


def completeness_rows(details):
    """Whether the recording has everything, and why not."""
    if details["complete"]:
        rows = [("Complete", "Yes")]
    elif not details["closed"]:
        rows = [("Complete", "No: the recorder was interrupted, and this is what it had stored")]
    else:
        rows = [("Complete", "No")]
    omitted = details["omitted"]
    rows.append(("Omitted instructions", "Unknown" if omitted is None else number_text(omitted)))
    for omission in details["omissions"]:
        text = "%s, the first at %s" % (
            number_text(omission["count"]),
            number_text(omission["first"]),
        )
        rows.append(("Not understood: %s" % omission["what"], text))
    for lane in details["lanes"]:
        text = "%s; %s instructions" % (
            END_REASONS.get(lane["end"], lane["end"]),
            number_text(lane["instructions"]),
        )
        if lane["omitted"]:
            text += ", %s omitted" % number_text(lane["omitted"])
        if lane["detail"]:
            text += " (%s)" % lane["detail"]
        rows.append((lane["name"].capitalize(), text))
    return rows


def property_rows(status):
    """Names and values of everything that is known about a recording."""
    rows = [("File", status["path"])]
    if status["file"] != "present":
        rows.append(("State of the file", status["file"].capitalize()))
    if status["failure"]:
        rows.append(("Failure", status["failure"]))
    rows += [("Warning", warning) for warning in status["warnings"]]
    if status["temporary"]:
        rows.append(("Remembered", "Only in this session"))
    details = status["details"]
    if details:
        rows += [
            ("Architecture", details["architecture"]),
            ("Instructions", number_text(details["instructions"])),
            ("Profile", details["profile"].capitalize()),
            ("Recorded", ", ".join(details["available"])),
            ("Not recorded", ", ".join(details["unavailable"])),
            ("Format", details["format"]),
        ]
        rows += [(name.capitalize(), text) for name, text in details["properties"].items()]
        rows += completeness_rows(details)
    if status["key"]:
        rows.append(("Contents", status["key"]))
    return rows


def join_windows(rows):
    """One row for each window, which can have a part in every process."""
    windows = {}
    for row in rows:
        window = windows.setdefault(row["window"], dict(row, lanes=0))
        window["lanes"] += 1
        if window["lanes"] > 1:
            window["instructions"] += row["instructions"]
            window["first"] = min(window["first"], row["first"])
            window["last"] = max(window["last"], row["last"])
    return [windows[number] for number in sorted(windows, key=lambda n: (n is None, n))]


class Recording:
    """An attached recording. Each question about it is asked only when needed."""

    def __init__(self, number):
        self.number = number
        self.status = ask("status", number)
        self.answers = {}

    def rows(self, question, member="rows"):
        """The rows of an answer, or the reason why there are none as text."""
        if question not in self.answers:
            try:
                self.answers[question] = ask(question, self.number)
            except TraceError as error:
                self.answers[question] = str(error)
        answer = self.answers[question]
        return answer if isinstance(answer, str) else answer[member]


if ida_kernwin.is_idaq():
    from PySide6 import QtCore, QtWidgets

    ROLE = QtCore.Qt.ItemDataRole.UserRole
    CHECKED = QtCore.Qt.CheckState.Checked
    UNCHECKED = QtCore.Qt.CheckState.Unchecked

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
        row = QtWidgets.QHBoxLayout()
        for widget in widgets:
            if widget is None:
                row.addStretch(1)
            else:
                row.addWidget(widget)
        return row

    class PropertiesTab(QtWidgets.QWidget):
        """Name, tags and notes, and everything that the recording tells."""

        def __init__(self, owner):
            super().__init__()
            self.owner = owner
            self.labels = None
            self.name = QtWidgets.QLineEdit()
            self.tags = QtWidgets.QLineEdit()
            self.tags.setPlaceholderText("Separated by commas")
            self.notes = QtWidgets.QPlainTextEdit()
            self.save = make_button("Save", self.apply)
            for edit in (self.name, self.tags, self.notes):
                edit.textChanged.connect(self.update_button)
            form = QtWidgets.QFormLayout()
            form.addRow("Name", self.name)
            form.addRow("Tags", self.tags)
            form.addRow("Notes", self.notes)
            left = QtWidgets.QWidget()
            column = QtWidgets.QVBoxLayout(left)
            column.setContentsMargins(0, 0, 0, 0)
            column.addLayout(form)
            column.addLayout(make_row(None, self.save))
            self.table = make_table(["Property", "Value"])
            split = QtWidgets.QSplitter()
            split.addWidget(left)
            split.addWidget(self.table)
            split.setSizes([320, 680])
            QtWidgets.QVBoxLayout(self).addWidget(split)

        def edited(self):
            tags = [tag.strip() for tag in self.tags.text().split(",")]
            return {
                "name": self.name.text().strip(),
                "tags": [tag for tag in tags if tag],
                "notes": self.notes.toPlainText(),
            }

        def update_button(self):
            self.save.setEnabled(self.labels is not None and self.edited() != self.labels)

        def show_recording(self, recording, is_other):
            status = recording.status if recording else None
            labels = status["labels"] if status and status["details"] else None
            # Do not take away what somebody is typing.
            if is_other or self.labels is None or self.edited() == self.labels:
                shown = labels or {"name": "", "tags": [], "notes": ""}
                self.labels = None
                self.name.setText(shown["name"])
                self.tags.setText(", ".join(shown["tags"]))
                self.notes.setPlainText(shown["notes"])
            self.labels = labels
            for edit in (self.name, self.tags, self.notes):
                edit.setEnabled(labels is not None)
            self.update_button()
            self.table.clear()
            for name, value in property_rows(status) if status else ():
                item = add_row(self.table, (name, value))
                item.setToolTip(1, value)
            self.table.resizeColumnToContents(0)

        def apply(self):
            self.owner.change("describe", **self.edited())

    class MappingTab(QtWidgets.QWidget):
        """Where the program of the database is in the recording."""

        def __init__(self, owner):
            super().__init__()
            self.owner = owner
            self.state = make_label()
            self.database = make_label()
            self.spaces = make_table(["Ran in", "Instructions", "Modules", "Translation tables"])
            self.spaces.itemChanged.connect(self.update_buttons)
            self.modules = QtWidgets.QComboBox()
            self.modules.activated.connect(self.update_buttons)
            self.address = QtWidgets.QLineEdit()
            self.address.setPlaceholderText("Address of the first byte, such as 0x400000")
            self.address.textChanged.connect(self.update_buttons)
            self.use_spaces = make_button("Use checked", self.choose_spaces)
            self.use_all = make_button("Use all", lambda: self.choose(all_spaces=True))
            self.use_module = make_button(
                "Use module", lambda: self.choose(modules=[self.modules.currentData()])
            )
            self.use_address = make_button(
                "Use address", lambda: self.choose(base=self.address.text().strip())
            )
            self.automatic = make_button(
                "Find it automatically", lambda: self.choose(automatic=True)
            )
            form = QtWidgets.QFormLayout()
            row = make_row(self.modules, self.use_module)
            row.setStretch(0, 1)
            form.addRow("The program is", row)
            row = make_row(self.address, self.use_address)
            row.setStretch(0, 1)
            form.addRow("The program is at", row)
            layout = QtWidgets.QVBoxLayout(self)
            layout.addWidget(self.state)
            layout.addWidget(self.database)
            layout.addWidget(self.spaces, 1)
            layout.addLayout(make_row(self.use_spaces, self.use_all, None, self.automatic))
            layout.addLayout(form)

        def show_recording(self, recording, _is_other):
            program = recording.status["program"] if recording else None
            state = program["state"] if program else None
            self.setEnabled(program is not None and state != "stale")
            self.spaces.blockSignals(True)
            self.spaces.clear()
            self.modules.clear()
            self.state.setText("")
            self.database.setText("")
            if program:
                self.show_program(recording, program)
            fit_columns(self.spaces)
            self.spaces.blockSignals(False)
            self.has_choice = bool(recording and recording.status["choice"])
            self.update_buttons()

        def show_program(self, recording, program):
            found = {
                "digest": "it has the digest of the input file",
                "identity": "it has the identity that the linker gave to the input file",
                "name": "only its name is that of the input file",
            }.get(program["match"], "")
            text = "<b>%s</b>" % MAPPINGS[program["state"]]
            reason = program["problem"] or found
            self.state.setText("%s: %s" % (text, reason) if reason else text)
            database = program["database"]
            self.database.setText(
                "Database: %s at %s, %s bytes"
                % (database["name"], database["base"], database["size"])
            )
            for row in program["spaces"]:
                modules = ", ".join(str(number) for number in row["modules"])
                item = add_row(
                    self.spaces,
                    (space_name(row), number_text(row["instructions"]), modules, row["root"] or ""),
                    row["space"],
                    numbers=(1,),
                )
                if row["space"] is not None:
                    item.setCheckState(0, CHECKED if row["selected"] else UNCHECKED)
            rows = recording.rows("modules")
            if isinstance(rows, str):
                self.modules.addItem(rows, None)
            else:
                for row in rows:
                    text = "%d: %s at %s" % (row["module"], row["path"], row["base"])
                    self.modules.addItem(text, row["module"])
                chosen = self.modules.findData(program["modules"][0] if program["modules"] else 0)
                self.modules.setCurrentIndex(max(chosen, 0))

        def checked(self):
            return [
                item.data(0, ROLE)
                for item in items_of(self.spaces)
                if item.checkState(0) == CHECKED
            ]

        def update_buttons(self, *_arguments):
            self.use_spaces.setEnabled(bool(self.checked()))
            self.use_all.setEnabled(self.spaces.topLevelItemCount() > 1)
            self.use_module.setEnabled(self.modules.currentData() is not None)
            self.use_address.setEnabled(bool(self.address.text().strip()))
            self.automatic.setEnabled(self.has_choice)

        def choose_spaces(self):
            self.choose(spaces=self.checked())

        def choose(self, **choice):
            self.owner.change("select", keep_active=True, **choice)

    class ScopeTab(QtWidgets.QWidget):
        """Limits everything that is shown to a part of the recording."""

        def __init__(self, owner):
            super().__init__()
            self.owner = owner
            self.state = make_label()
            self.windows = make_table(["Window", "Instructions", "First event", "Last event"])
            self.contexts = make_table(
                ["Process", "Thread or CPU", "Instructions", "First event", "Last event", "End"]
            )
            self.first = QtWidgets.QLineEdit()
            self.end = QtWidgets.QLineEdit()
            for edit, text in ((self.first, "The first one"), (self.end, "After the last one")):
                edit.setPlaceholderText(text)
            split = QtWidgets.QSplitter()
            split.addWidget(self.windows)
            split.addWidget(self.contexts)
            split.setSizes([380, 620])
            layout = QtWidgets.QVBoxLayout(self)
            layout.addWidget(self.state)
            layout.addWidget(split, 1)
            layout.addLayout(
                make_row(
                    QtWidgets.QLabel("Events from"),
                    self.first,
                    QtWidgets.QLabel("to"),
                    self.end,
                    None,
                    make_button("Use", self.apply, "Show only the selected part"),
                    make_button("Use the whole recording", self.clear),
                )
            )

        def show_recording(self, recording, _is_other):
            loaded = bool(recording and recording.status["details"])
            self.setEnabled(loaded)
            self.windows.clear()
            self.contexts.clear()
            scope = recording.status["scope"] if loaded else {}
            self.state.setText(
                "Only a part of the recording is used." if scope else "The whole recording is used."
            )
            begin, _, end = scope.get("events", ":").partition(":")
            self.first.setText(begin)
            self.end.setText(end)
            if not loaded:
                return
            self.windows.setCurrentItem(add_row(self.windows, ("All", "", "", "")))
            rows = recording.rows("windows")
            for row in [] if isinstance(rows, str) else join_windows(rows):
                if row["window"] is None:
                    continue
                numbers = [number_text(row[name]) for name in ("instructions", "first", "last")]
                item = add_row(
                    self.windows, [row["window"], *numbers], row["window"], numbers=(1, 2, 3)
                )
                if row["window"] == scope.get("window"):
                    self.windows.setCurrentItem(item)
            mode = recording.status["details"]["mode"]
            self.contexts.setCurrentItem(add_row(self.contexts, ("All", "All", "", "", "", ""), {}))
            rows = recording.rows("contexts")
            wanted = {name: scope[name] for name in ("lane", "context") if name in scope}
            for row in [] if isinstance(rows, str) else rows:
                data = {name: row[name] for name in ("lane", "context") if row[name] is not None}
                numbers = [number_text(row[name]) for name in ("instructions", "first", "last")]
                end = row["end"] or ""
                if row["status"] is not None:
                    end += " %d" % row["status"]
                item = add_row(
                    self.contexts,
                    [row["name"].capitalize(), context_name(mode, row["context"]), *numbers, end],
                    data,
                    numbers=(2, 3, 4),
                )
                if wanted and data == wanted:
                    self.contexts.setCurrentItem(item)
            fit_columns(self.windows)
            fit_columns(self.contexts)

        def apply(self):
            scope = {}
            window, context = self.windows.currentItem(), self.contexts.currentItem()
            if window and window.data(0, ROLE) is not None:
                scope["window"] = window.data(0, ROLE)
            if context:
                scope.update(context.data(0, ROLE))
            first, end = self.first.text().strip(), self.end.text().strip()
            if first or end:
                scope["events"] = "%s:%s" % (first, end)
            if scope:
                self.owner.change("select", keep_active=True, **scope)
            else:
                self.clear()

        def clear(self):
            self.owner.change("select", keep_active=True, everything=True)

    class ModulesTab(QtWidgets.QWidget):
        """What was loaded, and where."""

        def __init__(self, _owner):
            super().__init__()
            self.state = make_label()
            self.table = make_table(
                ["Module", "File", "Address", "Size", "Process", "First event", "Last event"]
            )
            layout = QtWidgets.QVBoxLayout(self)
            layout.addWidget(self.state)
            layout.addWidget(self.table, 1)

        def show_recording(self, recording, _is_other):
            self.table.clear()
            self.state.setText("")
            if not recording or not recording.status["details"]:
                return
            rows = recording.rows("modules")
            if isinstance(rows, str):
                self.state.setText(rows.capitalize() + ".")
                return
            program = recording.status["program"]["modules"]
            self.state.setText("Modules in bold are the program of this database.")
            for row in rows:
                texts = (
                    row["module"],
                    row["path"],
                    row["base"],
                    row["size"],
                    "" if row["process"] is None else row["process"],
                    number_text(row["first"]),
                    number_text(row["last"]),
                )
                item = add_row(self.table, texts, row["module"], numbers=(2, 3, 5, 6))
                if row["module"] in program:
                    font = item.font(1)
                    font.setBold(True)
                    item.setFont(1, font)
            fit_columns(self.table)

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
                    source["path"]
                    + ("" if source["state"] == "present" else " (%s)" % source["state"])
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

    class TraceManager(ida_kernwin.PluginForm):
        """The list of recordings, with everything about the selected one below it."""

        def __init__(self):
            super().__init__()
            self.is_closed = False
            self.is_asking = False
            # The last answer to "list", and the recording that is selected in it.
            self.rows = []
            self.selected = None
            self.recording = None
            # Tabs that show it, and tabs that still show another one.
            self.shown = set()
            self.others = set()

        def OnCreate(self, form):
            self.parent = self.FormToPyQtWidget(form)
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
                self.activate_button,
                self.reload_button,
                self.cancel_button,
                self.detach_button,
                make_button("Cache…", self.show_cache),
            )
            self.message = make_label()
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
            layout.addWidget(split, 1)
            layout.addWidget(self.message)
            layout.insertLayout(0, buttons)
            self.timer = QtCore.QTimer(self.parent)
            self.timer.timeout.connect(self.poll)
            self.show_selected()
            self.refresh()
            self.timer.start(200)

        def OnClose(self, _form):
            self.is_closed = True
            self.timer.stop()

        # ---- Questions ----

        def attempt(self, work):
            """The result of `work`, or nothing after showing why there is none."""
            # While a question takes long, IDA still calls the timer.
            if self.is_asking:
                return None
            self.is_asking = True
            try:
                return work()
            except TraceError as error:
                text = str(error)
                self.message.setText("%s%s." % (text[:1].upper(), text[1:]))
                return None
            finally:
                self.is_asking = False

        def poll(self):
            if self.parent.isVisible():
                self.refresh()
                self.show_tab()

        def refresh(self):
            """Shows what has changed since the last time."""
            listed = self.attempt(lambda: ask("list"))
            if listed is None:
                self.timer.setInterval(2000)
                return
            is_loading = any(row["status"] == "loading" for row in listed["rows"])
            self.timer.setInterval(200 if is_loading else 1500)
            if listed["problem"]:
                self.message.setText("This list will be forgotten: %s." % listed["problem"])
            if listed["rows"] != self.rows:
                self.show_rows(listed["rows"])

        def change(self, question, **options):
            """Changes the selected recording and shows the result."""
            number = self.selected
            if number is None:
                return
            self.message.setText("")
            self.attempt(lambda: ask(question, number, **options))
            self.refresh()
            # The list does not have everything that can change.
            self.show_selected()

        # ---- The list ----

        def row_of(self, number):
            return next((row for row in self.rows if row["recording"] == number), None)

        def show_rows(self, rows):
            before = self.row_of(self.selected)
            is_same = [row["recording"] for row in rows] == [row["recording"] for row in self.rows]
            self.rows = rows
            self.table.blockSignals(True)
            if not is_same:
                self.table.clear()
                for row in rows:
                    add_row(self.table, [""] * self.table.columnCount(), row["recording"], (3,))
            if self.row_of(self.selected) is None:
                self.selected = next((row["recording"] for row in rows if row["active"]), None)
            for item, row in zip(items_of(self.table), rows):
                self.fill_item(item, row)
                if row["recording"] == self.selected:
                    self.table.setCurrentItem(item)
            if not is_same:
                fit_columns(self.table)
            self.table.blockSignals(False)
            after = self.row_of(self.selected)
            if before and after and before["status"] == after["status"] == "loading":
                # There is only some progress.
                return
            if before != after:
                self.show_selected()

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
            before = self.recording.number if self.recording else None
            row = self.row_of(self.selected)
            self.recording = self.attempt(lambda: Recording(self.selected)) if row else None
            self.shown = set()
            if (self.recording.number if self.recording else None) != before:
                self.others = {self.tabs.widget(index) for index in range(self.tabs.count())}
            self.show_tab()
            is_loading = bool(row and row["status"] == "loading")
            self.activate_button.setEnabled(bool(row) and not row["active"])
            self.reload_button.setEnabled(bool(row) and not is_loading)
            self.cancel_button.setEnabled(is_loading)
            self.detach_button.setEnabled(bool(row))

        def show_tab(self):
            """Fills a tab when it is looked at."""
            tab = self.tabs.currentWidget()
            if self.is_asking or tab in self.shown:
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
            self.refresh()
            self.show_selected()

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
            self.refresh()

        def activate(self):
            self.change("select")

        def cancel(self):
            self.change("cancel")

        def detach(self):
            self.change("detach")

        def reload(self):
            row = self.row_of(self.selected)
            if row:
                self.import_files([row["path"]], row["temporary"])


class OpenAction(ida_kernwin.action_handler_t):
    def __init__(self, owner):
        super().__init__()
        # IDA keeps the action, which must not keep the module of a closed database.
        self.owner = weakref.ref(owner)

    def activate(self, _context):
        owner = self.owner()
        if owner is None:
            return 0
        owner.open()
        return 1

    def update(self, _context):
        return ida_kernwin.AST_ENABLE_ALWAYS


class TraceModule(ida_idaapi.plugmod_t):
    """Belongs to one database."""

    def __init__(self):
        super().__init__()
        self.form = None
        ida_kernwin.create_menu(MENU, "Chernobog", "Help")
        self.is_registered = ida_kernwin.register_action(
            ida_kernwin.action_desc_t(
                ACTION,
                TITLE,
                OpenAction(self),
                None,
                "Recordings of executions that belong to this database",
                -1,
            )
        )
        ida_kernwin.attach_action_to_menu("Chernobog/", ACTION, ida_kernwin.SETMENU_APP)

    def run(self, _argument):
        self.open()
        return True

    def open(self):
        if self.form is None or self.form.is_closed:
            self.form = TraceManager()
        self.form.Show(TITLE, options=ida_kernwin.PluginForm.WOPN_PERSIST)

    def __del__(self):
        if self.form is not None and not self.form.is_closed:
            self.form.Close(ida_kernwin.PluginForm.WCLS_SAVE)
        if self.is_registered:
            ida_kernwin.unregister_action(ACTION)
            ida_kernwin.delete_menu(MENU)


class TracePlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI | ida_idaapi.PLUGIN_HIDE
    comment = "Execution recordings of this database"
    help = "Import recordings, and choose what belongs to this database"
    wanted_name = "Chernobog execution traces"
    wanted_hotkey = ""

    def init(self):
        return TraceModule() if ida_kernwin.is_idaq() else None


def PLUGIN_ENTRY():
    return TracePlugin()
