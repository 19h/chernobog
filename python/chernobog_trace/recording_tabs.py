"""What the trace manager shows about the selected recording."""

from PySide6 import QtWidgets

from .question import TraceError, ask
from .texts import (
    context_name,
    count_text,
    join_windows,
    number_text,
    sentence,
    space_name,
)
from .widgets import (
    CHECKED,
    ROLE,
    UNCHECKED,
    add_row,
    fit_columns,
    items_of,
    make_button,
    make_label,
    make_row,
    make_table,
)

MAPPINGS = {
    None: "",
    "verified": "Verified",
    "manual": "Chosen by you",
    "ambiguous": "Ambiguous",
    "unmapped": "Not found",
    "stale": "Outdated",
}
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


class Recording:
    """An attached recording. Each question about it is asked only when needed."""

    def __init__(self, number):
        self.number = number
        self.status = ask("status", number)
        self.answers = {}

    def rows(self, question):
        """The rows of an answer, or the reason why there are none as text."""
        if question not in self.answers:
            try:
                self.answers[question] = ask(question, self.number)
            except TraceError as error:
                self.answers[question] = str(error)
        answer = self.answers[question]
        return answer if isinstance(answer, str) else answer["rows"]

    def known_rows(self, question):
        """The rows of an answer, or none without a reason."""
        rows = self.rows(question)
        return [] if isinstance(rows, str) else rows


# ---- Texts ----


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
        text = "%s; %s" % (
            END_REASONS.get(lane["end"], lane["end"]),
            count_text(lane["instructions"], "instruction"),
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


# ---- Tabs ----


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
        self.has_choice = False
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
        self.automatic = make_button("Find it automatically", lambda: self.choose(automatic=True))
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
            "Database: %s at %s, %s bytes" % (database["name"], database["base"], database["size"])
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
            item.data(0, ROLE) for item in items_of(self.spaces) if item.checkState(0) == CHECKED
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
        self.use = make_button("Use", self.apply, "Show only the selected part")
        self.use_everything = make_button("Use the whole recording", self.clear)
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
                self.use,
                self.use_everything,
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
        for row in join_windows(recording.known_rows("windows")):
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
        wanted = {name: scope[name] for name in ("lane", "context") if name in scope}
        for row in recording.known_rows("contexts"):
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
            self.state.setText(sentence(rows))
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
