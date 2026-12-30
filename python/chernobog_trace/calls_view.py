"""The window that shows what called what in a recording."""

import json

from PySide6 import QtCore, QtWidgets

from .call_functions import FunctionCalls
from .calls import (
    arguments_text,
    doubt_text,
    end_text,
    find_scope,
    function_text,
    interval_text,
    place_text,
    result_text,
    scope_of,
    summary_text,
)
from .memory import Memory
from .places import database_address, location_text, show_in_disassembly
from .question import TraceError, ask
from .state_window import StateWindow
from .texts import context_name, count_text, number_text
from .units import text_at_start
from .widgets import (
    ROLE,
    add_action,
    add_row,
    copy_text,
    fit_columns,
    items_of,
    make_button,
    make_label,
    make_row,
    make_table,
    show_menu,
)

TITLE = "Execution Calls"
# Calls of one invocation that are listed at once.
PAGE = 200
# Bytes of a text that an argument points to.
TEXT_SIZE = 256
COLUMNS = ["Function", "Arguments", "Result", "Called from", "Events", "Instructions", "End"]
NUMBERS = (5,)


class CallsWindow(StateWindow):
    """`windows` opens the other ones: `show_call_graph`, `show_address`, `show_strings`."""

    title = TITLE

    def __init__(self, hub, windows):
        super().__init__(hub)
        self.windows = windows
        # Paths of modules by their numbers.
        self.modules = {}
        # The invocations around the current event, the innermost one first.
        self.chain = []
        # The options that choose the used part of the recording.
        self.scope = {}
        # The invocation at the top of the tree, or nothing for the whole recording.
        self.root = None
        # What is in the tree, and its items by the numbers of their invocations.
        self.loaded = None
        self.items = {}

    # ---- Widgets ----

    def add_widgets(self, layout):
        self.used = make_label()
        self.restricts = make_button(
            "Use only this", self.restrict, "All windows show only what ran in this invocation"
        )
        self.widens = make_button(
            "Use everything", self.widen, "All windows show the whole recording again"
        )
        self.callers = self.make_calls()
        self.tree = self.make_calls()
        self.tree.setRootIsDecorated(True)
        self.tree.itemExpanded.connect(self.expand)
        self.top = make_label()
        self.finds = make_button(
            "Show the current event", self.reveal, "Open the tree where the current event is"
        )
        self.resets = make_button(
            "Show everything", lambda: self.show_tree(None), "Begin the tree with the recording"
        )
        page = QtWidgets.QWidget()
        column = QtWidgets.QVBoxLayout(page)
        column.setContentsMargins(0, 0, 0, 0)
        column.addLayout(make_row(self.top, None, self.finds, self.resets))
        column.addWidget(self.tree, 1)
        self.functions = FunctionCalls(self)
        self.tabs = QtWidgets.QTabWidget()
        self.tabs.addTab(self.callers, "Callers")
        self.tabs.addTab(page, "Tree")
        self.tabs.addTab(self.functions, "Function")
        self.tabs.currentChanged.connect(lambda _index: self.attempt_inside(self.show_tab))
        self.details = make_label()
        row = make_row(self.used, self.restricts, self.widens)
        row.setStretch(0, 1)
        layout.addLayout(row)
        layout.addWidget(self.tabs, 1)
        layout.addWidget(self.details)
        self.parent.resize(900, 640)

    def make_calls(self):
        """A table or a tree of invocations."""
        table = make_table(COLUMNS)
        table.itemActivated.connect(self.open_item)
        table.itemSelectionChanged.connect(lambda: self.attempt_inside(self.show_selection))
        table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(lambda point: self.show_menu(table, point))
        return table

    # ---- Showing ----

    def show_nothing(self, text):
        self.chain, self.scope, self.root, self.loaded = [], {}, None, None
        self.items = {}
        for table in (self.callers, self.tree):
            table.clear()
        self.functions.show_nothing()
        for label in (self.used, self.details, self.top):
            label.setText("")
        for button in (self.restricts, self.widens, self.finds, self.resets):
            button.setEnabled(False)
        self.message.setText(text)

    def show_state(self):
        chain = ask("calls", self.number, at=self.event["event"], values=True)["rows"]
        self.read_modules()
        scope = self.status["scope"]
        if scope != self.scope:
            # The tree begins with the invocation that everything shows, if it is one.
            found = find_scope(scope, chain)
            self.root = found["invocation"] if found else None
        self.chain, self.scope = chain, scope
        self.used.setText(self.scope_text())
        self.widens.setEnabled(bool(scope))
        self.show_callers()
        self.show_tab()
        self.show_selection()

    def read_modules(self):
        if not self.reloads and self.modules:
            return
        try:
            rows = ask("modules", self.number)["rows"]
        except TraceError:
            # Then the calls have addresses.
            rows = []
        self.modules = {row["module"]: row["path"] for row in rows}

    def scope_text(self):
        if not self.scope:
            return "All windows show the whole recording."
        found = find_scope(self.scope, self.chain)
        if found:
            name = function_text(found, location_text, self.modules)
            text = "All windows show only %s in events %s." % (name, interval_text(found))
        else:
            text = "All windows show only a part of the recording."
        return text

    def show_tab(self):
        """Loads the tab that somebody looks at."""
        if not self.event:
            return
        page = self.tabs.currentWidget()
        if page is self.functions:
            self.functions.show_state()
        elif page is not self.callers:
            self.load_tree()
        self.show_selection()

    # ---- Invocations ----

    def texts(self, row):
        return [
            function_text(row, location_text, self.modules),
            arguments_text(row),
            result_text(row),
            place_text(row, "site", location_text, self.modules),
            interval_text(row),
            number_text(row["instructions"]),
            end_text(row),
        ]

    def make_item(self, row):
        item = QtWidgets.QTreeWidgetItem(self.texts(row))
        self.fill_item(item, row)
        return item

    @staticmethod
    def fill_item(item, row):
        item.setData(0, ROLE, row)
        for column in NUMBERS:
            alignment = QtCore.Qt.AlignmentFlag
            item.setTextAlignment(column, alignment.AlignRight | alignment.AlignVCenter)
        doubt = doubt_text(row)
        if not doubt:
            return
        # Whatever is not a call with its return can be seen at once.
        item.setToolTip(0, doubt)
        item.setToolTip(6, doubt)
        font = item.font(6)
        font.setItalic(True)
        item.setFont(6, font)

    def show_callers(self):
        # Whoever has chosen an outer invocation wants to keep it, and else the innermost one.
        chosen = self.callers.currentItem()
        is_outer = chosen and self.callers.indexOfTopLevelItem(chosen) > 0
        kept = chosen.data(0, ROLE)["invocation"] if is_outer else None
        self.callers.blockSignals(True)
        self.callers.clear()
        chosen = None
        for row in self.chain:
            item = add_row(self.callers, self.texts(row), row, NUMBERS)
            self.fill_item(item, row)
            if chosen is None or row["invocation"] == kept:
                chosen = item
        if chosen:
            self.callers.setCurrentItem(chosen)
        fit_columns(self.callers)
        self.callers.blockSignals(False)

    def table(self):
        """The table with invocations that can be seen, or nothing."""
        page = self.tabs.currentWidget()
        if page is self.functions:
            return None
        return self.callers if page is self.callers else self.tree

    def selected(self):
        """The row of the selected invocation, or nothing."""
        table = self.table()
        items = table.selectedItems() if table else []
        data = items[0].data(0, ROLE) if items else None
        return data if data and "invocation" in data else None

    def show_selection(self):
        row = self.selected()
        self.restricts.setEnabled(bool(row and scope_of(row)))
        self.details.setText(self.detail_text(row) if row else "")

    def detail_text(self, row):
        parts = [summary_text(row)]
        if row["context"] is not None:
            parts.append(context_name(self.status["details"]["mode"], row["context"]))
        lines = [" · ".join(parts), doubt_text(row)]
        for argument in row.get("arguments") or ():
            text = self.pointed_text(row, argument)
            if text:
                lines.append("%s points to %s" % (argument["name"] or argument["type"], text))
        return "\n".join(line for line in lines if line)

    def pointed_text(self, row, argument):
        """The text to which an argument points when the call is made, or nothing."""
        value, kind = argument["value"], argument["type"] or ""
        if value is None or "char" not in kind or "*" not in kind or not int(value, 16):
            return None
        event = row["call"] if row["first"] is None else row["first"]
        place = {"recorded_address": value, "size": TEXT_SIZE}
        try:
            answer = ask("memory", self.number, event=event, moment="before", **place)
        except TraceError:
            return None
        found = text_at_start(Memory(answer).data)
        return json.dumps(found[0], ensure_ascii=False) if found else None

    # ---- The tree ----

    def show_tree(self, invocation):
        """Shows a tree that begins with an invocation, or with the recording."""
        self.root = invocation
        self.tabs.setCurrentIndex(1)
        self.attempt_inside(self.show_tab)

    def load_tree(self):
        wanted = (self.root, *self.source())
        self.finds.setEnabled(True)
        self.resets.setEnabled(self.root is not None)
        if wanted != self.loaded:
            self.tree.clear()
            self.items = {}
            self.loaded = None
            if self.root is None:
                self.load_calls(self.tree.invisibleRootItem(), 0)
                self.top.setText("Everything whose call the recording does not have")
            else:
                answer = ask("calls", self.number, by=self.root, limit=1, values=True)
                item = self.add_item(self.tree.invisibleRootItem(), answer["invocation"])
                self.top.setText("What this invocation called")
                self.load_calls(item, 0)
                item.setExpanded(True)
            self.loaded = wanted
            fit_columns(self.tree)
        self.mark_chain()

    def add_item(self, parent, row):
        item = self.make_item(row)
        parent.addChild(item)
        self.items[row["invocation"]] = item
        if row["calls"]:
            policy = QtWidgets.QTreeWidgetItem.ChildIndicatorPolicy
            item.setChildIndicatorPolicy(policy.ShowIndicator)
        return item

    def load_calls(self, item, position):
        """Adds what an invocation has called, or what has no caller, from a position on."""
        row = item.data(0, ROLE)
        options = {"by": row["invocation"]} if row else {}
        options.update({"from": position, "limit": PAGE, "values": True})
        answer = ask("calls", self.number, **options)
        for call in answer["rows"]:
            self.add_item(item, call)
        after = answer["next"]
        if after is not None:
            rest = count_text(row["calls"] - after, "more call") if row else "More"
            more = QtWidgets.QTreeWidgetItem(["%s…" % rest])
            more.setData(0, ROLE, {"position": after})
            item.addChild(more)
            more.setFirstColumnSpanned(True)

    def expand(self, item):
        """Loads what is below an item when somebody looks at it for the first time."""
        row = item.data(0, ROLE)
        if self.is_asking or item.childCount() or not row["calls"]:
            return
        self.attempt(lambda: self.load_calls(item, 0))
        self.mark_chain()

    def load_more(self, item):
        parent = item.parent() or self.tree.invisibleRootItem()

        def load():
            position = item.data(0, ROLE)["position"]
            parent.removeChild(item)
            self.load_calls(parent, position)

        self.attempt(load)
        self.mark_chain()

    def mark_chain(self):
        """The invocations around the current event are bold."""
        chain = {row["invocation"] for row in self.chain}
        for number, item in self.items.items():
            font = item.font(0)
            if font.bold() != (number in chain):
                font.setBold(number in chain)
                item.setFont(0, font)

    def reveal(self):
        """Opens the tree down to the current event."""
        self.attempt(self.open_chain)

    def open_chain(self):
        numbers = [row["invocation"] for row in reversed(self.chain)]
        if not numbers:
            return
        if self.root not in (None, *numbers):
            self.root = None
        self.load_tree()
        item = None
        for number in numbers[numbers.index(self.root) if self.root else 0 :]:
            if item is not None and not item.childCount():
                self.load_calls(item, 0)
            if number not in self.items:
                # It is one of too many to list all of them.
                self.root = number
                self.load_tree()
            elif item is not None:
                item.setExpanded(True)
            item = self.items[number]
        self.mark_chain()
        self.tree.setCurrentItem(item)
        self.tree.scrollToItem(item)

    # ---- What the user does ----

    def show_function(self, address):
        """Shows who called a function of the database, and what it called."""
        self.tabs.setCurrentWidget(self.functions)
        self.functions.choose(address)

    def use(self, **options):
        """Chooses the part of the recording that all windows show."""
        self.message.setText("")
        self.attempt(lambda: ask("select", self.number, keep_active=True, **options))
        self.hub.refresh()

    def restrict(self):
        row = self.selected()
        scope = scope_of(row) if row else None
        if scope:
            self.use(**scope)

    def widen(self):
        self.use(everything=True)

    def open_item(self, item, _column=0):
        data = item.data(0, ROLE)
        if "position" in data:
            self.load_more(item)
            return
        event = data["first"] if data["first"] is not None else data["call"]
        if event is not None:
            self.go_to(event)

    def show_menu(self, table, point):
        menu = self.make_menu(self.selected())
        if menu:
            show_menu(menu, table.viewport().mapToGlobal(point))

    def make_menu(self, row):
        if not row:
            return None
        menu = QtWidgets.QMenu(self.tabs)

        def add_event(text, name):
            event = row[name]
            add_action(menu, text, lambda: self.go_to(event), is_enabled=event is not None)

        def add_code(text, name):
            place = database_address(row, name)
            is_known = place is not None
            add_action(menu, text, lambda: show_in_disassembly(place, True), is_enabled=is_known)

        add_event("Go to the call", "call")
        add_event("Go to the first instruction", "first")
        add_event("Go to the last instruction", "last")
        add_event("Go to where its caller went on", "next")
        menu.addSeparator()
        number, scope = row["invocation"], scope_of(row)
        add_action(menu, "Show what it called", lambda: self.show_tree(number))
        add_action(menu, "Use only this in all windows", self.restrict, is_enabled=bool(scope))
        add_action(menu, "Use everything", self.widen, is_enabled=bool(self.scope))
        menu.addSeparator()
        add_code("Show the function in the disassembly", "database_address")
        add_code("Show the call in the disassembly", "database_site")
        address = database_address(row)
        is_known = address is not None
        show = self.show_function
        add_action(menu, "All callers of this function", lambda: show(address), "", is_known)
        name = function_text(row, location_text, self.modules)
        only = {"within": number}
        add_action(menu, "Texts that it used", lambda: self.windows.show_strings(name, only))
        menu.addSeparator()
        add_action(menu, "Copy as JSON", lambda: copy_text(json.dumps(row, indent=2)))
        return menu

    def invocations(self):
        """The rows of all invocations around the current event that are listed."""
        return [item.data(0, ROLE) for item in items_of(self.callers)]
