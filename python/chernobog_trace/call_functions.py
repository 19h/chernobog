"""Who called a function in a recording, and what it called, with how often."""

import json

import ida_funcs
from PySide6 import QtCore, QtWidgets

from .calls import join_places, place_text
from .places import (
    database_address,
    find_address,
    function_range,
    location_text,
    show_in_disassembly,
)
from .question import ask
from .texts import count_text, number_text
from .widgets import (
    ROLE,
    add_action,
    add_row,
    copy_text,
    fit_columns,
    make_button,
    make_label,
    make_row,
    make_table,
    show_menu,
)

# Functions, and places in one of them, that are listed.
LIMIT = 1000
COLUMNS = ["Calls", "Places", "Indirect", "First event", "Last event"]


def function_at(address):
    """The start of the function that contains an address, or nothing."""
    function = None if address is None else ida_funcs.get_func(address)
    return function.start_ea if function else None


def ranges_at(address):
    """Options for code of a function, or for the address if it is in none."""
    return function_range(address) or ["%#x" % address]


class FunctionCalls(QtWidgets.QWidget):
    """`owner` is the window: it has the recording and `go_to`."""

    def __init__(self, owner):
        super().__init__()
        self.owner = owner
        # The start of the function, and what the tables show.
        self.function = None
        self.loaded = None
        self.name = QtWidgets.QLineEdit()
        self.name.setPlaceholderText("Name or address of a function")
        self.name.returnPressed.connect(self.show_typed)
        self.follows = QtWidgets.QCheckBox("The function of the current event")
        self.follows.setChecked(True)
        self.follows.clicked.connect(lambda _checked: owner.attempt(self.show_state))
        self.draws = make_button("Graph", self.show_graph, "The calls around this function")
        self.callers_title = make_label()
        self.callers = self.make_calls("Called by")
        self.callees_title = make_label()
        self.callees = self.make_calls("Calls")
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(make_row(self.name, self.follows, self.draws))
        layout.addWidget(self.callers_title)
        layout.addWidget(self.callers, 1)
        layout.addWidget(self.callees_title)
        layout.addWidget(self.callees, 1)

    def make_calls(self, title):
        table = make_table([title, *COLUMNS])
        table.setRootIsDecorated(True)
        table.itemExpanded.connect(self.expand)
        table.itemActivated.connect(self.open_item)
        table.setContextMenuPolicy(QtCore.Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(lambda point: self.show_menu(table, point))
        return table

    # ---- Which function ----

    def choose(self, address):
        """Shows the calls of the function with this address."""
        self.follows.setChecked(False)
        self.function = function_at(address)
        if self.function is None:
            self.function = address
        self.owner.attempt_inside(self.show_state)

    def show_typed(self):
        address = find_address(self.name.text())
        if address is None:
            self.owner.message.setText("The database has no such function.")
        else:
            self.owner.message.setText("")
            self.choose(address)

    # ---- Showing ----

    def show_nothing(self, text=""):
        self.loaded = None
        self.callers.clear()
        self.callees.clear()
        self.callers_title.setText(text)
        self.callees_title.setText("")
        self.draws.setEnabled(False)

    def show_state(self):
        owner = self.owner
        if self.follows.isChecked():
            self.function = function_at(database_address(owner.event))
            self.name.setText(location_text(self.function) if self.function else "")
        if self.function is None:
            self.show_nothing("The database has no function at the current event.")
            return
        wanted = (self.function, *owner.source())
        if wanted == self.loaded:
            return
        self.show_nothing()
        self.name.setText(location_text(self.function) or "%#x" % self.function)
        callers = self.count(functions=True, address="%#x" % self.function)
        callees = self.count(functions=True, site=ranges_at(self.function))
        self.fill(self.callers, callers, "caller")
        self.fill(self.callees, callees, "address")
        self.callers_title.setText(self.title("Called", callers))
        self.callees_title.setText(self.title("It called other code", callees))
        self.draws.setEnabled(bool(callers["rows"] or callees["rows"]))
        self.loaded = wanted

    def count(self, **options):
        return ask("calls", self.owner.number, count=True, limit=LIMIT, **options)

    @staticmethod
    def title(text, answer):
        if not answer["count"]:
            return "%s: never in the used part of the recording" % text
        title = "%s %s" % (text, count_text(answer["count"], "time"))
        if answer["next"] is not None:
            title += "; the most frequent ones are listed"
        return title

    def fill(self, table, answer, name):
        for row in answer["rows"]:
            title = place_text(row, name, location_text, self.owner.modules)
            if name == "address" and row["reached"] is not None:
                reached = place_text(row, "reached", location_text, self.owner.modules)
                title = "%s → %s" % (title, reached)
            texts = [title or "Unknown code", *self.numbers(row, number_text(row["sites"]))]
            # Qt has no numbers for the addresses of a kernel, so that the row keeps its text.
            place = "database_" + name
            data = {"row": row, "place": place, "sites": self.site_options(name, row)}
            item = add_row(table, texts, data, numbers=(1, 2, 3, 4, 5))
            if data["sites"]:
                policy = QtWidgets.QTreeWidgetItem.ChildIndicatorPolicy
                item.setChildIndicatorPolicy(policy.ShowIndicator)
        fit_columns(table)

    @staticmethod
    def numbers(row, places):
        """What the columns behind the first one show."""
        indirect = row["indirect"]
        if isinstance(indirect, bool):
            indirect = row["count"] if indirect else 0
        return [
            number_text(row["count"]),
            places,
            number_text(indirect) if indirect else "",
            number_text(row["first"]),
            number_text(row["last"]),
        ]

    def site_options(self, name, row):
        """Options that count the single places of these calls, or nothing."""
        if name == "caller":
            options = {"address": "%#x" % self.function}
            caller = database_address(row, "database_caller")
            if caller is not None:
                return dict(options, site=ranges_at(caller))
            module = row["caller_module"]
            return None if module is None else dict(options, site_module=module)
        options = {"site": ranges_at(self.function)}
        target = database_address(row)
        if target is not None:
            return dict(options, address="%#x" % target)
        if row["module"] is not None and row["offset"] is not None:
            return dict(options, module=row["module"], recorded_address=row["offset"])
        return None if row["address"] is None else dict(options, recorded_address=row["address"])

    def expand(self, item):
        """Lists the places of the calls when somebody wants to see them."""
        options = item.data(0, ROLE).get("sites")
        if self.owner.is_asking or item.childCount() or not options:
            return
        answer = self.owner.attempt(lambda: self.count(**options))
        rows = answer["rows"] if answer else ()
        modules = self.owner.modules
        for title, row in join_places(
            rows, lambda row: place_text(row, "site", location_text, modules)
        ):
            child = QtWidgets.QTreeWidgetItem([title, *self.numbers(row, "")])
            for column in range(1, child.columnCount()):
                child.setTextAlignment(column, item.textAlignment(column))
            child.setData(0, ROLE, {"row": row, "place": "database_site"})
            item.addChild(child)

    def show_graph(self):
        self.owner.windows.show_call_graph(self.function)

    # ---- What the user does ----

    def open_item(self, item, _column=0):
        self.owner.go_to(item.data(0, ROLE)["row"]["first"])

    def show_menu(self, table, point):
        items = table.selectedItems()
        if items:
            show_menu(self.make_menu(items[0]), table.viewport().mapToGlobal(point))

    def make_menu(self, item):
        data = item.data(0, ROLE)
        row = data["row"]
        place = database_address(row, data["place"])
        is_known = place is not None
        menu = QtWidgets.QMenu(self)
        add_action(menu, "Go to the first call", lambda: self.owner.go_to(row["first"]))
        add_action(menu, "Go to the last call", lambda: self.owner.go_to(row["last"]))
        if "sites" in data:
            add_action(menu, "Calls of this function", lambda: self.choose(place), "", is_known)
        else:
            owner = self.owner
            add_action(
                menu,
                "All these calls",
                lambda: owner.windows.show_address(place),
                is_enabled=is_known,
            )
        show = show_in_disassembly
        add_action(menu, "Show in the disassembly", lambda: show(place, True), "", is_known)
        menu.addSeparator()
        add_action(menu, "Copy as JSON", lambda: copy_text(json.dumps(row, indent=2)))
        return menu
