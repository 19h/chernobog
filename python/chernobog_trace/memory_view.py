"""The window that shows memory at an event."""

import json
from functools import partial

import ida_bytes
from PySide6 import QtCore, QtWidgets

from .allocations import owner_text
from .history import possible_uses
from .memory import (
    AUTOMATIC,
    DATABASE,
    MISSING,
    OPTIONS,
    PHYSICAL,
    RECORDING,
    REGISTER_PLACE,
    Memory,
    PlaceError,
    mapping_text,
    read_place,
)
from .memory_table import MemoryTable
from .places import find_address, location_text, show_in_disassembly
from .question import TraceError, ask
from .registers import values_by_name
from .state_window import StateWindow
from .texts import count_text, number_text
from .units import KINDS, number_of, signed, text_at_start
from .uses_panel import UsesPanel
from .widgets import (
    add_action,
    copy_text,
    make_choice,
    make_label,
    make_pair,
    make_row,
    show_menu,
)

TITLE = "Execution Memory"
SIZES = (64, 256, 1024, 4096)
SPACES = (
    (AUTOMATIC, "Automatic"),
    (DATABASE, "In the database"),
    (RECORDING, "In the recording"),
    (PHYSICAL, "Physical"),
)
MOMENTS = (("before", "Before the event"), ("after", "After the event"))


class MemoryWindow(StateWindow):
    title = TITLE

    def __init__(self, hub):
        super().__init__(hub)
        self.memory = None
        # The same memory at the event with which it is compared.
        self.other = None
        # The option with the address of the first byte, and this address.
        self.option = None
        self.first = 0
        # Bytes between what is named and what is shown.
        self.offset = 0
        # The text for the address of data that is or was under the cursor.
        self.under_cursor = ""
        # An event with which others are compared, and its recording.
        self.pinned = None
        # The answer about the allocation that has the first selected byte.
        self.owner = None

    # ---- Widgets ----

    def add_widgets(self, layout):
        self.address = QtWidgets.QLineEdit()
        self.address.setPlaceholderText(
            "Address, name, or register such as rsp+0x10. Empty: what the instruction uses"
        )
        self.address.setClearButtonEnabled(True)
        self.address.returnPressed.connect(self.show_typed)
        reload = self.on_change
        self.spaces = make_choice(SPACES, "Whose addresses these are", self.show_typed)
        self.moments = make_choice(MOMENTS, "Before or after the instruction", reload)
        kinds = [(kind, title) for kind, title, _ in KINDS]
        self.kinds = make_choice(kinds, "What the bytes are shown as", self.choose_kind)
        self.units = make_choice([], "Bytes of one number", reload)
        sizes = [(size, "%d bytes" % size) for size in SIZES]
        self.sizes = make_choice(sizes, "How much is shown", reload)
        self.sizes.setCurrentIndex(1)
        self.pages = make_pair(
            "Page", self.turn_page, ("Memory in front of it", "Memory behind it")
        )
        self.changes = make_pair(
            "Change",
            self.go_to_change,
            ("Previous change of the selected bytes", "Next change of the selected bytes"),
        )
        self.compares = QtWidgets.QPushButton("Compare with this event")
        self.compares.setCheckable(True)
        self.compares.setToolTip("Marks bytes that are different at the events shown from now on")
        self.compares.toggled.connect(self.pin)
        self.shows_uses = QtWidgets.QPushButton("Uses")
        self.shows_uses.setCheckable(True)
        self.shows_uses.setToolTip("What read and changed the selected bytes")
        self.shows_uses.toggled.connect(self.show_panel)
        self.shows_owner = QtWidgets.QPushButton("Allocation")
        self.shows_owner.setCheckable(True)
        self.shows_owner.setChecked(True)
        self.shows_owner.setToolTip(
            "The call of malloc or a similar function from which the first selected byte is"
        )
        self.shows_owner.toggled.connect(self.load_owner)
        self.allocation = make_label()
        self.mapping = make_label()
        self.comparison = make_label()
        self.details = make_label()
        self.table = MemoryTable()
        self.table.chosen.connect(self.show_selection)
        self.table.menu_wanted.connect(self.show_menu)
        self.table.doubleClicked.connect(lambda _index: self.follow_pointer())
        self.panel = UsesPanel()
        self.panel.chosen.connect(self.go_to)
        self.panel.changed.connect(self.load_uses)
        self.panel.hide()
        # Somebody can select many bytes one after the other.
        self.delay = QtCore.QTimer(self.parent)
        self.delay.setSingleShot(True)
        self.delay.setInterval(120)
        self.delay.timeout.connect(self.load_more)
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Vertical)
        split.addWidget(self.table)
        split.addWidget(self.panel)
        split.setStretchFactor(0, 1)
        split.setSizes([420, 260])
        split.setChildrenCollapsible(False)
        layout.addLayout(make_row(self.address, self.spaces, self.moments))
        layout.addLayout(make_row(self.kinds, self.units, self.sizes, self.pages, None))
        buttons = (self.compares, self.shows_uses, self.shows_owner)
        layout.addLayout(make_row(self.changes, *buttons, None))
        layout.addWidget(self.mapping)
        layout.addWidget(self.allocation)
        layout.addWidget(split, 1)
        layout.addWidget(self.comparison)
        layout.addWidget(self.details)
        self.fill_units()
        self.parent.resize(760, 760)

    def OnClose(self, form):
        self.delay.stop()
        super().OnClose(form)

    # ---- Which memory ----

    def show(self, text, space=AUTOMATIC):
        """Shows the memory that a text stands for."""
        self.take(text, space)
        self.show_typed()

    def show_data(self, address):
        """Shows data of the database, or that at the cursor when windows follow it."""
        self.show("%#x" % address)
        self.under_cursor = self.address.text()

    def take(self, text, space=AUTOMATIC):
        self.address.setText(text)
        self.spaces.setCurrentIndex([value for value, _ in SPACES].index(space))

    def aim(self, spot):
        """Takes data under the cursor, or else what the instruction uses.

        An address or a register that somebody has typed stays.
        """
        text = self.address.text().strip()
        wanted = "" if spot.data is None else "%#x" % spot.data
        if text not in ("", self.under_cursor) or text == wanted:
            return False
        self.take(wanted)
        self.under_cursor, self.offset = wanted, 0
        return True

    def show_typed(self):
        self.offset = 0
        self.on_change()

    def turn_page(self, is_forward):
        self.offset += self.sizes.currentData() * (1 if is_forward else -1)
        self.on_change()

    def registers(self):
        """The values of registers, which can name memory."""
        if not self.has("registers"):
            return {}
        answer = ask("registers", self.number, event=self.event["event"], parts=True)
        return values_by_name(answer, self.moments.currentData())

    def missing_place(self):
        """Why the instruction does not tell which memory to show."""
        missing = [name for name in ("reads", "writes") if not self.has(name)]
        if len(missing) == 2:
            return "The recording has no memory accesses."
        if missing:
            text = "This instruction has no known use of memory: the recording has no %s."
            return text % missing[0]
        return "This instruction uses no memory. Type an address to see some."

    def find_place(self):
        """The option for the wanted memory and its address."""
        text = self.address.text().strip()
        space = self.spaces.currentData()
        if not text:
            for access in self.event["accesses"] or ():
                return OPTIONS[RECORDING], int(access["address"], 16)
            raise PlaceError(self.missing_place())
        values = self.registers() if REGISTER_PLACE.match(text) else {}
        space, address = read_place(text, space, values, find_address, ida_bytes.is_mapped)
        return OPTIONS[space], address

    # ---- Showing ----

    def show_nothing(self, text):
        self.delay.stop()
        self.memory = self.other = self.owner = None
        self.table.show_memory(None, 0)
        for label in (self.mapping, self.allocation, self.comparison, self.details):
            label.setText("")
        self.panel.show_nothing()
        self.message.setText(text)

    def show_state(self):
        try:
            option, address = self.find_place()
        except PlaceError as error:
            self.show_nothing(str(error))
            return
        self.first = (address + self.offset) % (1 << 64)
        self.option = option
        place = {option: self.first, "size": min(self.sizes.currentData(), (1 << 64) - self.first)}
        self.memory = self.ask_memory(self.event["event"], self.moments.currentData(), place)
        self.other = None
        if self.pinned and self.pinned["number"] != self.number:
            self.compares.setChecked(False)
        if self.pinned:
            if option == OPTIONS[DATABASE]:
                # Where this program is, whatever the other event ran.
                place = {OPTIONS[RECORDING]: self.memory.address(0), "size": place["size"]}
            pinned = self.pinned
            self.other = self.ask_memory(pinned["event"], pinned["moment"], place)
        self.read_modules()
        self.show_mapping()
        self.show_memory()
        self.expect_more()

    def ask_memory(self, event, moment, place):
        options = dict(place, event=event, moment=moment)
        if self.kinds.currentData() == "pointer":
            options["pointers"] = self.units.currentData()
        return Memory(ask("memory", self.number, **options))

    def show_mapping(self):
        parts = []
        place = self.memory.address(0, "database_address")
        if place is not None:
            parts.append(location_text(place) or "%#x" % place)
        physical = self.memory.address(0, "physical_address")
        if physical is not None and self.option != OPTIONS[PHYSICAL]:
            parts.append("physical address %#x" % physical)
        if self.memory.mapped:
            parts.append(mapping_text(self.memory.mapped))
        self.mapping.setText(" · ".join(parts))

    def fill_units(self):
        """Offers the sizes that the chosen kind can have."""
        before = self.units.currentData()
        sizes = next(sizes for kind, _, sizes in KINDS if kind == self.kinds.currentData())
        self.units.clear()
        for size in sizes:
            self.units.addItem(count_text(size, "byte"), size)
        wanted = before if before in sizes else sizes[-1] if len(sizes) == 2 else sizes[0]
        self.units.setCurrentIndex(sizes.index(wanted))
        self.units.setEnabled(len(sizes) > 1)

    def choose_kind(self):
        self.fill_units()
        # Only the plugin knows where pointers lead.
        self.on_change()

    def show_memory(self):
        kind, size = self.kinds.currentData(), self.units.currentData()
        self.table.show_memory(self.memory, self.first, kind, size, self.other)
        self.show_comparison()

    def show_comparison(self):
        if not self.other:
            self.comparison.setText("")
            return
        same = [self.memory.compare(at, self.other) for at in range(len(self.memory))]
        different, unknown = same.count(False), same.count(None)
        parts = ["Compared with event %s" % number_text(self.other.event)]
        parts.append("different: %s" % count_text(different, "byte"))
        if unknown:
            parts.append("not known at both events: %s" % count_text(unknown, "byte"))
        if self.pinned["space"] != self.event["space"]:
            parts.append("the events ran in different address spaces")
        self.comparison.setText(" · ".join(parts))

    # ---- The selection ----

    def span(self):
        """The offsets of the selected bytes, or of everything."""
        return self.table.selected_span() or (0, len(self.memory))

    def show_selection(self):
        self.changes.setEnabled(self.memory is not None)
        span = self.table.selected_span()
        self.details.setText(self.selection_text(*span) if span else "")
        self.expect_more()

    def expect_more(self):
        """Loads what belongs to the selected bytes when somebody stays with them."""
        self.owner = None
        # An empty line keeps the height.
        self.allocation.setText(" " if self.shows_owner.isChecked() else "")
        if self.memory and (self.shows_uses.isChecked() or self.shows_owner.isChecked()):
            self.delay.start()

    def load_more(self):
        self.load_uses()
        self.load_owner()

    def load_owner(self):
        self.owner = None
        self.allocation.setText("")
        if not self.memory or not self.shows_owner.isChecked():
            return
        address = self.memory.address(self.span()[0])
        # Nothing tells where a program has physical memory.
        if address is not None:
            self.attempt(lambda: self.ask_owner(address))

    def ask_owner(self, address):
        event = self.event["event"]
        try:
            answer = ask("allocations", self.number, event=event, recorded_owner_of=address)
        except TraceError as error:
            # The first question reads the whole recording.
            if error.code == "cancelled":
                self.shows_owner.setChecked(False)
            if error.code != "unavailable":
                raise
            self.allocation.setText("No allocations are known: %s" % error)
            return
        self.owner = answer["rows"][0] if answer["rows"] else None
        self.allocation.setText(owner_text(answer, location_text, self.modules))

    def selection_text(self, begin, end):
        memory, size = self.memory, end - begin
        parts = ["%#x, %s" % (self.first + begin, count_text(size, "byte"))]
        place = memory.address(begin, "database_address")
        if place is not None and location_text(place):
            parts[0] = "%s, %s" % (location_text(place), parts[0])
        number = number_of(memory.data[begin:end])
        if number is not None and size in (1, 2, 4, 8):
            text = "%#x = %d" % (number, number)
            if signed(number, size) != number:
                text += " or %d" % signed(number, size)
            parts.append(text)
        texts = list(dict.fromkeys(memory.text(at) for at in range(begin, end)))
        parts.append(", ".join(texts[:3]) + (", …" if len(texts) > 3 else ""))
        found = text_at_start(memory.data[begin:])
        if found:
            parts.append("%s text %s" % (found[1], json.dumps(found[0][:80], ensure_ascii=False)))
        return " · ".join(parts)

    # ---- Uses ----

    def show_panel(self, is_visible):
        self.panel.setVisible(is_visible)
        if is_visible:
            self.load_uses()

    def ask_uses(self, uses, begin, end, **options):
        place = {self.option: self.first + begin, "size": end - begin}
        event = self.event["event"]
        return ask("memory", self.number, event=event, uses=uses, **place, **options)

    def load_uses(self):
        if not self.memory or not self.panel.isVisible():
            return
        begin, end = self.span()
        details = self.status["details"]
        uses = possible_uses(details["available"], self.panel.only_changes.isChecked())
        title = "Uses of %s at %#x" % (count_text(end - begin, "byte"), self.first + begin)
        self.attempt(
            lambda: self.panel.load(
                title,
                lambda **options: self.ask_uses(uses, begin, end, **options),
                self.event["event"],
                details["instructions"],
                details["mode"],
            )
        )

    def go_to_change(self, is_forward):
        if not self.memory:
            return
        begin, end = self.span()
        uses = [
            use
            for use in possible_uses(self.status["details"]["available"], only_changes=True)
            if use != "gap"
        ]

        def find(_timeline, event):
            options = {"from": event["event"] + 1} if is_forward else {"before": event["event"]}
            rows = self.ask_uses(uses, begin, end, limit=1, **options)["rows"]
            return rows[0]["event"] if rows else None

        self.search(find, "%s change of these bytes" % ("later" if is_forward else "earlier"))

    # ---- What the user does ----

    def pin(self, is_pinned):
        self.pinned = None
        if is_pinned and self.event:
            names = ("event", "space")
            self.pinned = {name: self.event[name] for name in names}
            self.pinned.update(number=self.number, moment=self.moments.currentData())
        text = "Compare with this event"
        if self.pinned:
            text = "Compared with event %s" % number_text(self.pinned["event"])
        self.compares.setText(text)
        if not self.is_asking:
            self.on_change()

    def follow_pointer(self):
        """Shows the memory to which the selected number points."""
        span = self.table.selected_span()
        number = number_of(self.memory.data[slice(*span)]) if span else None
        if number is not None and span[1] - span[0] in (4, 8):
            self.show("%#x" % number, RECORDING)

    def show_menu(self, point):
        menu = self.make_menu()
        if menu:
            show_menu(menu, point)

    def make_menu(self):
        if not self.memory:
            return None
        if self.delay.isActive():
            self.delay.stop()
            self.load_more()
        begin, end = self.span()
        memory, owner = self.memory, self.owner or {}
        source = memory.parts[memory.part_numbers[begin]]
        place = memory.address(begin, "database_address")
        is_known = memory.state(begin) != MISSING
        size = end - begin
        menu = QtWidgets.QMenu(self.table)
        add_action(menu, "Next change", lambda: self.go_to_change(True))
        add_action(menu, "Previous change", lambda: self.go_to_change(False))
        add_action(
            menu,
            "Go to the event that tells these bytes",
            lambda: self.go_to(source["from"]),
            is_enabled=is_known and source["from"] is not None,
        )
        add_action(menu, "Uses", lambda: self.shows_uses.setChecked(True))
        for text, name in (("Go to its allocation", "call"), ("Go to its release", "until")):
            event = owner.get(name)
            go = partial(self.go_to, event)
            add_action(menu, text, go, is_enabled=event is not None)
        menu.addSeparator()
        is_pointer = size in (4, 8) and None not in memory.data[begin:end]
        add_action(menu, "Memory at this address", self.follow_pointer, is_enabled=is_pointer)
        add_action(
            menu,
            "Show in the disassembly",
            lambda: show_in_disassembly(place, True),
            is_enabled=place is not None,
        )
        menu.addSeparator()
        add_action(menu, "Copy the bytes", lambda: copy_text(self.bytes_text(begin, end)))
        add_action(menu, "Copy as JSON", lambda: self.copy_answer(begin, end))
        return menu

    def bytes_text(self, begin, end):
        data = self.memory.data[begin:end]
        return " ".join("??" if byte is None else "%02x" % byte for byte in data)

    def copy_answer(self, begin, end):
        options = {self.option: self.first + begin, "size": end - begin}
        options["moment"] = self.moments.currentData()
        event = self.event["event"]
        answer = self.attempt(lambda: ask("memory", self.number, event=event, **options))
        if answer:
            copy_text(json.dumps(answer, indent=2))
