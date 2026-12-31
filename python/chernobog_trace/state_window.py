"""What windows about the state of a program at an event have in common."""

from PySide6 import QtCore, QtWidgets

from .coverage import read_event
from .places import database_address, instruction_text, location_text, show_in_disassembly
from .question import TraceError, ask
from .texts import context_name, number_text, sentence, space_name
from .timeline import Timeline
from .widgets import TraceWindow, make_label, make_pair, make_row

NO_RECORDING = "No recording is attached. Open Chernobog, Execution Traces to import one."


def read_state(number, event):
    """The status of a recording, and the row of an event or the nearest one that is used."""
    status = ask("status", number)
    event = min(event, max(status["details"]["instructions"] - 1, 0))
    # Only a part of the recording can be in use.
    for options in ({"from": event}, {"before": event}):
        rows = ask("events", number, limit=1, **options)["rows"]
        if rows:
            return status, rows[0]
    raise TraceError("empty", "the recording has no instructions here")


def current_state(hub):
    """The recording that windows show, its status, and the row of the current event."""
    hub.refresh()
    current = hub.current_event()
    if current is None:
        raise TraceError("missing", NO_RECORDING)
    return (current[0], *read_state(*current))


def event_text(status, event):
    """Which event it is, and what ran."""
    details = status["details"]
    count = number_text(details["instructions"])
    parts = [
        "Event %s of %s" % (number_text(event["event"]), count),
        context_name(details["mode"], event["context"]),
    ]
    if event["space"] is not None:
        parts.append(space_name(event))
    address = database_address(event)
    place = event["address"] if address is None else location_text(address) or "%#x" % address
    parts.append("%s: %s" % (place, instruction_text(event)))
    return " · ".join(parts)


class StateWindow(TraceWindow):
    """Shows something about the event that all windows show.

    It has `add_widgets`, which gets the layout; `show_state` for a new `event`, which can
    ask questions; and `show_nothing`, which gets the reason.
    """

    def __init__(self, hub):
        super().__init__(hub)
        self.number = None
        self.status = None
        self.event = None
        # Whether the code of the next event shall be shown, too.
        self.shows_code = False
        # Whether something else than the event can be different.
        self.reloads = True
        self.is_only_event = False
        # Paths of modules by their numbers, and the recording that has them.
        self.modules = {}
        self.has_modules_of = None

    # ---- Widgets ----

    def build(self):
        self.position = make_label()
        self.place = QtWidgets.QLineEdit()
        self.place.setPlaceholderText("Number of an event")
        self.place.setMaximumWidth(180)
        self.place.returnPressed.connect(self.go_to_typed)
        tips = ("Previous instruction of this thread", "Next instruction of this thread")
        self.steps = make_pair("Instruction", self.step, tips)
        # Somebody who holds a key in the timeline does not wait for each event.
        self.pause = QtCore.QTimer(self.parent)
        self.pause.setSingleShot(True)
        self.pause.setInterval(50)
        self.pause.timeout.connect(self.show_chosen)
        self.hub.event_chosen.connect(self.pause.start)
        layout = QtWidgets.QVBoxLayout(self.parent)
        title, self.follows_cursor = QtWidgets.QLabel("Go to"), self.make_follow_box()
        layout.addLayout(make_row(title, self.place, self.steps, None, self.follows_cursor))
        layout.addWidget(self.position)
        layout.addWidget(self.missed)
        self.add_widgets(layout)
        layout.addWidget(self.message)

    def OnClose(self, form):
        self.pause.stop()
        self.hub.event_chosen.disconnect(self.pause.start)
        super().OnClose(form)

    # ---- The event ----

    def show_chosen(self):
        """Shows the event that was chosen in any window."""
        self.is_only_event = True
        self.on_change()

    def follow_cursor(self, spot, row):
        # Another event would let it load everything a second time.
        if self.aim(spot):
            self.pause.start()

    def aim(self, _spot):
        """Takes what the cursor is on instead of something else of this kind.

        Returns whether anything is different. Most windows only depend on the event.
        """
        return False

    def refresh(self):
        self.reloads, self.is_only_event = not self.is_only_event, False
        chosen = self.hub.current_event()
        self.message.setText("")
        loaded = self.attempt(lambda: read_state(*chosen)) if chosen else None
        self.steps.setEnabled(loaded is not None)
        self.place.setEnabled(loaded is not None)
        if loaded is None:
            self.number = self.status = self.event = None
            self.position.setText("")
            self.show_nothing(self.message.text() if chosen else NO_RECORDING)
            return
        self.number = chosen[0]
        self.status, self.event = loaded
        self.position.setText(event_text(self.status, self.event))
        # Nothing old may stay when there is no answer.
        if self.attempt(lambda: (self.show_state(),)) is None:
            self.show_nothing(self.message.text())
        address = database_address(self.event)
        if self.shows_code and not self.hub.has_timeline and address is not None:
            show_in_disassembly(address)
        self.shows_code = False

    def has(self, *capabilities):
        available = self.status["details"]["available"]
        return all(name in available for name in capabilities)

    def source(self):
        """Everything but the event on which answers about the whole recording depend."""
        status = self.status
        return self.number, status["scope"], status["mapping"], status["program"]

    def read_modules(self):
        """Finds the names of modules. Without them, code outside of the program has addresses."""
        if not self.reloads and self.has_modules_of == self.number:
            return
        try:
            rows = ask("modules", self.number)["rows"]
        except TraceError:
            rows = []
        self.modules = {row["module"]: row["path"] for row in rows}
        self.has_modules_of = self.number

    def go_to(self, event):
        """Makes an event the one that all windows show."""
        self.shows_code = True
        self.hub.choose_event(self.number, event)

    def go_to_typed(self):
        try:
            event = read_event(self.place.text())
        except ValueError as error:
            self.message.setText(sentence(str(error)))
            return
        count = self.status["details"]["instructions"]
        if event is None or event >= count:
            self.message.setText("The last event is %s." % number_text(count - 1))
        else:
            self.go_to(event)

    def search(self, find, what):
        """Goes to the event that `find` returns for the timeline and the current event."""
        if not self.event:
            return
        self.message.setText("")
        number = self.number
        timeline = Timeline(lambda **options: ask("events", number, **options), {})
        # The answer can be that there is none.
        found = self.attempt(lambda: (find(timeline, self.event),))
        if found and found[0] is None:
            self.message.setText("There is no %s." % what)
        elif found:
            self.go_to(found[0])

    def step(self, is_forward):
        def find(timeline, event):
            wanted = {name: event[name] for name in ("lane", "context") if event[name] is not None}
            return timeline.find(wanted, event["event"], is_forward)

        self.search(find, "%s instruction of this thread" % ("later" if is_forward else "earlier"))
