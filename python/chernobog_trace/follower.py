"""Lets the windows about recordings show what the cursor of a window with code is on.

This is loaded with IDA, so it only imports what it needs when it is used.
"""

from types import SimpleNamespace

import ida_kernwin
import ida_registry

from .question import TraceError, ask
from .texts import sentence
from .trail import Trail

# Windows that show code of the database.
CODE_WINDOWS = (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE)
# Where IDA keeps the choice of the user.
KEY, VALUE = "Chernobog", "FollowCursor"


def read_choice():
    """Whether the user wants the windows to follow."""
    return ida_registry.reg_read_bool(VALUE, True, KEY)


def store_choice(is_wanted):
    ida_registry.reg_write_bool(VALUE, is_wanted, KEY)


class CursorHooks(ida_kernwin.View_Hooks):
    """Tells when a cursor in code was moved, or when somebody clicked where it is."""

    def __init__(self, callback):
        super().__init__()
        self.callback = callback

    def view_loc_changed(self, view, _now, _was):
        self.tell(view)

    def view_curpos(self, view):
        self.tell(view)

    def tell(self, view):
        if ida_kernwin.get_widget_type(view) in CODE_WINDOWS:
            self.callback()


class Follower:
    """Follows the cursor of the window that has the focus.

    `windows` has `open_windows`, those that are about recordings, and `check_following`, which
    marks the action. The windows get what the cursor is on, and `hub` the event at which it ran.
    """

    # Functions that the cursor passes before the windows follow it.
    MOST_STEPS = 8

    def __init__(self, hub, windows):
        from PySide6 import QtCore

        self.hub = hub
        self.windows = windows
        # Somebody who holds a key does not wait for each line, and a second click can follow.
        self.pause = QtCore.QTimer()
        self.pause.setSingleShot(True)
        self.pause.setInterval(120)
        self.pause.timeout.connect(self.follow)
        # Where the cursor was in other functions since then: addresses with their functions.
        self.steps = []
        self.trail = None
        # What the trail ends with: a recording, an event, and which part of it is used.
        self.end = None
        # What the windows show already.
        self.done = None
        self.is_busy = False
        self.hooks = CursorHooks(self.wake)
        self.hooks.hook()
        hub.following_changed.connect(self.switch)

    def close(self):
        self.pause.stop()
        self.hooks.unhook()

    def switch(self, is_wanted):
        """After the user has switched it on or off."""
        self.windows.check_following(is_wanted)
        self.done = None
        self.wake()

    # ---- The cursor ----

    def wake(self):
        """After every move of a cursor."""
        if not self.hub.follows_cursor or not self.hub.widgets:
            return
        from . import places

        if places.is_showing_code:
            return
        self.add_step(ida_kernwin.get_screen_ea())
        self.pause.start()

    def add_step(self, address):
        """Remembers from where somebody goes on to another function."""
        from .places import function_at

        function = function_at(address)
        if self.steps and self.steps[-1][1] == function:
            self.steps.pop()
        self.steps.append((address, function))
        del self.steps[: -self.MOST_STEPS]

    @staticmethod
    def spot():
        """What the cursor is on, with the type of its window, or nothing."""
        from .actions import Spot

        widget = ida_kernwin.get_current_widget()
        kind = ida_kernwin.BWN_UNKNOWN if widget is None else ida_kernwin.get_widget_type(widget)
        if kind not in CODE_WINDOWS:
            return kind, None
        address = ida_kernwin.get_screen_ea()
        return kind, Spot(SimpleNamespace(cur_ea=address, widget_type=kind, widget=widget))

    # ---- Following ----

    def follow(self):
        """Shows what the cursor is on, unless the windows do that already."""
        from PySide6 import QtCore, QtWidgets

        is_selecting = QtWidgets.QApplication.mouseButtons() != QtCore.Qt.MouseButton.NoButton
        # While a question takes long, IDA still calls timers.
        windows = self.windows.open_windows()
        if self.is_busy or is_selecting or any(window.is_asking for window in windows):
            self.pause.start()
            return
        steps, self.steps = self.steps, []
        current = self.hub.current_event()
        kind, spot = self.spot()
        if current is None:
            windows = [window for window in windows if not window.needs_recording]
        if not self.hub.follows_cursor or not windows or spot is None:
            return
        if (spot.key(), current, self.hub.selection) == self.done:
            return
        self.is_busy = True
        try:
            self.show(windows, current, kind, spot, steps)
        finally:
            self.is_busy = False
        self.done = (spot.key(), self.hub.current_event(), self.hub.selection)

    def show(self, windows, current, kind, spot, steps):
        from .actions import absence_text

        row, problem = None, ""
        if spot.code is not None and current is not None:
            try:
                row = self.find(current, spot, steps)
                if row is None:
                    problem = absence_text(spot.code)
            except TraceError as error:
                problem = str(error)
        for window in windows:
            window.follow_cursor(spot, row)
        if row is not None:
            number = current[0]
            self.hub.choose_event(number, row["event"], kind)
            self.end = (number, row["event"], self.hub.selection)
        self.hub.cursor_missed.emit(sentence(problem.rstrip(".")) if problem else "")

    def find(self, current, spot, steps):
        """The execution of what the cursor is on, or nothing."""
        number, event = current

        def load(**options):
            return ask("events", number, **options)

        if (number, event, self.hub.selection) != self.end:
            # Somebody has chosen another event than the cursor.
            self.trail = self.begin(number, event)
            self.end = (number, event, self.hub.selection)
        for address, function in steps:
            if function not in (None, spot.function):
                self.trail.find(load, address, function)
        return self.trail.find(load, spot.code, spot.function)

    @staticmethod
    def begin(number, event):
        """A trail that begins with an event."""
        from .places import database_address, function_at
        from .state_window import read_state

        _, row = read_state(number, event)
        address = database_address(row)
        return Trail(row, address, function_at(address))
