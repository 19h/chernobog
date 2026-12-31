"""Which notes about a recording the pseudocode shows.

This is loaded with IDA, so it only imports what it needs when it is used.
"""

from .question import TraceError, ask

# Names of the modes, titles for people, and what they show.
ACTIVE = "Show what the active recording tells about the lines of functions"
MODES = (
    ("off", "None", "Show functions without notes about recordings"),
    ("minimal", "How often lines ran", ACTIVE),
    ("standard", "Results and values", ACTIVE),
    ("detailed", "Everything, with places and events", ACTIVE),
    ("historical", "The past of the current event", ACTIVE),
    (
        "differential",
        "Differences between recordings",
        "Show what differs between the sides of Compare Recordings, or between the active "
        "recording and the next one",
    ),
)
NO_OTHER = (
    "Another recording of this program is needed to compare the active one with. To compare "
    "parts of one recording, choose them in the window Compare Recordings."
)


class Notes:
    """Chooses the notes. Those about the past follow the current event, and those about
    differences follow the window that compares recordings.

    `module` has `find_hub`, which knows the recordings and this event, and `comparison`,
    which is that window or nothing.
    """

    def __init__(self, module):
        from PySide6 import QtCore

        self.module = module
        # Somebody who holds a key in the timeline does not wait for each event.
        self.pause = QtCore.QTimer()
        self.pause.setSingleShot(True)
        self.pause.setInterval(150)
        self.pause.timeout.connect(self.follow)

    @staticmethod
    def mode():
        """The mode that is used now."""
        try:
            return ask("annotations")["mode"]
        except TraceError:
            return "off"

    def choose(self, mode):
        from .actions import explain

        try:
            answer = self.show(mode)
        except (TraceError, ValueError) as error:
            explain(str(error))
            return
        if answer["problem"]:
            explain(answer["problem"]["message"])

    def show(self, mode):
        """Throws ValueError when something is missing that the mode needs."""
        from .state_window import current_state

        if mode == "historical":
            number, _, event = current_state(self.module.find_hub())
            return ask("annotations", number, mode=mode, event=event["event"])
        if mode == "differential":
            number, options = self.sides()
            return ask("annotations", number, mode=mode, **options)
        return ask("annotations", 0, mode=mode)

    def sides(self):
        """The first recording to compare, and the options for all others."""
        from .comparison import default_sides, make_question

        window = self.module.comparison
        if window is not None and not window.is_closed:
            return window.chosen_sides()
        hub = self.module.find_hub()
        hub.refresh()
        first, second = default_sides(hub.rows, hub.active())
        if second is None:
            raise ValueError(NO_OTHER)
        return make_question(([first], [second]), ())

    def follow_soon(self):
        self.pause.start()

    def follow(self):
        """Shows the past of another event if the notes are about the past."""
        self.follow_in("historical")

    def follow_sides(self):
        """Compares what the window does if the notes are about differences."""
        self.follow_in("differential")

    def follow_in(self, mode):
        if self.mode() == mode:
            try:
                self.show(mode)
            except (TraceError, ValueError):
                # The notes stay as they were, and the windows tell why.
                pass
