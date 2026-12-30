"""Which notes about a recording the pseudocode shows.

This is loaded with IDA, so it only imports what it needs when it is used.
"""

from .question import TraceError, ask

# Names of the modes, and titles for people.
MODES = (
    ("off", "None"),
    ("minimal", "How often lines ran"),
    ("standard", "Results and values"),
    ("detailed", "Everything, with places and events"),
    ("historical", "The past of the current event"),
)


class Notes:
    """Chooses the notes. Those about the past follow the current event.

    `module` has `find_hub`, which knows the recordings and this event.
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
        except TraceError as error:
            explain(str(error))
            return
        if answer["problem"]:
            explain(answer["problem"]["message"])

    def show(self, mode):
        from .state_window import current_state

        if mode != "historical":
            return ask("annotations", 0, mode=mode)
        number, _, event = current_state(self.module.find_hub())
        return ask("annotations", number, mode=mode, event=event["event"])

    def follow_soon(self):
        self.pause.start()

    def follow(self):
        """Shows the past of another event if the notes are about the past."""
        if self.mode() == "historical":
            try:
                self.show("historical")
            except TraceError:
                # The notes stay as they were, and the windows tell why.
                pass
