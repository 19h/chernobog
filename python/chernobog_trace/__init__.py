"""Execution recordings of the current database, as the Chernobog plugin reads them.

The plugin in C++ reads recordings and answers questions about them. This package asks
the questions and shows the answers. It changes neither the database nor a recording.

Scripts begin with TraceSession.current(). The other modules are for the windows.
"""

from .question import (
    DamagedRecording,
    InvalidQuestion,
    NoRecording,
    NotLoaded,
    NotMapped,
    PluginMissing,
    TraceCancelled,
    TraceError,
    Unavailable,
    ask,
)
from .session import Comparison, Recording, State, TraceSession

__all__ = [
    "Comparison",
    "DamagedRecording",
    "InvalidQuestion",
    "NoRecording",
    "NotLoaded",
    "NotMapped",
    "PluginMissing",
    "Recording",
    "State",
    "TraceCancelled",
    "TraceError",
    "TraceSession",
    "Unavailable",
    "ask",
]
