"""Execution recordings of the current database, as the Chernobog plugin reads them.

The plugin in C++ reads recordings and answers questions about them. This package asks
the questions and shows the answers. It changes neither the database nor a recording.
"""

from .question import TraceError, ask

__all__ = ["TraceError", "ask"]
