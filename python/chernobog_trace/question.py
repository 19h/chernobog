"""Questions to the plugin, as Python functions."""

import json

import ida_expr
import ida_idaapi


class TraceError(RuntimeError):
    """Why the plugin did not answer; `code` is one of those in the documentation."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class InvalidQuestion(TraceError, ValueError):
    """An option is wrong or missing."""


class NoRecording(TraceError, LookupError):
    """There is no such recording in this database."""


class NotLoaded(TraceError):
    """The recording is still being loaded."""


class TraceCancelled(TraceError):
    """The question was cancelled, by the user or by a progress callback."""


class Unavailable(TraceError):
    """The recording has nothing about this, such as values of registers."""


class NotMapped(TraceError):
    """The recording has no program that belongs to this database for certain."""


class DamagedRecording(TraceError):
    """The file is not a recording, or a part of it is damaged."""


class PluginMissing(TraceError):
    """The Chernobog plugin is not loaded in this database."""


KINDS = {
    "invalid": InvalidQuestion,
    "no-recording": NoRecording,
    "loading": NotLoaded,
    "cancelled": TraceCancelled,
    "unavailable": Unavailable,
    "unmapped": NotMapped,
    "ambiguous": NotMapped,
    "stale": NotMapped,
    "damaged": DamagedRecording,
    "missing": PluginMissing,
}


def make_error(code, message):
    return KINDS.get(code, TraceError)(code, message)


def ask(name, /, *arguments, **options):
    """The answer of chernobog_trace_NAME, with its options as keywords."""
    return call("chernobog_trace_" + name, arguments, options)


def ask_view(name, /, *arguments, **options):
    """The same for chernobog_symbolic_NAME, which is about what functions do."""
    return call("chernobog_symbolic_" + name, arguments, options)


def call(function, arguments, options):
    # IDC does not know all escapes of JSON, but takes other characters as they are.
    texts = [json.dumps(argument, ensure_ascii=False) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    value = ida_expr.idc_value_t()
    expression = "%s(%s)" % (function, ", ".join(texts))
    error = ida_expr.eval_idc_expr(value, ida_idaapi.BADADDR, expression)
    if error or value.vtype != ida_expr.VT_STR:
        raise make_error("missing", "the Chernobog plugin is not loaded in this database")
    answer = json.loads(value.c_str())
    if "error" in answer:
        raise make_error(answer["error"]["code"], answer["error"]["message"])
    return answer
