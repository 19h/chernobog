"""Questions to the Chernobog plugin."""

import json

import ida_expr
import ida_idaapi


class TraceError(RuntimeError):
    """Why the plugin did not answer; `code` is one of those in the documentation."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def ask(name, /, *arguments, **options):
    """The answer of chernobog_trace_NAME, with its options as keywords."""
    # IDC does not know all escapes of JSON, but takes other characters as they are.
    texts = [json.dumps(argument, ensure_ascii=False) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    value = ida_expr.idc_value_t()
    expression = "chernobog_trace_%s(%s)" % (name, ", ".join(texts))
    error = ida_expr.eval_idc_expr(value, ida_idaapi.BADADDR, expression)
    if error or value.vtype != ida_expr.VT_STR:
        raise TraceError("missing", "the Chernobog plugin is not loaded in this database")
    answer = json.loads(value.c_str())
    if "error" in answer:
        raise TraceError(answer["error"]["code"], answer["error"]["message"])
    return answer
