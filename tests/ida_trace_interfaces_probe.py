"""Ask the same questions with IDC functions and with the typed Python interface.

CHERNOBOG_TRACE_PROBE names a file that tests/trace_interfaces_acceptance.py has written, with
JSON:

package     The directory of the Python package.
recordings  The files to attach. They get the numbers 1, 2 and so on.
questions   Each one has the name of a function without `chernobog_trace_`, its arguments, an
            object with its options, and the same question as a Python expression. This can use
            `session`, `recording` (the first one), and `base`, which is where the database has
            the first byte of the program. The option `address` is an offset from it.
answers     The file for the answers: for each question, those of the function and of the
            expression. `rows` of the latter are the parts of the answers that the plugin has
            sent, and `members` has what the objects tell. A question that was refused has
            `error` with `code` and `message` instead.
"""

import json
import os
import sys
import time
import traceback

import ida_auto
import ida_expr
import ida_idaapi
import ida_nalt
import ida_pro
import idautils


def ask(name, arguments, options):
    texts = [json.dumps(argument) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    result = ida_expr.idc_value_t()
    expression = "chernobog_trace_%s(%s)" % (name, ", ".join(texts))
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    if error:
        raise AssertionError("%s: %s" % (expression, error))
    return json.loads(result.c_str())


def evaluate(expression, names):
    from chernobog_trace import TraceError

    try:
        return to_json(eval(expression, dict(names)))
    except TraceError as problem:
        return {"error": {"code": problem.code, "message": str(problem)}}


def to_json(value):
    """What an expression gives, as something that a file can have."""
    from chernobog_trace import records, session

    if isinstance(value, session.Rows):
        value = list(value)
    if isinstance(value, session.Memory):
        value = value.runs
    if isinstance(value, session.Registers):
        return dict(value)
    if isinstance(value, (list, tuple)) and all(isinstance(row, records.Row) for row in value):
        members = [{name: getattr(row, name) for name in row.members()} for row in value]
        return {"rows": [row.row for row in value], "members": members}
    return value


def main():
    with open(os.environ["CHERNOBOG_TRACE_PROBE"], encoding="utf-8") as file:
        order = json.load(file)
    sys.path.insert(0, order["package"])
    from chernobog_trace import TraceSession

    ida_auto.auto_wait()
    # With types, the plugin knows how many arguments functions have. Nothing else does.
    for function in idautils.Functions():
        ida_nalt.del_tinfo(function)
    session = TraceSession.current()
    recordings = [session.attach(path, temporary=True) for path in order["recordings"]]
    base = ida_nalt.get_imagebase()
    names = {"session": session, "recording": recordings[0], "base": base}
    answers = []
    for name, arguments, options, expression in order["questions"]:
        if "address" in options:
            options["address"] = "%#x" % (base + options["address"])
        begin = time.monotonic()
        found = ask(name, arguments, options)
        middle = time.monotonic()
        typed = evaluate(expression, names)
        times = [middle - begin, time.monotonic() - middle]
        answers.append({"idc": found, "python": typed, "times": times})
    with open(order["answers"], "w", encoding="utf-8") as file:
        json.dump(answers, file, default=lambda data: data.hex())
    print("[chernobog][trace] PASS %d questions" % len(answers))


code = 1
try:
    main()
    code = 0
except BaseException:  # noqa: BLE001 - the log must show every failure
    traceback.print_exc()
    print("[chernobog][trace] FAIL")
ida_pro.qexit(code)
