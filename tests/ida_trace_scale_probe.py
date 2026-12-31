"""Measure questions about a long recording in IDA.

CHERNOBOG_TRACE_PROBE names a file that tests/trace_scale_acceptance.py has written, with JSON:

recording  The file to attach. Without it, the database must have one already.
select     Options of `chernobog_trace_select` for it, or nothing.
rounds     How often each question is asked, each time about another place.
functions  Of how many random functions the notes are asked for.
busiest    Of how many functions that ran most the pseudocode is shown with notes.
save       Whether to save the database at the end.
answers    The file for the results.

The results have the milliseconds of each question, and how much memory the process uses before
the recording is attached and at the end.
"""

import json
import os
import random
import time
import traceback

import ida_auto
import ida_expr
import ida_hexrays
import ida_idaapi
import ida_loader
import ida_pro

STACK_POINTERS = ("rsp", "esp", "sp", "x2", "r13")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def ask(name, *arguments, **options):
    texts = [json.dumps(argument) for argument in arguments]
    if options:
        options = {member.rstrip("_"): value for member, value in options.items()}
        texts.append(json.dumps(json.dumps(options)))
    result = ida_expr.idc_value_t()
    expression = "chernobog_trace_%s(%s)" % (name, ", ".join(texts))
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    require(not error, "%s: %s" % (expression, error))
    answer = json.loads(result.c_str())
    require("error" not in answer, "%s: %s" % (expression, answer.get("error")))
    return answer


def memory():
    """Kilobytes in memory that belong to the process alone, and those of files."""
    sizes = {}
    try:
        with open("/proc/self/status", encoding="utf-8") as file:
            for line in file:
                name, _, value = line.partition(":")
                if name in ("RssAnon", "RssFile"):
                    sizes[name] = int(value.split()[0])
    except OSError:
        pass
    return sizes


class Measured:
    def __init__(self):
        self.times = {}

    def once(self, name, work):
        start = time.perf_counter()
        result = work()
        self.times.setdefault(name, []).append(1000 * (time.perf_counter() - start))
        return result


def attach(order, measured):
    """Attaches the recording, or finds the one that the database has."""

    def load():
        if order.get("recording"):
            ask("import", order["recording"])
        rows = ask("list")["rows"]
        require(len(rows) == 1, "%d recordings are attached" % len(rows))
        status = ask("status", rows[0]["recording"], wait=600000)
        require(status["status"] == "ready", "the recording is %s" % status["status"])
        return status

    status = measured.once("open", load)
    if order.get("select"):
        ask("select", status["recording"], **order["select"])
        status = ask("status", status["recording"], wait=600000)
    require(status["mapping"] in ("verified", "manual"), "the program is " + status["mapping"])
    return ask("list")["rows"][0]["instructions"]


def decompiled(functions, wanted):
    """Some of the functions that have a pseudocode, which the decompiler now remembers."""
    found = []
    for row in functions:
        if len(found) == wanted:
            break
        failure = ida_hexrays.hexrays_failure_t()
        if ida_hexrays.decompile(int(row["address"], 0), failure, 0):
            found.append(row["address"])
    return found


def ask_all(order, measured, events):
    source = random.Random(5)
    functions = measured.once("coverage", lambda: ask("coverage", 0, functions=True))["rows"]
    require(functions, "nothing of the program has run")
    lowest, highest = (int(functions[at]["address"], 0) for at in (0, -1))
    source.shuffle(functions)
    before = memory()
    some = decompiled(functions, order["functions"])
    functions.sort(key=lambda row: -row["executions"])
    busiest = decompiled(functions, order["busiest"])
    require(some and busiest, "no function that ran can be decompiled")
    # What the decompiler needs is not a matter of recordings.
    decompiler = {name: size - before[name] for name, size in memory().items()}

    for turn in range(order["rounds"]):
        event = source.randrange(events)
        if turn % 2:
            # Any instruction of the program, which is mostly one that ran a few times.
            start = "%#x" % source.randrange(lowest, highest + 1)
            rows = ask("coverage", 0, from_=start, limit=1)["rows"]
            # The last function can have run without its first instructions.
            rows = rows or ask("coverage", 0, limit=1)["rows"]
            place = {"address": rows[0]["address"]}
        else:
            # What ran at a random moment, which is mostly one that ran very often.
            ran = ask("events", 0, from_=source.randrange(events), limit=1)["rows"][0]
            place = {"recorded_address": ran["address"]}
        measured.once("count", lambda: ask("events", 0, count=True, limit=0, **place))
        measured.once("next", lambda: ask("events", 0, from_=event, limit=1, **place))
        measured.once("previous", lambda: ask("events", 0, before=event, limit=1, **place))
        measured.once("events", lambda: ask("events", 0, from_=event, limit=100))
        ask_state(measured, event)
    for mode in ("standard", "historical"):
        ask_notes(measured, mode, some)
    show_notes(measured, busiest)
    return {"functions": len(functions), "decompiler": decompiler}


def ask_state(measured, event):
    registers = measured.once("registers", lambda: ask("registers", 0, event=event))["rows"]
    known = {row["register"]: row["before"] for row in registers}
    pointer = next((known[name] for name in STACK_POINTERS if known.get(name)), None)
    if not pointer:
        return
    place = {"event": event, "recorded_address": pointer}
    measured.once("memory", lambda: ask("memory", 0, size=256, **place))
    place.update(uses="write", before=event, limit=1)
    measured.once("last write", lambda: ask("memory", 0, size=8, **place))
    measured.once("callers", lambda: ask("calls", 0, at=event))


def ask_notes(measured, mode, functions):
    for function in functions:
        options = {"function": function, "mode": mode}
        if mode == "historical":
            ran = ask("events", 0, address=function, limit=1)["rows"]
            options["event"] = ran[0]["event"] if ran else 0
        measured.once("notes, " + mode, lambda: ask("notes", 0, **options))


def show_notes(measured, functions):
    """Writes pseudocode with notes as windows do it. For code that ran millions of times, the
    values are counted while the text is shown without them, and then they are kept."""
    ask("annotations", 0, mode="standard")
    for name in ("busiest code, first", "busiest code"):
        for function in functions:
            text = ida_hexrays.decompile(int(function, 0))
            measured.once("pseudocode of " + name, text.refresh_func_ctext)
            require("// " in "".join(line.line for line in text.get_pseudocode()), "no notes")
    ask("annotations", 0, mode="off")


def main():
    with open(os.environ["CHERNOBOG_TRACE_PROBE"], encoding="utf-8") as file:
        order = json.load(file)
    ida_auto.auto_wait()
    require(ida_hexrays.init_hexrays_plugin(), "no decompiler")
    before, measured = memory(), Measured()
    events = attach(order, measured)
    facts = ask_all(order, measured, events)
    results = {"times": measured.times, "before": before, "after": memory(), **facts}
    if order.get("save"):
        # The recordings belong to this path.
        path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        require(ida_loader.save_database(path, 0), "the database cannot be saved")
        results["database"] = path
    with open(order["answers"], "w", encoding="utf-8") as file:
        json.dump(results, file)
    print("[chernobog][trace] PASS %d instructions" % events)


code = 1
try:
    main()
    code = 0
except BaseException:  # noqa: BLE001 - the log must show every failure
    traceback.print_exc()
    print("[chernobog][trace] FAIL")
ida_pro.qexit(code)
