"""Change a database in IDA, and see that no claim about its old state is left.

CHERNOBOG_TRACE_PROBE names a file that tests/trace_claims_acceptance.py has written, with JSON:

recording   The file to attach.
sum, guard  Functions with an expression that is rewritten, and with a condition that is
            always false. Like all places, they are offsets from the first byte of the program.
result      The instruction that has the result of the expression.
condition   The jump that tests the condition.
jump        A function with an indirect jump at `transfer`, which goes to `target`.
"""

import json
import os
import traceback

import ida_auto
import ida_bytes
import ida_expr
import ida_funcs
import ida_idaapi
import ida_name
import ida_nalt
import ida_pro
import ida_segment
import ida_undo


def ask(name, arguments, options):
    texts = [json.dumps(argument) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    result = ida_expr.idc_value_t()
    expression = "chernobog_trace_%s(%s)" % (name, ", ".join(texts))
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    answer = {"error": error} if error else json.loads(result.c_str())
    if "error" in answer:
        raise AssertionError("%s: %s" % (expression, answer["error"]))
    return answer


class Desk:
    def __init__(self, order):
        self.order = order

    def place(self, name):
        return ida_nalt.get_imagebase() + self.order[name]

    def claims(self, *functions, **options):
        """What the claims about functions say, by their address and source."""
        chosen = {"function": ["%#x" % self.place(name) for name in functions]} if functions else {}
        rows = ask("consistency", [1], {**chosen, **options})["rows"]
        base = ida_nalt.get_imagebase()
        return {
            (int(row["database_address"], 16) - base, row["source"]): (row["result"], row["says"])
            for row in rows
        }

    def results(self, *functions, **options):
        return {key: result for key, (result, _) in self.claims(*functions, **options).items()}

    def examined(self):
        """The functions for which it is known what was examined first."""
        rows = ask("priority", [], {"limit": 1000})["rows"]
        base = ida_nalt.get_imagebase()
        return sorted({int(row["function"], 16) - base for row in rows})


def equal(found, wanted, message):
    if found != wanted:
        raise AssertionError("%s: %s instead of %s" % (message, found, wanted))


def check(order):
    desk = Desk(order)
    rewritten = {(order["result"], "expression rewriting"): "corroborated"}
    removed = {(order["condition"], "bogus control flow"): "corroborated"}
    referenced = {(order["transfer"], "references"): "corroborated"}
    decompiled = {**rewritten, **removed}
    both = sorted((order["sum"], order["guard"]))
    ask("priority", [], {"mode": "observed", "deterministic": True})

    equal(desk.results(), referenced, "claims without the decompiler")
    equal(desk.examined(), [], "the order before something was decompiled")
    equal(desk.results("sum", "guard", decompile=True), decompiled, "claims of the decompiler")
    equal(desk.results(), {**decompiled, **referenced}, "all claims")
    equal(desk.examined(), both, "the order in two functions")

    # Names of today are shown.
    ida_name.set_name(desk.place("target"), "somewhere")
    says = desk.claims("jump")[order["transfer"], "references"][1]
    equal(says, "always goes on at somewhere", "a claim after a new name")

    # Another place for the program: nothing of the old addresses is left.
    base = ida_nalt.get_imagebase()
    equal(ida_segment.rebase_program(0x10000, ida_segment.MSF_FIXONCE), 0, "a new base")
    ida_auto.auto_wait()
    equal(ida_nalt.get_imagebase(), base + 0x10000, "the new base")
    # The recording is compared with the program again.
    equal(ask("status", [1], {"wait": 60000})["mapping"], "verified", "the recording")
    equal(desk.results(), referenced, "claims after the program was moved")
    equal(desk.examined(), [], "the order after the program was moved")
    equal(desk.results("sum", "guard", decompile=True), decompiled, "new claims at the new place")
    equal(desk.examined(), both, "the order at the new place")

    # A change of the bytes makes all conclusions doubtful. This one turns the condition around.
    condition = desk.place("condition")
    ida_undo.create_undo_point("chernobog_test", "patch")
    ida_bytes.patch_byte(condition, 0x74)
    ida_auto.auto_wait()
    equal(desk.results(), referenced, "claims after a patch")
    equal(desk.examined(), [], "the order after a patch")
    # Another instruction ran there. What it did says nothing about this one.
    patched = {**rewritten, (order["condition"], "bogus control flow"): "incomparable"}
    equal(desk.results("sum", "guard", decompile=True), patched, "claims about patched code")
    if not ida_undo.perform_undo():
        raise AssertionError("the patch cannot be undone")
    ida_auto.auto_wait()
    equal(ida_bytes.get_byte(condition), 0x75, "the byte after undo")
    equal(desk.results(), referenced, "claims after undo")
    equal(desk.examined(), [], "the order after undo")
    equal(desk.results("sum", "guard", decompile=True), decompiled, "claims as before the patch")

    # Another boundary only concerns its own function.
    function = ida_funcs.get_func(desk.place("guard"))
    if not ida_funcs.set_func_end(function.start_ea, desk.place("condition") + 2):
        raise AssertionError("the function cannot be shortened")
    ida_auto.auto_wait()
    equal(desk.results("sum"), rewritten, "claims about another function")
    equal(desk.results("guard"), {}, "claims about a function with another boundary")
    equal(desk.examined(), [order["sum"]], "the order after a function has another boundary")

    # Nothing can be compared without a recording, but the claims are still there.
    count = len(ask("consistency", [1], {"export": True})["claims"])
    ask("detach", [1], {})
    equal(len(ask("consistency", [0], {"export": True})["claims"]), count, "claims without it")
    try:
        ask("consistency", [1], {})
    except AssertionError as error:
        if "no-recording" not in str(error):
            raise
    else:
        raise AssertionError("an answer about a recording that is not attached")

    # Without a recording, there is only the usual order, and the reason for that.
    ask(
        "consistency",
        [0],
        {"function": "%#x" % desk.place("guard"), "decompile": True, "export": True},
    )
    answer = ask("priority", [], {"function": "%#x" % desk.place("guard")})
    equal(answer["omitted"], ["no recording is attached"], "why recordings have no say")
    equal((answer["prioritized"], bool(answer["checks"])), (0, True), "the order without them")
    equal(ask("priority", [], {"mode": "off"})["mode"], "off", "the mode at the end")


def main():
    with open(os.environ["CHERNOBOG_TRACE_PROBE"], encoding="utf-8") as file:
        order = json.load(file)
    ida_auto.auto_wait()
    ask("import", [order["recording"]], {"temporary": True})
    ask("status", [1], {"wait": 60000})
    check(order)
    print("[chernobog][trace] PASS changes of the database")


code = 1
try:
    main()
    code = 0
except BaseException:  # noqa: BLE001 - the log must show every failure
    traceback.print_exc()
    print("[chernobog][trace] FAIL")
ida_pro.qexit(code)
