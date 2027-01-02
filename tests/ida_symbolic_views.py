"""Check the views of functions that are made in the background.

The input is any program for which Hex-Rays has a decompiler. The probe opens a view of every
function, some at the same time, and decompiles others meanwhile. It measures how long each call
keeps IDA busy. The texts have to be the same as those of chernobog_symbolic, which waits for them.

CHERNOBOG_SYMBOLIC_FUNCTIONS can have the addresses of some functions, separated by commas. They
are opened one after the other, and nothing else happens meanwhile.

CHERNOBOG_SYMBOLIC_REPORT is a file for the measured times, as JSON.
"""

import difflib
import json
import os
import re
import time

import ida_auto
import ida_expr
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_loader
import ida_pro
import idautils

# Functions that are open at the same time.
AT_ONCE = 8
# Longer than each of them takes.
SECONDS = 300

failures = []


def check(condition, what):
    if not condition:
        failures.append(what)
        print("[chernobog][symbolic] FAIL: " + what)
    return condition


def ask(expression):
    """The answer, and how many seconds it took without reading it."""
    result = ida_expr.idc_value_t()
    start = time.monotonic()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    used = time.monotonic() - start
    if error:
        raise RuntimeError("%s: %s" % (expression, error))
    return json.loads(result.c_str()), used


class View:
    def __init__(self, address, options=""):
        self.address = address
        self.start = time.monotonic()
        answer, self.open_time = ask(
            "chernobog_symbolic_open(%#x, %s)" % (address, json.dumps(options))
        )
        if "error" in answer:
            raise RuntimeError("%#x: %s" % (address, answer["error"]))
        self.number, self.name = answer["view"], answer["name"]
        # The longest call, when each version was there, and what it was.
        self.longest = 0
        self.versions = []
        self.status = None

    def look(self):
        """Whether the work goes on."""
        self.status, used = ask("chernobog_symbolic_status(%d)" % self.number)
        self.longest = max(self.longest, used)
        if self.status["version"] != len(self.versions):
            self.versions.append((self.status["detail"], time.monotonic() - self.start))
        return self.status["working"]

    def read(self, page=1000):
        text, addresses = [], []
        while len(text) < self.status["lines"]:
            answer, used = ask(
                'chernobog_symbolic_lines(%d, "{\\"from\\": %d, \\"count\\": %d}")'
                % (self.number, len(text), page)
            )
            self.longest = max(self.longest, used)
            if not check(answer["lines"] and answer["from"] == len(text), "the next lines"):
                break
            for line in answer["lines"]:
                text.append("    " * line["indent"] + "".join(part[1] for part in line["tokens"]))
                addresses.append(line["address"])
        return text, addresses

    def find(self, **options):
        answer, used = ask(
            "chernobog_symbolic_find(%d, %s)" % (self.number, json.dumps(json.dumps(options)))
        )
        self.longest = max(self.longest, used)
        return answer

    def formulas(self, **options):
        more = ", %s" % json.dumps(json.dumps(options)) if options else ""
        answer, used = ask("chernobog_symbolic_formulas(%d%s)" % (self.number, more))
        self.longest = max(self.longest, used)
        return answer

    def close(self):
        answer, used = ask("chernobog_symbolic_close(%d)" % self.number)
        check("error" not in answer, "%s can be closed" % self.name)
        self.longest = max(self.longest, used)


def decompile_something(functions, count):
    try:
        ida_hexrays.decompile(functions[count % len(functions)], flags=ida_hexrays.DECOMP_NO_CACHE)
    except ida_hexrays.DecompilationFailure:
        pass


def test_functions(functions, at_once):
    report, waiting, working, count = [], list(functions), [], 0
    while waiting or working:
        while waiting and len(working) < at_once:
            working.append(View(waiting.pop(0)))
        if at_once == 1:
            time.sleep(0.02)
        else:
            count += 1
            decompile_something(functions, count)
        for view in list(working):
            if view.look():
                late = time.monotonic() - view.start > SECONDS
                if not check(not late, "%s has an end" % view.name):
                    working.remove(view)
                continue
            working.remove(view)
            # The one before can have been too early for the last version.
            view.look()
            if not check(view.versions, "%s has a text: %s" % (view.name, view.status)):
                continue
            check("problem" not in view.status, "%s: %s" % (view.name, view.status.get("problem")))
            text, addresses = view.read()
            test_find(view, text, addresses)
            formulas = test_formulas(view, text, addresses)
            waited, used = ask('chernobog_symbolic(%#x, "{\\"formulas\\": true}")' % view.address)
            check(waited["addresses"] == addresses, "%s has the same addresses" % view.name)
            # A limit for the time can leave out different things.
            if view.status["detail"] == "complete" == waited["detail"]:
                check(
                    waited["formulas"] == formulas,
                    "%s has the same formulas as with waiting" % view.name,
                )
                difference = list(difflib.ndiff(waited["text"].splitlines(), text))
                changes = [line for line in difference if line[0] != " "]
                check(
                    not changes, "%s has the same text as with waiting: %s" % (view.name, changes)
                )
            view.close()
            report.append(
                {
                    "name": view.name,
                    "versions": view.versions,
                    "lines": len(text),
                    "open": view.open_time,
                    "longest": view.longest,
                    "waited": used,
                    "milliseconds": view.status["milliseconds"],
                }
            )
    return report


def nearest_line(addresses, address):
    """The first line of an instruction, or of the last one before it."""
    known = [each for each in addresses if each is not None and each <= address]
    return addresses.index(max(known)) if known else None


def test_find(view, text, addresses):
    """Places in a text are those that somebody finds who reads all of it."""
    numbers = [None if each is None else int(each, 16) for each in addresses]
    heads = list(idautils.FuncItems(view.address))
    for address in [0, *heads[:: len(heads) // 50 + 1], ida_idaapi.BADADDR]:
        found = view.find(address="%#x" % address)
        check(
            found["line"] == nearest_line(numbers, address)
            and found["version"] == view.status["version"],
            "%s: the line for %#x is %s" % (view.name, address, found),
        )
    small = [line.lower() for line in text]
    for words in ("return", "RETURN", "v1 = ", view.name, "no such words"):
        lines = [number for number, line in enumerate(small) if words.lower() in line]
        for start in (0, len(text) // 2, len(text) - 1):
            below = next((line for line in lines if line >= start), None)
            above = next((line for line in reversed(lines) if line <= start), None)
            found = [
                view.find(text=words, backward=backward, **{"from": start})["line"]
                for backward in (False, True)
            ]
            check(
                found == [below, above],
                "%s: %s from line %d is in %s" % (view.name, words, start, found),
            )
        ends = [view.find(text=words)["line"], view.find(text=words, backward=True)["line"]]
        check(
            ends == [lines[0] if lines else None, lines[-1] if lines else None],
            "%s: the first and the last %s are in %s" % (view.name, words, ends),
        )


def has_all_brackets(text):
    """Whether every bracket outside of comments and quoted names has a second one."""
    depth = 0
    for line in text.splitlines():
        for part in re.split(r"\|[^|]*\|", line.split(";")[0]):
            for each in part:
                depth += {"(": 1, ")": -1}.get(each, 0)
                if depth < 0:
                    return False
    return depth == 0


def test_formulas(view, text, addresses):
    """All of them, and the question for some lines. What they mean is tested without IDA."""
    answer = view.formulas()
    formulas = answer["formulas"]
    check(answer["version"] == view.status["version"], "%s: the version" % view.name)
    check(has_all_brackets(formulas), "%s: the brackets of the formulas" % view.name)
    check("(set-logic QF_AUFBV)" in formulas, "%s: the logic" % view.name)
    check("(check-sat)" not in formulas, "%s: formulas without a question" % view.name)
    asked = 0
    for line in range(0, len(text), len(text) // 20 + 1):
        answer = view.formulas(line=line)
        if "error" in answer:
            # The window offers a question for every line with an address.
            check(
                answer["error"]["code"] == "invalid" and addresses[line] is None,
                "%s: nobody can ask for %s" % (view.name, text[line]),
            )
            continue
        asked += 1
        check(answer["formulas"].startswith(formulas), "%s: a question" % view.name)
        question = answer["formulas"][len(formulas) :]
        check(
            "; " + text[line].strip() in question.splitlines()
            and question.count("(check-sat)") == 1
            and has_all_brackets(question),
            "%s: the question for %s is %s" % (view.name, text[line], question),
        )
    check(asked or len(text) < 3, "%s: nobody can ask for anything" % view.name)
    return formulas


def size_of(function):
    """With the parts that are somewhere else."""
    return sum(end - start for start, end in idautils.Chunks(function))


def test_answers(functions):
    smallest = min(functions, key=size_of)
    first = View(smallest, '{"patience": 0}')
    second = View(smallest, '{"limit": 0}')
    check(second.number != first.number, "each view has its own number")
    for view in (first, second):
        while view.look():
            time.sleep(0.005)
        view.look()
    check(first.versions[-1][0] == "complete", "the last view is the full one")
    check([detail for detail, _ in second.versions] == ["quick"], "there is only a quick view")
    lines = ask("chernobog_symbolic_lines(%d)" % first.number)[0]
    check(len(lines["lines"]) == first.status["lines"], "all lines without options")
    check(lines["version"] == first.status["version"], "the version of the lines")
    after = ask('chernobog_symbolic_lines(%d, "{\\"from\\": 1000000}")' % first.number)[0]
    check(after["lines"] == [], "no lines after the end")
    answer = ask("chernobog_symbolic_cancel(%d)" % first.number)[0]
    check("error" not in answer, "work that has ended can be cancelled")
    first.look()
    check(not first.status["cancelled"] and first.status["lines"], "nothing was missing")
    first.close()
    for options in (
        {},
        {"address": "0x10", "text": "a"},
        {"address": "0x10", "from": 1},
        {"address": "0x10", "backward": True},
        {"text": 5},
        {"text": "a", "form": 1},
    ):
        answer = second.find(**options)
        check(answer.get("error", {}).get("code") == "invalid", "options of a search: %s" % options)
    check(second.find(text="")["line"] is None, "no words")
    for options in ({}, {"variable": ""}, {"variable": "no such name"}, {"variable": 1}):
        text = json.dumps(json.dumps(options))
        answer = ask("chernobog_symbolic_variable(%d, %s)" % (second.number, text))[0]
        check(answer.get("error", {}).get("code") == "invalid", "options of a name: %s" % options)
    for options in ({"line": 1 << 40}, {"line": "a"}, {"lines": 1}):
        answer = second.formulas(**options)
        check(answer.get("error", {}).get("code") == "invalid", "options of formulas: %s" % options)
    for what in ("status", "lines", "cancel", "close", "find", "variable", "formulas"):
        for number in (first.number, 0, second.number + (1 << 32)):
            option = {"find": "text", "variable": "variable"}.get(what)
            more = ', "{\\"%s\\": \\"a\\"}"' % option if option else ""
            answer = ask("chernobog_symbolic_%s(%d%s)" % (what, number, more))[0]
            check(
                answer.get("error", {}).get("code") == "invalid",
                "%s of no view %d" % (what, number),
            )
    answer = ask('chernobog_symbolic_lines(%d, "{\\"form\\": 1}")' % second.number)[0]
    check(answer["error"]["code"] == "invalid", "an option that does not exist")
    second.close()

    views = [View(smallest) for _ in range(64)]
    try:
        View(smallest)
        check(False, "there is a limit for open views")
    except RuntimeError as problem:
        check("too many" in str(problem), "why there is no other view")
    for view in views[1:]:
        view.close()
    # The last one is open, and can still be working, when the database is closed.


def test_cancel(functions):
    """The largest function ends soon, and another one can be opened at once."""
    largest = max(functions, key=size_of)
    for delay in (0, 0.02, 0.1, 0.3):
        view = View(largest)
        end = time.monotonic() + delay
        while time.monotonic() < end:
            view.look()
            time.sleep(0.005)
        ask("chernobog_symbolic_cancel(%d)" % view.number)
        start = time.monotonic()
        while view.look() and time.monotonic() < start + SECONDS:
            time.sleep(0.005)
        used = time.monotonic() - start
        check(used < 5, "%s ends %.1f s after it was cancelled" % (view.name, used))
        view.close()
        # Without an end before.
        view = View(largest)
        view.close()
        check(view.longest < 1, "%s takes %.1f s to close" % (view.name, view.longest))


def main():
    ida_auto.auto_wait()
    if not ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]):
        raise RuntimeError("the plugin cannot be loaded")
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("the decompiler is missing")
    given = os.environ.get("CHERNOBOG_SYMBOLIC_FUNCTIONS")
    functions = [int(each, 16) for each in given.split(",")] if given else []
    if not functions:
        functions = [
            address
            for address in idautils.Functions()
            if ida_funcs.get_func(address).flags & ida_funcs.FUNC_THUNK == 0
            and "error" not in ask("chernobog_symbolic_code(%#x)" % address)[0]
        ]
        # The decompiler guesses prototypes, which the texts use. After this, it knows all of them.
        for number in range(len(functions) * 2):
            decompile_something(functions, number)
    report = test_functions(functions, 1 if given else AT_ONCE)
    test_cancel(functions)
    test_answers(functions)
    longest = max(report, key=lambda each: each["longest"])
    print(
        "[chernobog][symbolic] %d views, %d failures. To open one took %.0f ms at most, and any"
        " other call %.0f ms (%s)"
        % (
            len(report),
            len(failures),
            max(each["open"] for each in report) * 1000,
            longest["longest"] * 1000,
            longest["name"],
        )
    )
    if path := os.environ.get("CHERNOBOG_SYMBOLIC_REPORT"):
        with open(path, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=1)
    if not failures:
        print("[chernobog][symbolic] PASS views in the background")
    return 1 if failures else 0


result = 1
try:
    result = main()
except Exception as problem:  # IDA would wait for an answer.
    print("[chernobog][symbolic] FAIL: %s: %s" % (type(problem).__name__, problem))
ida_pro.qexit(result)
