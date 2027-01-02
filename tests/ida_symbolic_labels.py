"""Check the labels of views, which come from the recordings that are attached.

The input is a program that ran in the recordings of CHERNOBOG_SYMBOLIC_RECORDINGS. Their paths
are separated by colons, or by semicolons in Windows.

The probe opens a view of every function that somebody called, and asks for labels. It counts
calls and instructions again with the functions for recordings, which do not know anything about
views. Then it asks for labels from some of the recordings, gives parameters a value, and ends the
work at different times.

CHERNOBOG_SYMBOLIC_FUNCTIONS can have the addresses of some functions, separated by commas.

CHERNOBOG_SYMBOLIC_REPORT is a file for the measured times and the numbers of labels, as JSON.
"""

import collections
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

# Longer than each function takes.
SECONDS = 300
STAGES = [None, "counted", "followed", "searched"]
# How a refuted assumption about a register begins.
KEEPS = "a call keeps "
# So many of each view are compared with recordings.
VARIABLES = 12
# Inputs with more different values are not compared.
MOST_VALUES = 5000
# A register has whole bytes.
BITS = {"bool": 8, "u8": 8, "u16": 16, "u32": 32, "u64": 64, "u128": 128}

failures = []
longest = {}


def check(condition, what):
    if not condition:
        failures.append(what)
        if len(failures) <= 40:
            print("[chernobog][symbolic] FAIL: " + what)
    return condition


def ask(name, *arguments, **options):
    """The answer of chernobog_NAME."""
    texts = ["%#x" % each if isinstance(each, int) else json.dumps(each) for each in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    expression = "chernobog_%s(%s)" % (name, ", ".join(texts))
    result = ida_expr.idc_value_t()
    start = time.monotonic()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    longest[name] = max(longest.get(name, 0), time.monotonic() - start)
    if error:
        raise RuntimeError("%s: %s" % (expression, error))
    return json.loads(result.c_str())


def ask_well(name, *arguments, **options):
    answer = ask(name, *arguments, **options)
    if "error" in answer:
        raise RuntimeError("%s%s: %s" % (name, arguments, answer["error"]["message"]))
    return answer


def number_of(text):
    return int(text, 16)


class View:
    def __init__(self, address, **options):
        self.start = time.monotonic()
        answer = ask_well("symbolic_open", address, **options)
        self.address, self.number, self.name = address, answer["view"], answer["name"]
        self.stages = []
        # When the last text was there, and then each stage, for the first labels.
        self.times = {}
        self.status = None

    def label(self, **options):
        self.stages = []
        return ask_well("symbolic_label", self.number, **options)

    def look(self):
        """Whether the work goes on."""
        self.status = ask_well("symbolic_status", self.number)
        labels = self.status["labels"]
        used = round((time.monotonic() - self.start) * 1000)
        if not self.status["working"]:
            self.times.setdefault("text", used)
        if labels and labels["stage"] and (labels["stage"], labels["version"]) not in self.stages:
            self.stages.append((labels["stage"], labels["version"]))
            # One before it can be over between two looks.
            for stage in STAGES[1 : STAGES.index(labels["stage"]) + 1]:
                self.times.setdefault(stage, used)
        return self.status["working"] or bool(labels and labels["working"])

    def wait(self):
        end = time.monotonic() + SECONDS
        while self.look():
            if not check(time.monotonic() < end, "%s has an end" % self.name):
                return False
            time.sleep(0.002)
        return True

    def read(self):
        lines = []
        while len(lines) < self.status["lines"]:
            answer = ask_well("symbolic_lines", self.number, **{"from": len(lines)})
            check(
                answer["label_version"]
                == (self.status["labels"]["version"] if self.status["labels"] else 0),
                "%s: the version of the labels" % self.name,
            )
            lines += answer["lines"]
        return lines

    def close(self):
        ask_well("symbolic_close", self.number)


def text_of(line):
    return "".join(token[1] for token in line["tokens"])


def list_kept_registers(lines):
    """Those that called functions have to keep, as the text says in front of the function."""
    start = "// Assumed: called functions keep "
    for line in lines:
        text = text_of(line)
        if text.startswith(start):
            return re.split(", | and ", text[len(start) : -1])
    return []


def count_calls(recordings):
    """Of every function. One that another function jumps to can have more."""
    counts = collections.Counter()
    for each in recordings:
        place = 0
        while place is not None:
            answer = ask_well(
                "trace_calls", each, count=True, everything=True, limit=5000, **{"from": place}
            )
            place = answer["next"]
            for row in answer["rows"]:
                for target in {row["database_address"], row["database_reached"]}:
                    if target:
                        counts[number_of(target)] += row["count"]
    return counts


def count_executions(recordings, address, known):
    """In all recordings together."""
    if address not in known:
        known[address] = sum(
            ask_well("trace_events", each, address=address, count=True, everything=True)["count"]
            for each in recordings
        )
    return known[address]


def check_lines(view, lines, recordings, calls, known):
    """Compares the labels with the functions for recordings. How many of each there are."""
    counts = collections.Counter()
    function = ida_funcs.get_func(view.address)
    header = None
    for place, line in enumerate(lines):
        label = line.get("label")
        if not label:
            continue
        what = "%s, line %d, %s" % (view.name, place, text_of(line)[:60])
        counts[label["label"]] += 1
        if header is None:
            header = label
            executed = count_executions(recordings, view.address, known)
            check(
                calls <= label.get("count", 0) <= executed and label.get("exact"),
                "%s: %s instead of %d calls" % (what, label, calls),
            )
            counts["calls"] += label.get("count", 0)
        if label["label"] == "recorded":
            if check(label["recording"] in recordings, what + ": which recording"):
                event = ask_well(
                    "trace_events",
                    label["recording"],
                    everything=True,
                    limit=1,
                    **{"from": label["event"]},
                )["rows"][0]
                check(
                    event["event"] == label["event"]
                    and event["database_address"]
                    and ida_funcs.func_contains(function, number_of(event["database_address"])),
                    "%s: event %d is not in the function: %s" % (what, label["event"], event),
                )
            if line["address"]:
                executed = count_executions(recordings, number_of(line["address"]), known)
                # A block can be there more than once, and then each line has a part of them. An
                # instruction that repeats itself is a loop in the text, without an exact count.
                check(
                    label["count"] <= executed or not label["exact"],
                    "%s: %d times, but the instruction at %s only %d times"
                    % (what, label["count"], line["address"], executed),
                )
                counts["equal"] += label["count"] == executed
                counts["compared"] += 1
        elif label["label"] == "proved" and line["address"] and header is not label:
            # Or it was somebody else, such as another copy of the same instruction.
            executed = count_executions(recordings, number_of(line["address"]), known)
            counts["proved and executed"] += executed != 0
        elif label["label"] == "unknown":
            check(label.get("reason"), what + ": nobody says why it is unknown")
    return counts


def check_variables(view, lines, recordings, known):
    """Recordings have the values of variables where the view says so."""
    counts = collections.Counter()
    names = []
    for line in lines:
        names += [token[1] for token in line["tokens"] if token[0] == "variable"]
    names = list(dict.fromkeys(names))
    for name in names[:: len(names) // VARIABLES + 1]:
        answer = ask_well("symbolic_variable", view.number, variable=name)
        what = "%s, %s" % (view.name, name)
        places = [*answer["set"], *answer["used"]]
        check(
            answer["version"] == view.status["version"]
            and all(name in text_of(lines[place]) for place in places)
            and (answer["type"] or answer["kind"] == "frame"),
            "%s: %s" % (what, answer),
        )
        counts["variables"] += 1
        counts["variables, " + answer["kind"]] += 1
        for source in answer["sources"]:
            is_given = source["of"] and ":" not in source["of"] and source["of"] != "write"
            check(
                set(source["lines"]) <= set(answer["set"]) and bool(source["lines"]) != is_given,
                "%s: lines of %s" % (what, source),
            )
            if not source["of"]:
                counts["places without a name"] += 1
                continue
            executed = count_executions(recordings, number_of(source["address"]), known)
            found = seen = 0
            for each in recordings:
                place = {"address": source["address"], "of": source["of"]}
                values = ask("trace_values", each, everything=True, **place)
                if "error" in values:
                    message = values["error"]["message"]
                    # Only some recordings have them.
                    is_usual = "no vector registers" in message or 'no register "zmm' in message
                    if check(is_usual, "%s: %s" % (what, message)):
                        counts["places that a recording does not have"] += 1
                    continue
                found += values["known"]
                # Another function can have returned there, and not all of them return.
                seen += values["known"] + values["unknown"] + values["absent"]
                if values["known"] and len(answer["sources"]) == 1:
                    limit = 1 << BITS.get(answer["type"].strip(), 512)
                    numbers = [int(row["value"], 16) for row in values["rows"]]
                    check(max(numbers) < limit, "%s: %s in %s" % (what, max(numbers), answer))
            check(seen <= executed, "%s: %d values at %s" % (what, seen, source))
            counts["places with a value"] += found != 0
            counts["places that did not run"] += executed == 0
            counts["places without a known value"] += bool(executed and not found)
    return counts


def test_function(address, recordings, calls):
    view = View(address)
    try:
        answer = view.label()
        check(
            answer["recordings"] == recordings and answer["omitted"] == [],
            "%s: it uses other recordings: %s" % (view.name, answer),
        )
        if not view.wait():
            return None
        labels = view.status["labels"]
        check(
            labels["stage"] == "searched" and "problem" not in labels,
            "%s: labels without an end: %s" % (view.name, labels),
        )
        stages = [STAGES.index(stage) for stage, _ in view.stages]
        check(stages == sorted(stages), "%s: another order, %s" % (view.name, view.stages))
        lines = view.read()
        known = {}
        counts = check_lines(view, lines, recordings, calls, known)
        counts.update(check_variables(view, lines, recordings, known))
        evidence = ask_well("symbolic_evidence", view.number)
        check(
            evidence["version"] == labels["version"] and evidence["stage"] == "searched",
            "%s: evidence of other labels" % view.name,
        )
        check(
            [each["recording"] for each in evidence["recordings"]] == recordings
            and sum(each["calls"] for each in evidence["recordings"]) == counts["calls"],
            "%s: evidence of other recordings" % view.name,
        )
        for each in evidence["recordings"]:
            check(
                each["wrong"] == 0
                and not each["problems"]
                and not each["refuted_steps"]
                and "problem" not in each,
                "%s contradicts recording %d: %s"
                % (view.name, each["recording"], json.dumps(each)[:600]),
            )
            counts["values"] += each["equal"]
            counts["followed"] += each["followed"]
            # It can be wrong, and then nothing is said about the rest of the call.
            for assumption in each["refuted_assumptions"]:
                if assumption["text"].startswith(KEEPS):
                    check(
                        assumption["text"][len(KEEPS) :] in list_kept_registers(lines),
                        "%s does not say that %s" % (view.name, assumption["text"]),
                    )
                print(
                    "[chernobog][symbolic] labels: %s, recording %d, event %d: it is not so that %s"
                    % (view.name, each["recording"], assumption["event"], assumption["text"])
                )
                counts["refuted assumptions"] += 1

        # Each recording alone has a part of the calls. Without any, there are only inputs.
        total = 0
        for chosen in [[each] for each in recordings] + [[]]:
            version = view.status["labels"]["version"]
            answer = view.label(recordings=chosen)
            check(
                answer["recordings"] == chosen and not answer["omitted"],
                "%s: %s instead of %s" % (view.name, answer, chosen),
            )
            if not view.wait():
                return None
            check(view.status["labels"]["version"] > version, "%s: no new labels" % view.name)
            others = view.read()
            check(
                [text_of(line) for line in others] == [text_of(line) for line in lines],
                "%s: the text depends on the recordings" % view.name,
            )
            first = next((line["label"] for line in others if "label" in line), {})
            total += first.get("count", 0)
            if not chosen:
                recorded = [line for line in others if line.get("label", {}).get("count")]
                check(not recorded, "%s: recorded without a recording" % view.name)
                # What a recording shows is possible.
                for line, other in zip(lines, others):
                    if line.get("label", {}).get("label") == "recorded":
                        check(
                            other["label"]["label"] in ("proved", "unknown"),
                            "%s: recorded, but without it %s" % (view.name, other["label"]),
                        )
                        counts["predicted"] += other["label"]["label"] == "proved"
                        counts["recorded before"] += 1
        check(
            total == counts["calls"],
            "%s: %d calls, and %d in all parts" % (view.name, counts["calls"], total),
        )
        return dict(counts), dict(view.times, lines=len(lines), name=view.name)
    finally:
        view.close()


def list_values(address, register, recordings):
    """How often a register had each value when an instruction began, or nothing."""
    counts = collections.Counter()
    for each in recordings:
        place = {"address": address, "of": register}
        answer = ask("trace_values", each, everything=True, limit=MOST_VALUES, **place)
        if "error" in answer or answer["distinct"] > MOST_VALUES or answer["unknown"]:
            return None
        for row in answer["rows"]:
            counts[number_of(row["value"])] += row["count"]
    return counts


def check_fixed(address, recordings, calls, name, place, value, count):
    """A view for one value of a parameter has the calls with it. `count` can be missing."""
    view = View(address, fixed=[dict(place, value=value)])
    what = "%s with %s = %#x" % (view.name, name, value)
    try:
        view.label()
        if not view.wait():
            return 0
        check("problem" not in view.status, "%s: %s" % (what, view.status.get("problem")))
        lines = view.read()
        text = [text_of(line) for line in lines]
        check(
            any(line.startswith("// Fixed at the start: %s = " % name) for line in text[:4]),
            "%s: nobody says so: %s" % (what, text[:4]),
        )
        # The first line can have it, and then somebody can choose another value.
        answer = ask("symbolic_variable", view.number, variable=name)
        check(
            (
                answer["error"]["code"] == "invalid"
                if "error" in answer
                else not answer["used"]
                and answer["kind"] == "parameter"
                and answer["input"] == place
            ),
            "%s: the variable is still there: %s" % (what, answer),
        )
        stages = [stage for stage, _ in view.stages]
        check("counted" not in stages and "searched" in stages, "%s: %s" % (what, stages))
        rows = ask_well("symbolic_evidence", view.number)["recordings"]
        found = sum(each["calls"] for each in rows)
        rest = sum(each["calls_with_other_values"] for each in rows)
        check(
            not any(each["calls_without_values"] or each["problems"] for each in rows)
            and not any(each["refuted_steps"] for each in rows),
            "%s: %s" % (what, json.dumps(rows)[:600]),
        )
        label = next(line["label"] for line in lines if "label" in line)
        if all(each["has_all_calls"] for each in rows):
            check(
                found + rest == calls and (count is None or found == count),
                "%s: %d calls with it and %d others, not %s of %d"
                % (what, found, rest, count, calls),
            )
            wanted = ("recorded", found) if found else ("proved", None)
            check(
                (label["label"], label.get("count")) == wanted and label.get("exact", True),
                "%s: the start is %s" % (what, label),
            )
        if not found:
            check(
                not any(line.get("label", {}).get("label") == "recorded" for line in lines),
                "%s: a recorded line without a call" % what,
            )
        return 1
    finally:
        view.close()


def test_fixed(address, recordings, calls):
    """Views for some values of the parameters. How many there were."""
    view = View(address)
    if not view.wait():
        return 0
    names = {token[1] for line in view.read() for token in line["tokens"] if token[0] == "variable"}
    answers = [ask_well("symbolic_variable", view.number, variable=name) for name in sorted(names)]
    view.close()
    done = 0
    for answer in answers:
        place = answer.get("input")
        check(
            (place is not None) == (answer["kind"] == "parameter"),
            "%s: %s comes from the caller, or not" % (view.name, answer),
        )
        # Nobody has to wait long for other views, either.
        if not place or "register" not in place or done >= 4 or view.times["text"] > 1000:
            continue
        values = list_values(address, place["register"], recordings)
        if not values:
            continue
        # Or it is a part of the same call.
        is_known = sum(values.values()) == calls
        most = values.most_common()
        for value, count in dict([most[0], most[-1]]).items():
            count = count if is_known else None
            done += check_fixed(address, recordings, calls, answer["variable"], place, value, count)
        unused = next(each for each in range(100, MOST_VALUES + 200) if each not in values)
        unused %= 1 << place["bytes"] * 8
        if unused not in values:
            check_fixed(address, recordings, calls, answer["variable"], place, unused, 0)
    return done


def test_wrong_values(address):
    """Values that an input cannot have, and why."""
    register = {"register": "rdi", "value": 1}
    for wanted, text in (
        ([{}], "needs one of"),
        ([dict(register, slot=8)], "needs one of"),
        ([{"register": "rdi"}], "either"),
        ([dict(register, points_to="0x1000")], "either"),
        ([dict(register, always=True)], "always"),
        ([{"register": "edi", "bytes": 8, "value": 1}], "has 4 bytes"),
        ([{"address": address, "value": 1}], "from 1 to 8"),
        ([{"address": address, "value": 1, "bytes": 9}], "from 1 to 8"),
        ([{"register": "dil", "value": 256}], "does not fit into 1 byte"),
        ([{"register": "edi", "points_to": address}], "64 bits"),
        ([{"register": "rsp", "value": 1}], "stack pointer"),
        ([{"register": "nothing", "value": 1}], "nothing"),
        ([{"slot": 0, "bytes": 8, "value": 1}], "only the caller"),
        ([dict(register, form=2)], "form"),
        ([register, {"register": "di", "value": 1}], "already"),
        (5, "a list of objects"),
    ):
        answer = ask("symbolic_open", address, fixed=wanted)
        check(
            answer.get("error", {}).get("code") == "invalid" and text in answer["error"]["message"],
            "a wrong value, %s: %s" % (wanted, answer),
        )
        if "view" in answer:
            ask_well("symbolic_close", answer["view"])
    # It can be in the answer with the whole text, too.
    answer = ask_well("symbolic", address, fixed=register)
    check("// Fixed at the start: " in answer["text"], "a value for the whole text")


def test_ends(address, recordings):
    """Nothing waits for labels that nobody wants."""
    for delay in (None, 0, 0.001, 0.003, 0.01, 0.05):
        view = View(address)
        view.label()
        if delay is not None:
            end = time.monotonic() + delay
            view.look()
            while time.monotonic() < end:
                view.look()
            ask_well("symbolic_cancel", view.number)
            start = time.monotonic()
            while view.look() and time.monotonic() < start + SECONDS:
                time.sleep(0.001)
            check(time.monotonic() - start < 5, "labels go on after they were cancelled")
            # There can be others afterwards.
            view.label(recordings=recordings[:1])
            view.wait()
            labels = view.status["labels"]
            if view.status["version"] != 0:
                check(labels["stage"] == "searched", "no labels after others were cancelled")
            else:
                check(labels is None, "labels without a text: %s" % labels)
        view.close()


def test_answers(address, recordings):
    view = View(address)
    while view.look():
        time.sleep(0.002)
    check(view.status["labels"] is None, "labels that nobody wants")
    lines = view.read()
    check(not any("label" in line for line in lines), "lines with labels that nobody wants")
    evidence = ask_well("symbolic_evidence", view.number)
    check("stage" not in evidence and evidence["version"] == 0, "evidence that nobody wants")
    for options, text in (
        ({"recordings": [999]}, "recording 999 is not there"),
        ({"recordings": recordings + [0]}, "recording 0 is not there"),
        ({"recording": 1}, "recording"),
    ):
        answer = ask("symbolic_label", view.number, **options)
        check(
            answer.get("error", {}).get("code") == "invalid" and text in answer["error"]["message"],
            "a wrong option: %s" % answer,
        )
    check(not view.look() and view.status["labels"] is None, "a wrong option starts something")
    # Only one call for each recording, and no time for a search.
    view.label(calls=1, limit=0)
    view.wait()
    evidence = ask_well("symbolic_evidence", view.number)
    check(evidence["stage"] == "searched", "no labels without time")
    view.close()
    for name in ("label", "evidence"):
        answer = ask("symbolic_" + name, view.number)
        check(answer.get("error", {}).get("code") == "invalid", name + " of a view that is closed")


def main():
    ida_auto.auto_wait()
    if not ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]):
        raise RuntimeError("the plugin cannot be loaded")
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("the decompiler is missing")
    recordings = []
    for path in os.environ["CHERNOBOG_SYMBOLIC_RECORDINGS"].split(os.pathsep):
        number = ask_well("trace_import", path, temporary=True)["recording"]
        state = ask_well("trace_status", number, wait=120000)
        if state["status"] != "ready":
            raise RuntimeError("%s is not loaded: %s" % (path, state))
        recordings.append(number)
    called = count_calls(recordings)
    given = os.environ.get("CHERNOBOG_SYMBOLIC_FUNCTIONS")
    functions = [int(each, 16) for each in given.split(",")] if given else idautils.Functions()
    calls = {
        address: called[address]
        for address in functions
        if called[address]
        and not ida_funcs.get_func(address).flags & ida_funcs.FUNC_THUNK
        and "error" not in ask("symbolic_code", address)
    }
    if not calls:
        raise RuntimeError("no recording has a call of a function of this program")
    longest.clear()
    report, waits = {}, {}
    for address, count in calls.items():
        result = test_function(address, recordings, count)
        if result is not None:
            report["%#x" % address], waits["%#x" % address] = result
            # Here, a jump to the start can be a call, too.
            result[0]["fixed values"] = test_fixed(address, recordings, result[0]["calls"])
    smallest = min(calls, key=lambda each: ida_funcs.get_func(each).size())
    largest = max(calls, key=lambda each: ida_funcs.get_func(each).size())
    test_ends(largest, recordings)
    test_answers(smallest, recordings)
    test_wrong_values(smallest)
    total = collections.Counter()
    for counts in report.values():
        total.update(counts)
    times = {name: round(used * 1000) for name, used in sorted(longest.items())}
    print(
        "[chernobog][symbolic] labels of %d functions with %d calls, %d failures: %s"
        % (len(report), sum(calls.values()), len(failures), dict(total))
    )
    print("[chernobog][symbolic] labels: the longest calls in milliseconds: %s" % times)
    for stage in ["text"] + STAGES[1:]:
        used = sorted((each.get(stage, 0), each["name"]) for each in waits.values())
        if used:
            print(
                "[chernobog][symbolic] labels: %s after %d ms in the middle, and %d ms at most, %s"
                % (stage, used[len(used) // 2][0], used[-1][0], used[-1][1])
            )
    if path := os.environ.get("CHERNOBOG_SYMBOLIC_REPORT"):
        with open(path, "w", encoding="utf-8") as file:
            json.dump({"functions": report, "milliseconds": times, "waits": waits}, file, indent=1)
    check(total["recorded"] and total["proved"], "no labels of each kind")
    if not failures:
        print("[chernobog][symbolic] PASS labels of views")
    return 1 if failures else 0


result = 1
try:
    result = main()
except Exception as problem:  # IDA would wait for an answer.
    print("[chernobog][symbolic] FAIL: %s: %s" % (type(problem).__name__, problem))
ida_pro.qexit(result)
