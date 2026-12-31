#!/usr/bin/env python3
"""Ask chernobog-trace, the IDC functions and the Python interface the same questions.

    python3 tests/trace_interfaces_acceptance.py --tool chernobog-trace --idat FILE
        --plugin FILE (--rax DIRECTORY | PROGRAM RECORDING [RECORDING])

All of them have to give the same answers. The questions are about the instructions, calls and
memory that the first recording has. The second one is compared with it. With --rax, the script
makes a small program and records it twice.

The plugin also tells where the database has something, and what the database knows about it.
These members are the only ones that the answers of chernobog-trace may lack.
"""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

from trace_acceptance import Lab, equal, require, run_ida

# What only the plugin can tell, besides members that begin with `database_`.
ONLY_FACTS = {"recording", "status", "file", "mapping", "program", "recordings", "addresses"}
ONLY_FACTS |= {"a_recordings", "b_recordings", "spaces", "invocation", "show", "runs"}
ONLY_MEMBERS = {"code", "matching", "parameter", "type", "argument", "arguments", "result"}
# The exit status when the recording does not have what a question is about.
UNAVAILABLE = 4


# ---- Answers ----


def ask_tool(lab, command, *options):
    parts = [lab.arguments.tool, command, *options, "--format", "json", "--no-cache"]
    result = subprocess.run([str(part) for part in parts], capture_output=True, timeout=120)
    message = result.stderr.decode().strip()
    if result.returncode == UNAVAILABLE:
        return {"error": {"code": "unavailable", "message": message}}
    equal(result.returncode, 0, "the status of %s\n%s" % (" ".join(map(str, parts)), message))
    return json.loads(result.stdout)


def check_refusal(question, tool, plugin, typed):
    """Everybody refuses a question for the same reason, or nobody does."""
    answers = {"chernobog-trace": tool, "the plugin": plugin, "Python": typed}
    refusals = {
        name: answer["error"]
        for name, answer in answers.items()
        if isinstance(answer, dict) and "error" in answer
    }
    if not refusals:
        return False
    equal(set(refusals), set(answers), "%s: who refuses it, %r" % (question, refusals))
    equal(typed["error"], plugin["error"], question + ": the reason in Python")
    equal(plugin["error"]["code"], tool["error"]["code"], question + ": the reason")
    # The tool also names itself and the file.
    message = plugin["error"]["message"]
    require(tool["error"]["message"].endswith(message), "%s: %r" % (question, refusals))
    return True


def check_same(place, tool, plugin, others=ONLY_MEMBERS):
    """The plugin tells everything that the tool does, and more only about the database."""
    if isinstance(tool, dict) and isinstance(plugin, dict):
        for name, value in tool.items():
            check_same("%s, %s" % (place, name), value, plugin.get(name, "nothing"))
        more = {name for name in plugin if name not in tool and not name.startswith("database_")}
        equal(more - others, set(), place + ": what only the plugin has")
    elif isinstance(tool, list) and isinstance(plugin, list):
        equal(len(plugin), len(tool), place + ": how many there are")
        for number, values in enumerate(zip(tool, plugin)):
            check_same("%s %d" % (place, number), *values)
    else:
        equal(plugin, tool, place)


def check_python(question, plugin, typed):
    """The objects of Python have the same rows, and their members are what these say."""
    if not isinstance(typed, dict) or "members" not in typed:
        wanted = plugin.get("count", plugin) if isinstance(typed, int) else plugin
        if isinstance(typed, dict):
            wanted = {name: plugin.get(name, "missing") for name in typed}
        equal(typed, wanted, question + " in Python")
        return
    equal(typed["rows"], plugin["rows"], question + ": rows in Python")
    for row, members in zip(typed["rows"], typed["members"]):
        for name, value in members.items():
            # A member of the row with the same name has the same meaning. Only places have two:
            # `address` is that of the database, if the row has one.
            source = "database_" + name if "database_" + name in row else name
            if name.startswith("recorded_"):
                source = name[len("recorded_") :]
                if "instruction" in row and source == "address":
                    source = "instruction"
            if source not in row or isinstance(row[source], (dict, list)):
                continue
            wanted = row[source]
            if isinstance(value, int) and isinstance(wanted, str):
                wanted = int(wanted, 0)
            equal(value, wanted, "%s: %s in Python" % (question, name))


# ---- Questions ----


class Questions:
    """Questions for the tool, for a function of IDC and for Python."""

    def __init__(self, recording, other):
        self.recording, self.other = recording, other
        self.tool, self.plugin = [], []

    def add(self, options, name, arguments, plugin, expression):
        self.tool.append([str(option) for option in options])
        self.plugin.append([name, arguments, plugin, expression])

    def ask(self, options, plugin, expression):
        """A question about the first recording. The first option is the command."""
        command, *rest = options
        self.add([command, self.recording, *rest], command, [1], plugin, expression)

    def compare(self, options, plugin, expression):
        """A question about both recordings."""
        options = ["compare", self.recording, self.other, *options]
        self.add(options, "compare", [1], {"against": 2, **plugin}, expression)


def find_places(lab, recording):
    """Something in the recording that is worth a question."""
    program = next(row for row in ask_tool(lab, "modules", recording)["rows"] if row["program"])
    image = program["module"]
    options = ["--module", image]
    code = ask_tool(lab, "coverage", recording, *options)["rows"]
    count = ask_tool(lab, "events", recording, "--count")["count"]
    # Calls, and accesses of memory in the middle of the run.
    calls = ask_tool(lab, "events", recording, *options, "--type", "call", "--limit", 50)["rows"]
    middle = [*options, "--from", count // 2, "--limit", 200]
    events = ask_tool(lab, "events", recording, *middle)["rows"] or calls
    require(code and calls, "the recording has no calls of the program")
    # Without accesses of memory, everybody has to refuse questions about it.
    used = [row for row in events if row["accesses"]] or events
    used = used[len(used) // 2]
    return SimpleNamespace(
        memory=int((used["accesses"] or [{"address": program["base"]}])[0]["address"], 16),
        image=image,
        hot=int(max(code, key=lambda row: row["executions"])["offset"], 16),
        count=count,
        call=calls[len(calls) // 2],
        event=events[len(events) // 2]["event"],
        used=used,
    )


def make_questions(lab, recording, other):
    places = find_places(lab, recording)
    questions = Questions(recording, other)
    ask = questions.ask

    # What it is.
    questions.add(["modules", recording], "modules", [1], {}, "recording.modules()")
    questions.add(["contexts", recording], "contexts", [1], {}, "recording.contexts()")
    questions.add(["spaces", recording], "contexts", [1], {}, "recording.spaces()")
    questions.add(["windows", recording], "windows", [1], {}, "recording.windows()")

    # Events, of all code and of the program.
    image, hot = places.image, hex(places.hot)
    ask(["events", "--limit", 1500], {"limit": 1500}, "recording.events(limit=1500)")
    ask(["events", "--count"], {"count": True}, "recording.events().count()")
    for kind in ("call", "return", "conditional-jump", "indirect-call", "system-call", "mapped"):
        ask(
            ["events", "--type", kind, "--limit", 300],
            {"type": kind, "limit": 300},
            "recording.events(type=%r, limit=300)" % kind,
        )
    ask(
        ["events", "--module", image, "--address", hot, "--limit", 300],
        {"module": image, "recorded_address": hot, "limit": 300},
        "recording.events(module=%d, recorded_address=%s, limit=300)" % (image, hot),
    )
    ask(
        ["events", "--module", image, "--address", hot, "--count"],
        {"address": places.hot, "count": True},
        "recording.events(address=base + %s).count()" % hot,
    )
    part = places.event, places.event + 40
    ask(
        ["events", "--events", "%d:%d" % part],
        {"events": "%d:%d" % part},
        "recording.events(events=range(%d, %d))" % part,
    )
    ask(
        ["events", "--before", places.event, "--limit", 60],
        {"before": places.event, "limit": 60},
        "list(reversed(recording.events(events=range(%d), limit=60)))[::-1]" % places.event,
    )

    # Coverage. An image has offsets as addresses.
    ask(
        ["coverage", "--module", image, "--first", "--limit", 2500],
        {"module": image, "first": True, "limit": 2500},
        "recording.coverage(module=%d, first=True, limit=2500)" % image,
    )
    ask(
        ["coverage", "--module", image, "--ranges", "--limit", 2500],
        {"module": image, "ranges": True, "limit": 2500},
        "recording.coverage(module=%d, limit=2500).ranges()" % image,
    )

    # The state at an event, and what values something had.
    for event in (0, places.event, places.used["event"], places.count - 1):
        ask(
            ["registers", "--event", event],
            {"event": event},
            "recording.ask('registers', event=%d)" % event,
        )
    event, begin = places.used["event"], places.memory & ~15
    memory = {"event": event, "recorded_address": hex(begin)}
    for moment in ("before", "after"):
        ask(
            ["memory", "--event", event, "--address", "%#x:%#x" % (begin, begin + 64)]
            + ["--after"] * (moment == "after"),
            {**memory, "size": 64, "moment": moment},
            "recording.state_at(%d).memory(recorded_address=%d, size=64, after=%r)"
            % (event, begin, moment == "after"),
        )
    ask(
        ["memory", "--event", event, "--address", "%#x:%#x" % (begin, begin + 16)]
        + ["--uses", "all", "--limit", 200],
        {**memory, "size": 16, "uses": "all", "limit": 200},
        "recording.state_at(%d).uses(recorded_address=%d, size=16, limit=200)" % (event, begin),
    )
    for place in ("next", "sp", "read", "write-address"):
        where = places.used["module"], places.used["offset"]
        ask(
            ["values", "--module", where[0], "--address", where[1], "--of", place, "--limit", 100],
            {"module": where[0], "recorded_address": where[1], "of": place, "limit": 100},
            "recording.values(None, %r, module=%d, recorded_address=%r, limit=100)"
            % (place, *where),
        )
        ask(
            ["values", "--module", where[0], "--address", where[1], "--of", place]
            + ["--history", "--limit", 100],
            {"module": where[0], "recorded_address": where[1], "of": place}
            | {"history": True, "limit": 100},
            "recording.value_history(None, %r, module=%d, recorded_address=%r, limit=100)"
            % (place, *where),
        )

    # Calls, texts, allocations and code.
    ask(["calls"], {}, "recording.calls()")
    ask(
        ["calls", "--at", places.event],
        {"at": places.event},
        "recording.state_at(%d).callers()" % places.event,
    )
    ask(
        ["calls", "--by", 1, "--limit", 200],
        {"by": 1, "limit": 200},
        "recording.calls(by=1, limit=200)",
    )
    ask(
        ["calls", "--count", "--limit", 500],
        {"count": True, "limit": 500},
        "recording.call_counts(limit=500)",
    )
    ask(
        ["calls", "--module", image, "--address", hot, "--limit", 100],
        {"module": image, "recorded_address": hot, "limit": 100},
        "recording.calls(module=%d, recorded_address=%s, limit=100)" % (image, hot),
    )
    ask(["strings", "--limit", 300], {"limit": 300}, "recording.strings(limit=300)")
    ask(
        ["strings", "--least", 8, "--complete", "--lifetime", "--limit", 100],
        {"least": 8, "complete": True, "lifetime": True, "limit": 100},
        "recording.strings(least=8, complete=True, lifetime=True, limit=100)",
    )
    ask(["allocations", "--limit", 500], {"limit": 500}, "recording.allocations(limit=500)")
    ask(["code", "--limit", 300], {"limit": 300}, "recording.code_versions(limit=300)")
    ask(
        ["code", "--unchanged", "--limit", 300],
        {"unchanged": True, "limit": 300},
        "recording.code_versions(unchanged=True, limit=300)",
    )

    if not other:
        return questions
    questions.compare([], {}, "session.compare(1, 2).summary()")
    questions.compare(["--show", "images"], {"show": "images"}, "session.compare(1, 2).images()")
    tables = ("code", "branches", "calls", "functions", "values", "memory")
    for table in (*tables, "strings", "consensus", "path"):
        questions.compare(
            ["--show", table, "--limit", 200],
            {"show": table, "limit": 200},
            "session.compare(1, 2).%s(limit=200)" % table,
        )
    return questions


def check(lab, program, recording, other):
    questions = make_questions(lab, recording, other)
    order, answers = lab.place / "questions.json", lab.place / "answers.json"
    package = Path(__file__).resolve().parents[1] / "python"
    recordings = [str(path) for path in (recording, other) if path]
    order.write_text(
        json.dumps(
            {
                "package": str(package),
                "recordings": recordings,
                "questions": questions.plugin,
                "answers": str(answers),
            }
        )
    )
    # What a recording has does not depend on that analysis, which takes long in a kernel.
    fast = {"CHERNOBOG_IDA_ANALYSIS": 0}
    program = SimpleNamespace(path=program)
    run_ida(lab, program, "ida_trace_interfaces_probe.py", order, "interfaces", fast)
    rows, refused, problems = 0, 0, []
    for tool, plugin, answer in zip(
        questions.tool, questions.plugin, json.loads(answers.read_text())
    ):
        question = "%s %s" % (plugin[0], json.dumps(plugin[2]))
        found = answer["idc"]
        try:
            wanted = ask_tool(lab, *tool)
            if check_refusal(question, wanted, found, answer["python"]):
                refused += 1
                continue
            if tool[0] == "spaces":
                # The function tells both at once.
                found = {"schema": found["schema"], "rows": found["spaces"], "next": None}
            rows += len(found.get("rows", []))
            check_python(question, found, answer["python"])
            if "images" in tool:
                # The database tells the plugin which image is the program.
                for row in (*wanted["rows"], *found["rows"]):
                    row["match"] = None if row["program"] else row["match"]
            if tool[0] == "allocations":
                # The database can have names of functions that the recording does not have.
                known = [row for row in found["functions"] if row in wanted["functions"]]
                found["functions"] = known
            check_same(question, wanted, found, ONLY_FACTS)
        except AssertionError as problem:
            problems.append(str(problem))
    require(not problems, "\n".join(["the answers differ", *problems]))
    print("same: %d questions with %d rows, %d refused" % (len(questions.tool), rows, refused))


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--tool", type=Path, required=True, help="chernobog-trace")
    parser.add_argument("--idat", type=Path, required=True, help="IDA without windows")
    parser.add_argument("--plugin", type=Path, required=True, help="the plugin")
    parser.add_argument("--rax", type=Path, help="directory with rax-user")
    parser.add_argument("files", type=Path, nargs="*", help="a program and its recordings")
    arguments = parser.parse_args()
    if bool(arguments.rax) == bool(arguments.files) or len(arguments.files) not in (0, 2, 3):
        parser.error("either --rax or a program with one or two recordings is needed")
    with tempfile.TemporaryDirectory() as place:
        if arguments.files:
            lab = SimpleNamespace(arguments=arguments, place=Path(place))
            program, recording, *others = [path.resolve() for path in arguments.files]
            check(lab, program, recording, others[0] if others else None)
        else:
            lab = Lab(arguments, Path(place))
            recordings = [lab.record(program) for program in lab.reveals]
            check(lab, lab.reveals[0].path, *recordings)


if __name__ == "__main__":
    main()
