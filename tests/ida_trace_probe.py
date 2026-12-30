"""Check a recording against the program that it was made from, through IDC.

The input of IDA is a program that ran in the recording that CHERNOBOG_TRACE_PROBE
names, either as the main program or as a library:

    rax-user --record run.rxt PROGRAM ARGUMENTS
    tests/run_ida_smoke.py --set CHERNOBOG_TRACE_PROBE=run.rxt PROGRAM tests/ida_trace_probe.py
"""

import bisect
import hashlib
import json
import os
import sys
import traceback

import ida_auto
import ida_bytes
import ida_expr
import ida_funcs
import ida_hexrays
import ida_idaapi
import ida_idp
import ida_lines
import ida_loader
import ida_nalt
import ida_pro
import ida_segment
import ida_ua
import idautils
import idc

sys.dont_write_bytecode = True


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def evaluate(expression):
    result = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    require(not error, "%s: %s" % (expression, error))
    return result.c_str() if result.vtype == ida_expr.VT_STR else result.num


def ask(name, /, *arguments, **options):
    """The answer to a question, with its options as keywords."""
    texts = [json.dumps(argument) for argument in arguments]
    if options:
        texts.append(json.dumps(json.dumps(options)))
    return json.loads(evaluate("chernobog_trace_%s(%s)" % (name, ", ".join(texts))))


def answer(name, /, *arguments, **options):
    result = ask(name, *arguments, **options)
    require("error" not in result, "%s: %s" % (name, result.get("error")))
    require(result["schema"] == 1, "unknown schema")
    return result


def error_of(name, /, *arguments, **options):
    return ask(name, *arguments, **options).get("error", {}).get("code")


def all_rows(name, recording, start, **options):
    """The rows of all pages."""
    rows = []
    while start is not None:
        page = answer(name, recording, **{"from": start}, **options)
        rows += page["rows"]
        start = page["next"]
    return rows


def database_digest():
    digest = hashlib.sha256()
    for number in range(ida_segment.get_segm_qty()):
        segment = ida_segment.getnseg(number)
        contents = ida_bytes.get_bytes_and_mask(segment.start_ea, segment.size())
        digest.update(contents[0] + contents[1] if contents else b"?")
    return digest.hexdigest()


def check_coverage(recording):
    """Compare the coverage with the bytes of the database, without the plugin."""
    base = ida_nalt.get_imagebase()
    rows = all_rows("coverage", recording, 0, limit=1000, first=True)
    require(rows, "the program did not run")
    codes = {}
    for row in rows:
        codes[row["code"]] = codes.get(row["code"], 0) + 1
        require(int(row["address"], 16) >= base, "an address before the program")
        require(row["matching"] <= row["executions"], "more matches than executions")
    counts = answer("coverage", recording, count=True)["coverage"]
    require(counts["addresses"] == len(rows), "the number of addresses")
    require(counts["executions"] == sum(row["executions"] for row in rows), "executions")
    require(
        {name: count for name, count in counts["code"].items() if count} == codes,
        "the counts of the code",
    )
    if counts["retired"] is not None:
        failed = answer(
            "events", recording, program=True, count=True, type=["faulted", "partial", "rewound"]
        )["count"]
        require(counts["retired"] == counts["executions"] - failed, "retired instructions")
    combined = answer("coverage", 0, recordings=[recording], count=True)
    require(combined["coverage"] == counts, "one recording as a list")
    nothing = error_of("coverage", recording, without=[recording])
    require(nothing == "invalid", "a recording without itself")
    # A few of them with their events.
    for row in rows[:: max(1, len(rows) // 40)]:
        event = answer("events", recording, address=row["address"], limit=1)["rows"][0]
        require(event["database_address"] == row["address"], "the address of an event")
        require(event["event"] == row["first"], "the first event of %s" % row["address"])
        count = answer("events", recording, address=row["address"], count=True)["count"]
        require(count == row["executions"], "the executions of %s" % row["address"])
        recorded = bytes.fromhex(event["bytes"])
        is_same = ida_bytes.get_bytes(int(row["address"], 16), len(recorded)) == recorded
        require(is_same == (event["code"] == "same"), "the code at %s" % row["address"])
    return rows, counts


def check_functions(recording, rows):
    """Compare the functions with the addresses that ran in them."""
    options = {"functions": True, "first": True, "limit": 1000}
    functions = all_rows("coverage", recording, 0, unobserved=True, **options)
    count = answer("coverage", recording, functions=True, limit=1)["functions"]
    require(len(functions) == count == ida_funcs.get_func_qty(), "the number of functions")
    executed = [int(row["address"], 16) for row in rows]
    observed = []
    for function in functions:
        start = int(function["address"], 16)
        areas = list(idautils.Chunks(start))
        inside = [
            row
            for first, end in areas
            for row in rows[bisect.bisect_left(executed, first) : bisect.bisect_left(executed, end)]
        ]
        same = [row for row in inside if row["matching"]]
        size = sum(end - first for first, end in areas)
        name = "%s of %s" % ("%s", function["address"])
        require(function["size"] == size, name % "the size")
        require(function["addresses"] == len(same), name % "addresses")
        require(function["different"] == len(inside) - len(same), name % "other code")
        require(function["executions"] == sum(row["matching"] for row in same), name % "executions")
        entry = next((row["matching"] for row in same if int(row["address"], 16) == start), 0)
        require(function["entries"] == entry, name % "entries")
        require(len(same) <= function["covered"] <= size, name % "covered bytes")
        if all(row["matching"] == row["executions"] for row in same):
            first = min((row["first"] for row in same), default=None)
            require(function["first"] == first, name % "the first event")
        if inside:
            observed.append(function)
    require(all_rows("coverage", recording, 0, **options) == observed, "functions that ran")
    return len(observed)


def check_overlay(recording, counts):
    """What the windows would show, which do not exist here."""
    shown = answer("overlay", recording, coverage={}, colors="first")
    require(shown["shown"] and shown["wanted"] and not shown["problem"], "the overlay is there")
    require(shown["coverage"]["addresses"] == counts["addresses"], "addresses of the overlay")
    require(shown["coverage"]["executions"] == counts["executions"], "its executions")
    require(answer("overlay") == shown, "it stays")
    require(error_of("overlay", 0, colors="red") == "invalid", "colors that do not exist")
    require(not answer("overlay", 0, off=True)["wanted"], "it is off")


def check_calls(recording):
    """Compare calls and returns with the analysis of IDA."""
    returned = 0
    # A CPU can have run another thread of the system in between, which a recording of a
    # machine does not show.
    listed = next(row for row in answer("list")["rows"] if row["recording"] == recording)
    is_program = listed["mode"] == "user"
    calls = answer("events", recording, program=True, type="call", limit=200)["rows"]
    for call in calls:
        # Another program can have the address, or the code can have changed.
        if call["code"] != "same" or call["outcome"] != "retired":
            continue
        address = int(call["database_address"], 16)
        instruction = ida_ua.insn_t()
        size = ida_ua.decode_insn(instruction, address)
        require(ida_idp.is_call_insn(instruction), "%x is no call" % address)
        following = answer(
            "events",
            recording,
            lane=call["lane"],
            context=call["context"],
            limit=1,
            **{"from": call["event"] + 1},
        )["rows"][0]
        require(following["address"] == call["target"], "the target of event %d" % call["event"])
        if call["flow"] == "call" and following["database_address"]:
            # The first operand can be the register for the return address.
            code = (ida_ua.o_near, ida_ua.o_far)
            callees = [operand.addr for operand in instruction.ops if operand.type in code]
            callee = int(following["database_address"], 16)
            require(callees == [callee], "the callee of %x" % address)
        end = answer("events", recording, return_of=call["event"])
        if not end["rows"]:
            require(end["reason"], "a missing return without a reason")
            continue
        returned += 1
        back = end["rows"][0]
        require(int(back["database_address"], 16) == address + size, "the return to %x" % address)
        require(end["certain"] == is_program, "whether the return to %x is certain" % address)
        require((end["reason"] is None) == is_program, "the reason: %s" % end["reason"])
        leaving = answer(
            "events",
            recording,
            lane=call["lane"],
            context=call["context"],
            limit=1,
            before=back["event"],
        )["rows"][0]
        if leaving["flow"] == "return":
            start = answer("events", recording, call_of=leaving["event"])
            require(start["rows"][0]["event"] == call["event"], "the call of a return")
    require(returned or not calls, "no call returned")
    return returned


def check_states(recording):
    """Check registers and memory around events of the program; return their number."""
    available = answer("status", recording)["details"]["available"]
    event = answer("events", recording, program=True, limit=1)["rows"][0]["event"]
    if "registers" not in available:
        require(error_of("registers", recording, event=event) == "unavailable", "missing registers")
        return 0
    checked = constants = 0
    rows = answer("events", recording, program=True, limit=3000)["rows"]
    for row, following in list(zip(rows, rows[1:]))[::50]:
        state = answer("registers", recording, event=row["event"])
        changed = {entry["register"]: entry["after"] for entry in state["rows"] if entry["set"]}
        require(changed == row["registers"], "changed registers of event %d" % row["event"])
        if following["event"] == row["event"] + 1 and not following["before"]:
            later = answer("registers", recording, event=following["event"])
            require(
                [entry["after"] for entry in state["rows"]]
                == [entry["before"] for entry in later["rows"]],
                "registers behind event %d" % row["event"],
            )
        checked += 1
    if "reads" not in available:
        return checked
    uses = sum(check_uses(recording, row) for row in rows[::150])
    # What the program reads from memory that it cannot write is in the database, too.
    distance = int(rows[0]["database_address"], 16) - int(rows[0]["address"], 16)
    for start in idautils.Segments():
        segment = ida_segment.getseg(start)
        if segment.perm & ida_segment.SEGPERM_WRITE or not ida_bytes.is_loaded(start):
            continue
        if segment.type == ida_segment.SEG_XTRN:
            continue
        place, end = start - distance, segment.end_ea - distance
        reads = answer("events", recording, program=True, reads="%#x:%#x" % (place, end), limit=200)
        for row in reads["rows"][::10]:
            access = next(
                access
                for access in row["accesses"]
                if access["kind"] == "read" and place <= int(access["address"], 16) < end
            )
            address, size = int(access["address"], 16) + distance, access["size"]
            memory = answer("memory", recording, event=row["event"], address=address, size=size)
            require(
                "".join(part["bytes"] or "??" * part["size"] for part in memory["rows"])
                == ida_bytes.get_bytes(address, size).hex(),
                "constant memory at %#x" % address,
            )
            require(
                all(int(part["database_address"], 16) - address < size for part in memory["rows"]),
                "where the database has this memory",
            )
            constants += 1
    print(
        "[chernobog][trace] %d states, %d constants, %d uses of memory" % (checked, constants, uses)
    )
    return checked


def check_uses(recording, row):
    """Compare what used the memory of an instruction with the events; return their number."""
    count = 0
    for access in row["accesses"][:2]:
        place = {"recorded_address": access["address"], "size": access["size"]}
        kind = access["kind"]
        found = answer("memory", recording, event=row["event"], uses=kind, limit=40, **place)
        first = int(access["address"], 16)
        options = {name: row[name] for name in ("lane", "space") if row[name] is not None}
        options[kind + "s"] = "%#x:%#x" % (first, first + access["size"])
        events = answer("events", recording, limit=40, **options)["rows"]
        same = sorted({use["event"] for use in found["rows"]})
        require(
            same == [event["event"] for event in events][: len(same)] and len(same) > 0,
            "what used the memory at %s" % access["address"],
        )
        last = answer(
            "memory",
            recording,
            event=row["event"],
            uses=kind,
            before=row["event"] + 1,
            limit=1,
            **place,
        )["rows"]
        require(
            any(
                (use["address"], use["size"], use["database_address"])
                == (access["address"], access["size"], row["database_address"])
                for use in last
            ),
            "the use of memory by event %d" % row["event"],
        )
        count += len(found["rows"])
    return count


def check_values(recording):
    """Check the values of some instructions of the program; return their number."""
    available = answer("status", recording)["details"]["available"]
    rows = answer("events", recording, program=True, limit=3000)["rows"]
    if "transitions" in available:
        for row in [row for row in rows if row["database_target"]][:200:20]:
            history = answer(
                "values",
                recording,
                address=row["database_address"],
                of="next",
                history=True,
                **{"from": row["event"], "limit": 1},
            )
            require(
                [entry["database_address"] for entry in history["rows"]]
                == [row["database_target"]],
                "the target of event %d" % row["event"],
            )
    if "registers" not in available:
        return 0
    checked = 0
    for address in sorted({row["database_address"] for row in rows})[::40]:
        register = answer("registers", recording, event=rows[0]["event"])["rows"][checked % 4]
        name = register["register"]
        values = answer("values", recording, address=address, of=name)
        counted = [values[state] for state in ("known", "unknown", "absent", "different")]
        require(
            sum(counted) == answer("events", recording, address=address, count=True)["count"],
            "the executions of %s" % address,
        )
        require(sum(row["count"] for row in values["rows"]) <= counted[0], "how often values are")
        for row in values["rows"][:3]:
            state = answer("registers", recording, event=row["first"])
            found = next(entry for entry in state["rows"] if entry["register"] == name)
            require(found["before"] == row["value"], "%s at event %d" % (name, row["first"]))
        checked += 1
    print("[chernobog][trace] values of %d instructions" % checked)
    return checked


def find_statements(function):
    """What the notes can be compared with: the code of the branches that follow an "if",
    and the small numbers that variables get."""
    code = {}
    for statement, ranges in function.get_boundaries().items():
        try:
            key = statement.obj_id
        except ValueError:
            # Some keys are no statements.
            continue
        areas = [ranges.getrange(number) for number in range(ranges.nranges())]
        code[key] = [address for area in areas for address in range(area.start_ea, area.end_ea)]

    class Reader(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super().__init__(ida_hexrays.CV_FAST)
            self.branches, self.numbers, self.problem = [], [], None

        # IDA would ignore exceptions in these.
        def visit_insn(self, statement):
            try:
                if statement.op == ida_hexrays.cit_if:
                    for result, branch in (
                        (True, statement.cif.ithen),
                        (False, statement.cif.ielse),
                    ):
                        self.add_branch(statement, result, branch)
            except Exception as error:
                self.problem = error
            return 0

        def add_branch(self, statement, result, branch):
            if branch is None:
                return
            while branch.op == ida_hexrays.cit_block and branch.cblock.size():
                if branch.label_num != -1:
                    return
                branch = branch.cblock.front()
            if branch.op == ida_hexrays.cit_expr and branch.label_num == -1:
                addresses = code.get(statement.obj_id), code.get(branch.obj_id)
                if all(addresses):
                    self.branches.append((addresses[0], result, addresses[1]))

        def visit_expr(self, expression):
            try:
                if (
                    expression.op == ida_hexrays.cot_asg
                    and expression.x.op == ida_hexrays.cot_var
                    and expression.y.op == ida_hexrays.cot_num
                ):
                    number = expression.y.n._value & ((1 << 8 * expression.x.type.get_size()) - 1)
                    if number < 0x1000:
                        name = function.get_lvars()[expression.x.v.idx].name
                        self.numbers.append((expression.ea, name, number))
            except Exception as error:
                self.problem = error
            return 0

    reader = Reader()
    reader.apply_to(function.body, None)
    if reader.problem:
        raise reader.problem
    return reader.branches, reader.numbers


def check_text(recording, address, counts):
    """Check the notes of a function that is decompiled, and return how many facts were
    compared with something else."""
    function = ida_hexrays.decompile(address)
    notes = answer("notes", recording, function=address)
    branches, numbers = find_statements(function)
    decided = {
        int(row["address"], 16): row["details"][0].replace(",", "").split()
        for row in notes["rows"]
        if row["kind"] == "branch"
    }
    compared = 0
    for condition, result, branch in branches:
        words = next((decided[place] for place in condition if place in decided), None)
        if words is None:
            continue
        wanted = int(words[words.index("true" if result else "false") + 1])
        # Its code can also have been moved in front of the condition.
        ran = max(counts.get(place, 0) for place in branch)
        require(ran >= wanted, "%d runs of the branch at %#x, not %d" % (ran, branch[0], wanted))
        compared += 1
    variables = answer("variables", recording, function=address)["rows"]
    definitions = {
        (int(definition["address"], 16), variable["name"]): definition
        for variable in variables
        for definition in variable["definitions"]
        if definition["address"] and not definition["problem"]
    }
    for place, name, number in numbers:
        definition = definitions.get((place, name))
        if definition is None or not counts.get(place):
            continue
        values = answer("values", recording, address=place, of=definition["of"])["rows"]
        require(
            [int(row["value"], 16) for row in values] in ([], [number]),
            "%s gets %d at %#x and not %s" % (name, number, place, values),
        )
        compared += 1
    return compared


def check_notes(recording, rows):
    """Compare the notes with other facts, and look at the text that shows them. Return a
    function that reads the text of others, and what it was without notes."""
    if not ida_hexrays.init_hexrays_plugin():
        return None, {}

    def read(address):
        lines = ida_hexrays.decompile(address).get_pseudocode()
        return [ida_lines.tag_remove(line.line) for line in lines]

    counts = {int(row["address"], 16): row["matching"] for row in rows}
    functions = {idc.get_func_attr(place, idc.FUNCATTR_START) for place in counts}
    plain = {}
    for address in sorted(functions - {ida_idaapi.BADADDR}):
        try:
            plain[address] = read(address)
        except ida_hexrays.DecompilationFailure:
            pass
        if len(plain) == 60:
            break
    # The names of data can have changed with every function that was decompiled.
    for address in plain:
        ida_hexrays.decompile(address).refresh_func_ctext()
        plain[address] = read(address)
    compared = sum(check_text(recording, address, counts) for address in plain)

    def check_mode(mode, **options):
        changed = answer("annotations", recording, mode=mode, **options)
        require(changed["mode"] == mode and not changed["problem"], "the mode %s" % mode)
        shown = 0
        for address, lines in plain.items():
            notes = answer("notes", recording, function=address, mode=mode, **options)["lines"]
            texts = {note["line"]: "  // " + note["text"] for note in notes}
            wanted = [line + texts.get(number, "") for number, line in enumerate(lines)]
            found = read(address)
            other = [pair for pair in zip(found, wanted) if pair[0] != pair[1]]
            require(found == wanted, "%#x with notes (%s): %s" % (address, mode, ascii(other[:2])))
            shown += len(notes)
        return shown

    minimal = check_mode("minimal")
    require(minimal or not plain, "no counts")
    require(check_mode("standard") <= check_mode("detailed"), "how many notes there are")
    check_mode("historical", event=rows[len(rows) // 2]["first"])
    require(error_of("annotations", recording, mode="historical") is None, "the event stays")
    require(error_of("annotations", recording, mode="much") == "invalid", "an unknown mode")
    answer("annotations", 0, mode="off")
    for address, lines in plain.items():
        require(read(address) == lines, "the text of %#x without notes" % address)
    # The caller detaches the recording.
    check_mode("standard")
    print(
        "[chernobog][trace] notes of %d functions, %d compared facts, %d lines with counts"
        % (len(plain), compared, minimal)
    )
    return read, plain


def check_bookmarks(recording, rows):
    """Mark the first events of some addresses, and take the marks to another place."""
    first = {row["first"]: row["address"] for row in rows[:5]}
    answer("bookmarks", recording, set=list(first), name="M\u00e4rz", note='"a"\n\\b', group="g")
    marked = answer("bookmarks", recording, set=min(first), color="#80C0FF", export=True)
    require(marked["changed"] == 1, "the change of a bookmark")
    found = {row["event"]: row["database_address"] for row in marked["rows"]}
    require(found == first, "the addresses of the bookmarks")
    require(marked["rows"][0]["name"] == "M\u00e4rz", "the name of a bookmark")
    require(marked["rows"][0]["note"] == '"a"\n\\b', "the note of a bookmark")
    require(marked["rows"][0]["color"] == "#80c0ff", "the color of a bookmark")
    require(answer("bookmarks", recording, remove_group="g")["rows"] == [], "removed bookmarks")
    again = answer("bookmarks", recording, **{"import": marked["export"]})
    require(again["rows"] == marked["rows"], "imported bookmarks")
    require(error_of("bookmarks", recording, set=1, color="blue") == "invalid", "a wrong color")


def choose_everything(recording):
    """When several processes ran the program, each of them can be chosen alone."""
    status = answer("status", recording)
    if status["mapping"] != "ambiguous":
        return 1
    require(error_of("coverage", recording) == "ambiguous", "a question without a choice")
    require(error_of("events", recording, program=True) == "ambiguous", "events without a choice")
    spaces = [row["space"] for row in status["program"]["spaces"]]
    total = 0
    for space in spaces:
        chosen = answer("select", recording, spaces=[space])
        require(chosen["mapping"] == "verified", "one process was chosen")
        total += answer("coverage", recording, count=True)["coverage"]["executions"]
    answer("select", recording, all_spaces=True)
    everything = answer("coverage", recording, count=True)["coverage"]["executions"]
    require(total == everything, "the processes together")
    return len(spaces)


def main():
    path = os.environ["CHERNOBOG_TRACE_PROBE"]
    place = os.path.join(os.path.dirname(os.environ["IDAUSR"].rstrip("/\\")), "trace-probe")
    os.environ["CHERNOBOG_TRACE_CACHE"] = os.path.join(place, "cache")
    os.environ["CHERNOBOG_TRACE_WORKSPACE"] = os.path.join(place, "traces.sqlite")
    ida_auto.auto_wait()
    require(ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]), "no plugin")
    before = database_digest()

    require(answer("list")["rows"] == [], "a new database has recordings")
    require(error_of("events", 0) == "no-recording", "events of nothing")
    require(error_of("status", 7) == "no-recording", "status of nothing")
    require(
        error_of("import", os.path.join(place, "missing.rxt"), nonsense=1) == "invalid", "options"
    )
    missing = answer("import", os.path.join(place, "missing.rxt"), temporary=True)["recording"]
    require(answer("status", missing, wait=60000)["status"] == "failed", "a missing file")
    answer("detach", missing)

    recording = answer("import", path)["recording"]
    status = answer("status", recording, wait=60000)
    require(status["status"] in ("ready", "partial"), "not loaded: %s" % status["failure"])
    require(not status["warnings"], "warnings: %s" % status["warnings"])
    require(status["program"]["match"] in ("digest", "identity"), "the program was not recognized")
    processes = choose_everything(recording)
    require(answer("status", recording)["mapping"] == "verified", "the mapping")
    rows, counts = check_coverage(recording)
    returned = check_calls(recording)
    functions = check_functions(recording, rows)
    check_overlay(recording, counts)

    # The program moves.
    delta = 0x20000000
    require(not ida_segment.rebase_program(delta, ida_segment.MSF_FIXONCE), "cannot rebase")
    moved = answer("status", recording, wait=60000)
    require(moved["mapping"] == "verified", "the mapping of the moved program")
    moved_rows, moved_counts = check_coverage(recording)
    require(
        [int(row["address"], 16) - delta for row in moved_rows]
        == [int(row["address"], 16) for row in rows],
        "the addresses of the moved program",
    )
    require(moved_counts == counts, "the coverage of the moved program")
    require(not ida_segment.rebase_program(-delta, ida_segment.MSF_FIXONCE), "cannot move back")
    answer("status", recording, wait=60000)

    # Somebody patches the database.
    same = next(row for row in rows if row["code"] == "same")
    address = int(same["address"], 16)
    original = ida_bytes.get_byte(address)
    ida_bytes.patch_byte(address, original ^ 0xFF)
    patched = answer("coverage", recording, limit=1, **{"from": same["address"]})["rows"][0]
    require(patched["code"] == "different" and not patched["matching"], "patched code")
    event = answer("events", recording, address=address, limit=1)["rows"][0]
    require(
        event["code"] == "different" and event["database_bytes"][:2] == "%02x" % (original ^ 0xFF),
        "both versions of patched code",
    )
    patched_rows = all_rows("coverage", recording, 0, limit=1000, first=True)
    require(check_functions(recording, patched_rows) == functions, "functions with patched code")
    ida_bytes.revert_byte(address)

    answer("describe", recording, name="Probe", tags=["a", "b"], notes='"quoted"\nand more')
    listed = answer("list")["rows"]
    require(
        len(listed) == 1 and listed[0]["name"] == "Probe" and listed[0]["active"],
        "the list: %s" % listed,
    )
    require(answer("list")["problem"] is None, "the workspace")
    check_bookmarks(recording, rows)
    states = check_states(recording)
    check_values(recording)
    read, texts = check_notes(recording, rows)
    answer("detach", recording)
    require(answer("list")["rows"] == [], "a detached recording")
    for address, lines in texts.items():
        require(read(address) == lines, "the text of %#x after the recording" % address)
    require(database_digest() == before, "the database was changed")
    print(
        "[chernobog][trace] PASS %s: %d choices, %d functions, %d addresses, %d executions, "
        "%d calls that returned, %d states, code %s"
        % (
            ida_nalt.get_root_filename(),
            processes,
            functions,
            counts["addresses"],
            counts["executions"],
            returned,
            states,
            counts["code"],
        )
    )


code = 1
try:
    main()
    code = 0
except BaseException:  # noqa: BLE001 - the log must show every failure
    traceback.print_exc()
    print("[chernobog][trace] FAIL")
ida_pro.qexit(code)
