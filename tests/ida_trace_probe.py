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
import ida_typeinf
import ida_ua
import ida_xref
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
    # A CPU can have run another thread of the system in between, which only the stack
    # pointer shows.
    details = answer("status", recording)["details"]
    is_known = details["mode"] == "user"
    can_be_known = is_known or "registers" in details["available"]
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
        require(is_known <= end["certain"] <= can_be_known, "a certain return to %x" % address)
        require((end["reason"] is None) == end["certain"], "the reason: %s" % end["reason"])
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


def check_invocations(recording):
    """Compare invocations and counted calls with events and IDA; return their number."""
    edges = all_rows("calls", recording, 0, count=True, site_program=True)
    require(edges, "the program calls nothing")
    require(edges == sorted(edges, key=lambda row: -row["count"]), "the most frequent calls first")
    for edge in edges:
        site = int(edge["database_site"], 16)
        instruction = ida_ua.insn_t()
        ida_ua.decode_insn(instruction, site)
        if edge["indirect"] or not edge["database_address"] or instruction.itype == 0:
            continue
        target = int(edge["database_address"], 16)
        references = [reference.to for reference in idautils.XrefsFrom(site, ida_xref.XREF_FAR)]
        # Other code can have been there.
        if ida_idp.is_call_insn(instruction):
            require(target in references, "the call from %x to %x" % (site, target))
    executed = answer("events", recording, program=True, type="call", count=True)["count"]
    total = sum(edge["count"] for edge in edges)
    require(0 < total <= executed, "%d calls of %d instructions" % (total, executed))

    # The same calls between functions.
    groups = all_rows("calls", recording, 0, count=True, site_program=True, functions=True)
    require(sum(group["count"] for group in groups) == total, "calls between functions")
    for group in groups:
        for place in (group["database_caller"], group["database_address"]):
            function = place and ida_funcs.get_func(int(place, 16))
            require(not function or function.start_ea == int(place, 16), "a function at %s" % place)

    rows = answer("calls", recording, program=True, limit=2000)["rows"]
    entries = [row for row in rows if row["entered"] == "call" and row["database_address"]]
    has_registers = "registers" in answer("status", recording)["details"]["available"]
    values = 0
    for row in entries[:: max(1, len(entries) // 40)]:
        around = answer("calls", recording, at=row["first"], values=True)["rows"]
        call = around[0]
        require(call["invocation"] == row["invocation"], "the invocation at %d" % row["first"])
        require([entry["depth"] for entry in around] == list(range(len(around)))[::-1], "depths")
        for inner, outer in zip(around, around[1:]):
            require(inner["caller"] == outer["invocation"], "the caller of %d" % row["first"])
            require(outer["instructions"] >= inner["instructions"] + outer["own"], "instructions")
        if len(around) > 1:
            outer = around[1]["invocation"]
            listed = all_rows("calls", recording, 0, by=outer)
            require(row["invocation"] in [entry["invocation"] for entry in listed], "the calls")
        if call["call"] is not None:
            end = answer("events", recording, return_of=call["call"])["rows"]
            require([entry["event"] for entry in end] == [call["next"]][: len(end)], "the return")
        if call["arguments"] is None:
            continue
        address = int(call["database_address"], 16)
        prototype = ida_typeinf.tinfo_t()
        details = ida_typeinf.func_type_data_t()
        if not ida_nalt.get_tinfo(prototype, address) or not prototype.get_func_details(details):
            continue
        require(len(call["arguments"]) == len(details), "arguments of %x" % address)
        state = answer("registers", recording, event=row["first"]) if has_registers else None
        for argument, wanted in zip(call["arguments"], details):
            require((argument["name"] or "") == wanted.name, "the name of an argument")
            require(argument["type"] == str(wanted.type), "the type of an argument")
            if argument["value"] is None:
                continue
            known = [entry["before"] for entry in state["rows"] if entry["class"] == "scalar"]
            size = wanted.type.get_size()
            parts = [int(entry, 16) & ((1 << 8 * size) - 1) for entry in known if entry]
            if wanted.argloc.is_reg1() and not wanted.type.is_floating():
                require(int(argument["value"], 16) in parts, "the value of an argument")
            values += 1
        require(has_registers or not values, "values without registers")
    require(error_of("calls", recording, at=1, by=1) == "invalid", "a wrong question")
    print(
        "[chernobog][trace] %d kinds of calls, %d invocations, %d arguments"
        % (len(edges), len(entries), values)
    )
    return len(entries)


def check_texts(recording):
    """Compare texts with memory, events, functions and constants of the program."""
    if not {"reads", "writes"} & set(answer("status", recording)["details"]["available"]):
        require(error_of("strings", recording) == "unavailable", "texts without memory")
        return 0
    found = answer("strings", recording, limit=5000)
    rows = found["rows"]
    require(len(rows) == min(found["count"], 5000), "all texts")
    require([row["first"] for row in rows] == sorted(row["first"] for row in rows), "the order")
    constants, functions = 0, {}
    for row in rows[:: max(1, len(rows) // 60)]:
        encoded = row["text"].encode(row["encoding"])
        require(row["cut"] or len(encoded) == row["size"], "the size of %r" % row["text"])
        require(row["event"] == row["first"] <= row["last"], "the events of %r" % row["text"])
        place = {"recorded_address": row["address"], "size": len(encoded)}
        memory = answer("memory", recording, event=row["first"], moment="after", **place)
        require(
            "".join(part["bytes"] or "??" * part["size"] for part in memory["rows"])
            == encoded.hex(),
            "the bytes of %r" % row["text"],
        )
        first = int(row["address"], 16)
        event = answer("events", recording, limit=1, **{"from": row["last"]})["rows"][0]
        # This can be the zero behind it.
        require(
            any(
                int(access["address"], 16) <= first + row["size"]
                and first < int(access["address"], 16) + access["size"]
                for access in event["accesses"]
            ),
            "the last use of %r" % row["text"],
        )
        address = row["database_address"] and int(row["database_address"], 16)
        segment = address and ida_segment.getseg(address)
        if segment and segment.perm and not segment.perm & ida_segment.SEGPERM_WRITE:
            require(
                ida_bytes.get_bytes(address, len(encoded)) == encoded, "the constant %x" % address
            )
            require(not row["complete"] or not ida_bytes.get_byte(address + row["size"]), "its end")
            listed = answer("strings", recording, memory="%#x:%#x" % (address, address + 1))["rows"]
            require(
                row["first"] in [entry["first"] for entry in listed], "the text at %x" % address
            )
            constants += 1
        site = row["database_site"] and ida_funcs.get_func(int(row["database_site"], 16))
        if site and len(functions) < 5:
            functions[site.start_ea] = row
        if row["invocation"]:
            listed = all_rows("strings", recording, 0, within=row["invocation"])
            require(row["first"] in [entry["first"] for entry in listed], "texts of an invocation")
    for address, row in functions.items():
        listed = answer("strings", recording, function=address, limit=5000)
        require(listed["runs"] > 0, "invocations of %x" % address)
        require(
            listed["limited"] or row["first"] in [entry["first"] for entry in listed["rows"]],
            "the texts of %x" % address,
        )
        for entry in listed["rows"][:50]:
            # The database can have a function without its end.
            function = ida_funcs.get_func(int(entry["database_call"], 16))
            require(not function or function.start_ea == address, "the place in %x" % address)
            require(entry["call"] <= entry["event"], "the order of a call and a text")
    print("[chernobog][trace] %d texts, %d constants" % (found["count"], constants))
    return found["count"]


def check_allocations(recording):
    """Compare memory from functions such as malloc with the code that calls them."""
    result = ask("allocations", recording, limit=5000)
    if "registers" not in answer("status", recording)["details"]["available"]:
        code = result.get("error", {}).get("code")
        require(code == "unavailable" or not result["rows"], "allocations without registers")
        return
    require("error" not in result, "allocations: %s" % result.get("error"))
    rows = result["rows"]
    require(len(rows) == min(result["count"], 5000), "all allocations")
    require(all_rows("allocations", recording, 0, limit=400)[: len(rows)] == rows, "the pages")
    if not result["next"]:
        require(result["bytes"] == sum(row["size"] or 0 for row in rows), "the sum of the sizes")
    for row in rows[:: max(1, len(rows) // 60)]:
        for event, site in (
            (row["call"], row["database_site"]),
            (row["end_function"] and row["until"], row["database_end_site"]),
        ):
            if event is None:
                continue
            caller = answer("events", recording, limit=1, **{"from": event})["rows"][0]
            require(caller["database_address"] == site, "the call at event %d" % event)
            require(caller["flow"].endswith(("call", "jump")), "no call: %s" % caller["flow"])
        if row["from"] is None:
            continue
        first, size = int(row["address"], 16), row["size"] or 1
        require(row["call"] <= row["from"] <= (row["until"] or row["from"]), "the order: %s" % row)
        (owner,) = answer(
            "allocations", recording, event=row["from"], recorded_owner_of=first + size - 1
        )["rows"]
        found = [owner[name] for name in ("address", "size", "there", "offset")]
        require(found == [row["address"], row["size"], True, size - 1], "the owner: %s" % owner)
        there = answer("allocations", recording, event=row["from"], recorded_memory=first)["rows"]
        require(row["address"] in [entry["address"] for entry in there], "what is there")
    functions = ", ".join("%s %d" % (one["name"], one["calls"]) for one in result["functions"])
    print("[chernobog][trace] %d allocations: %s" % (result["count"], functions or "no function"))


def check_code(recording):
    """Compare instructions and what wrote them with the events."""
    found = answer("code", recording, limit=5000)
    require(all_rows("code", recording, 0, limit=300)[: len(found["rows"])] == found["rows"], "")
    everything = answer("code", recording, unchanged=True, limit=10000)["rows"]
    known = {(row["address"], row["bytes"], row["first"]) for row in everything}
    if len(everything) < 10000:
        made = {(row["address"], row["bytes"], row["first"]) for row in found["rows"]}
        require(made <= known, "code that was made is not among all code")
    writers = {}
    sample = found["rows"][:40] + everything[:: max(1, len(everything) // 40)]
    for row in sample:
        kind = row["written_by"]
        writers[kind] = writers.get(kind, 0) + 1
        address = row["address"]
        versions = answer("code", recording, unchanged=True, recorded_address=address)["rows"]
        count = answer("events", recording, recorded_address=address, count=True)["count"]
        require(sum(one["executions"] for one in versions) == count, "all executions: %s" % row)
        for name in ("first", "last"):
            event = answer("events", recording, limit=1, **{"from": row[name]})["rows"][0]
            seen = [event[key] for key in ("event", "address", "bytes", "code", "database_bytes")]
            wanted = [row[key] for key in ("address", "bytes", "code", "database_bytes")]
            require(seen == [row[name]] + wanted, "the %s execution: %s" % (name, row))
        if kind != "instruction":
            require(row["site"] is None, "only instructions have a place")
            continue
        begin = int(address, 16)
        written = "%#x:%#x" % (begin, begin + len(row["bytes"]) // 2)
        options = {"writes": written, "before": row["first"], "limit": 1}
        event = answer("events", recording, limit=1, **{"from": row["written"]})["rows"][0]
        require(event["database_address"] == row["database_site"], "the writer: %s" % row)
        if event["lane"] == row["lane"]:
            last = answer("events", recording, lane=row["lane"], **options)["rows"][0]
            require(last["event"] == row["written"], "the last write: %s" % row)
    regions = answer("code", recording, regions=True, limit=5000)
    require(regions["instructions"] == found["count"], "the instructions of the regions")
    if regions["next"] is None and found["next"] is None:
        total = [sum(row["executions"] for row in rows["rows"]) for rows in (regions, found)]
        require(total[0] == total[1], "the executions of the regions")
    print(
        "[chernobog][trace] %d instructions in %d regions of new code: %s"
        % (found["count"], regions["count"], writers)
    )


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
        events = [row["event"] for row in answer("events", recording, limit=40, **options)["rows"]]
        same = sorted({use["event"] for use in found["rows"]})
        if any(use.get("physical_address") for use in found["rows"]):
            # Other address spaces of a machine can have the same memory.
            events = [event for event in events if event <= same[-1]]
            same = [event for event in same if event in events]
        require(
            same == events[: len(same)] and len(same) > 0,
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
        function = ida_hexrays.decompile(address)
        # Not every failure is an exception.
        if function is None:
            return None
        return [ida_lines.tag_remove(line.line) for line in function.get_pseudocode()]

    counts = {int(row["address"], 16): row["matching"] for row in rows}
    functions = {idc.get_func_attr(place, idc.FUNCATTR_START) for place in counts}
    plain = {}
    for address in sorted(functions - {ida_idaapi.BADADDR}):
        try:
            text = read(address)
        except ida_hexrays.DecompilationFailure:
            continue
        if text is not None:
            plain[address] = text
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
    # The recording against itself, and its two halves.
    for address in plain:
        same = answer("notes", recording, function=address, mode="differential", against=recording)
        texts = [line["text"] for line in same["lines"]]
        require(texts in (["no difference"], ["not observed"]), "%#x: %s" % (address, texts))
    middle = answer("events", recording, count=True)["count"] // 2
    halves = dict(against=recording, a_events=":%d" % middle, b_events="%d:" % middle)
    different = check_mode("differential", **halves)
    answer("annotations", 0, mode="off")
    for address, lines in plain.items():
        require(read(address) == lines, "the text of %#x without notes" % address)
    # The caller detaches the recording.
    check_mode("standard")
    print(
        "[chernobog][trace] notes of %d functions, %d compared facts, %d lines with counts, "
        "%d lines that differ between the halves" % (len(plain), compared, minimal, different)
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
    # The decompiler has found types for functions.
    check_invocations(recording)
    check_texts(recording)
    check_allocations(recording)
    check_code(recording)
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
