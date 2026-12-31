"""Write what functions do, step by step, as text files for chernobog_symbolic_check.

CHERNOBOG_SYMBOLIC_OUT is the output directory. CHERNOBOG_SYMBOLIC_CORPUS is the file
corpus.json of symbolic_corpus.py, of which the functions of this program are used; without it,
every function of the database is. A function that cannot be read makes the probe fail. The
database must not change, and neither must the pseudocode of the first functions, of which
CHERNOBOG_SYMBOLIC_PSEUDOCODE is the number. CHERNOBOG_SYMBOLIC_OPTIONS are the options of
chernobog_symbolic_code, as JSON.
"""

import json
import os
import time
from pathlib import Path

import ida_auto
import ida_bytes
import ida_expr
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idaapi
import ida_loader
import ida_name
import ida_nalt
import ida_pro
import ida_segment
import idautils
import idc

OUTPUT = Path(os.environ["CHERNOBOG_SYMBOLIC_OUT"])
COUNT = "CHERNOBOG_SYMBOLIC_PSEUDOCODE"
OPTIONS = os.environ.get("CHERNOBOG_SYMBOLIC_OPTIONS", "")


def ask(expression):
    result = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    if error:
        raise RuntimeError("%s: %s" % (expression, error))
    return json.loads(result.c_str())


def choose_functions():
    corpus = os.environ.get("CHERNOBOG_SYMBOLIC_CORPUS")
    if not corpus:
        # Imported functions have no code here.
        return [
            (address, ida_funcs.get_func_name(address))
            for address in idautils.Functions()
            if ida_segment.segtype(address) != ida_segment.SEG_XTRN
        ]
    digest = ida_nalt.retrieve_input_file_sha256().hex()
    for entry in json.loads(Path(corpus).read_text()):
        if entry["sha256"] == digest:
            found = entry["functions"]
            return [(int(function["address"], 16), function["name"]) for function in found]
    raise ValueError("the corpus does not have this program")


def describe_database():
    """Everything in the database that the reader could change by mistake, by the address."""
    parts = {}
    for number in range(ida_segment.get_segm_qty()):
        segment = ida_segment.getnseg(number)
        size = segment.end_ea - segment.start_ea
        parts["bytes %#x" % segment.start_ea] = ida_bytes.get_bytes(segment.start_ea, size)
    for address in idautils.Functions():
        function = ida_funcs.get_func(address)
        members = (function.start_ea, function.end_ea, function.flags, function.frsize)
        names = (idc.get_type(address), idc.get_func_name(address))
        parts["function %#x" % address] = members + names
    for address in idautils.Heads():
        flags = ida_bytes.get_flags(address)
        name = ida_name.get_name(address)
        references = [(to.to, to.type, to.user) for to in idautils.XrefsFrom(address)]
        parts["item %#x" % address] = (flags, ida_nalt.get_aflags(address), name, references)
    return parts


def find_changes(before, after):
    return {
        name: [str(parts.get(name))[:200] for parts in (before, after)]
        for name in sorted(set(before) | set(after))
        if before.get(name) != after.get(name)
    }


def decompile(address):
    try:
        ida_hexrays.clear_cached_cfuncs()
        return str(ida_hexrays.decompile(address, flags=ida_hexrays.DECOMP_NO_CACHE))
    except ida_hexrays.DecompilationFailure as problem:
        return "failure: %s" % problem


def compare_pseudocode(functions):
    """Names of functions whose pseudocode is another one after they were read."""
    different = []
    for address, name in functions:
        # Hex-Rays writes types into the database, and uses them the next time. For some
        # functions, two texts take turns.
        before = [decompile(address) for _ in range(4)]
        ask("chernobog_symbolic_code(%#x)" % address)
        if decompile(address) not in before:
            different.append(name)
    return different


def main():
    ida_auto.auto_wait()
    if not ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]):
        raise RuntimeError("the plugin cannot be loaded")
    ida_auto.auto_wait()
    before = describe_database()
    failures, unknown, times, parts = {}, {}, {}, {}
    own_rules = 0
    functions = choose_functions()
    for address, name in functions:
        start = time.perf_counter()
        answer = ask("chernobog_symbolic_code(%#x, %s)" % (address, json.dumps(OPTIONS)))
        times[name] = round((time.perf_counter() - start) * 1000000)
        if "error" in answer:
            failures["%#x %s" % (address, name)] = answer["error"]["message"]
            continue
        (OUTPUT / ("%x.code" % address)).write_text(answer["code"])
        own_rules += len(answer["own_rules"])
        if "parts" in answer:
            parts[name] = {"parts": answer["parts"], "reason": answer.get("reason")}
        if answer["unknown"]:
            unknown[name] = answer["unknown"]
    # A change can start more analysis.
    ida_auto.auto_wait()
    result = {
        "base": "%#x" % ida_ida.inf_get_min_ea(),
        "size": "%#x" % (ida_ida.inf_get_max_ea() - ida_ida.inf_get_min_ea()),
        "functions": len(functions),
        "failures": failures,
        "own_rules": own_rules,
        "parts": parts,
        "unknown": unknown,
        "microseconds": times,
        "database_changes": find_changes(before, describe_database()),
        # Opening the pseudocode changes the database, so this comes last.
        "other_pseudocode": compare_pseudocode(functions[: int(os.environ.get(COUNT, "25"))]),
    }
    (OUTPUT / "functions.json").write_text(json.dumps(result, indent=1) + "\n")
    if failures or result["database_changes"] or result["other_pseudocode"]:
        print("[chernobog][symbolic] FAIL %d of %d" % (len(failures), len(functions)))
        ida_pro.qexit(1)
    print("[chernobog][symbolic] PASS %d functions" % len(functions))
    ida_pro.qexit(0)


main()
