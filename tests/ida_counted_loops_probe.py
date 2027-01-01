"""Check that functions keep their whole code when the analysis decides conditions.

The input is tests/vmp_native/counted_loops.S, built for x86-64 Linux:

    clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld \
        -o counted_loops tests/vmp_native/counted_loops.S
"""

import json
import os
from pathlib import Path
import traceback

import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_name
import ida_pro
import idautils

# For each conditional jump of a function, in the order of addresses, what has to be found.
BOTH, ALWAYS, NEVER = "", "always taken", "never taken"
FUNCTIONS = {
    "down": [BOTH],
    "up": [BOTH],
    "short": [BOTH],
    "middle": [BOTH],
    "nested": [BOTH, BOTH],
    "above": [BOTH],
    "entered": [BOTH, ALWAYS],
    "same": [NEVER],
    "decided": [ALWAYS],
    "passed": [NEVER],
    "callers": [],
    "last": [],
}
report = {"passed": False, "functions": {}, "errors": []}


def check(name, condition):
    if not condition:
        report["errors"].append(name)


def symbol(name):
    address = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    assert address != ida_idaapi.BADADDR, name
    return address


def inspect(name, outcomes):
    start, end = symbol(name), symbol(name + "_end")
    function = ida_funcs.get_func(start)
    row = report["functions"][name] = {
        "expected": [hex(start), hex(end)],
        "found": [hex(a) for chunk in idautils.Chunks(start) for a in chunk] if function else [],
        "returns": bool(function and function.does_return()),
        "branches": {},
    }
    # Bytes that are never executed can be missing.
    check(name + " starts and ends", row["found"][:1] + row["found"][-1:] == row["expected"])
    check(name + " returns", row["returns"])
    for address in idautils.Heads(start, end):
        instruction = idautils.DecodeInstruction(address)
        if instruction is None or not ida_bytes.is_code(ida_bytes.get_full_flags(address)):
            continue
        owner = ida_funcs.get_func(address)
        check(f"{name} has {address:#x}", owner and owner.start_ea == start)
        mnemonic = instruction.get_canon_mnem()
        if mnemonic.startswith("j") and mnemonic != "jmp":
            row["branches"][hex(address)] = {
                "mnemonic": mnemonic,
                "ways": len(list(idautils.CodeRefsFrom(address, True))),
                "comment": ida_bytes.get_cmt(address, True) or "",
            }
    check(f"{name} has {len(outcomes)} branches", len(row["branches"]) == len(outcomes))
    for (address, branch), outcome in zip(row["branches"].items(), outcomes):
        check(f"{name}: ways at {address}", branch["ways"] == (1 if outcome else 2))
        check(
            f"{name}: comment at {address}",
            outcome in branch["comment"]
            and bool(outcome) == ("locally proven" in branch["comment"]),
        )


try:
    ida_auto.auto_wait()
    for name, outcomes in FUNCTIONS.items():
        inspect(name, outcomes)
    report["passed"] = not report["errors"]
except Exception:
    report["errors"].append(traceback.format_exc())
(Path(os.environ["IDAUSR"]).parent / "counted_loops.json").write_text(
    json.dumps(report, indent=2) + "\n"
)
ida_kernwin.msg(
    "[chernobog][counted-loops] %s %s\n"
    % ("PASS" if report["passed"] else "FAIL", json.dumps(report["errors"]))
)
ida_pro.qexit(0 if report["passed"] else 1)
