"""Attach recordings in IDA, and write the answers to questions about them into a file.

CHERNOBOG_TRACE_PROBE names a file that tests/trace_acceptance.py has written, with JSON:

recordings  The files to attach. They get the numbers 1, 2 and so on.
questions   Each one is the name of a function without `chernobog_trace_`, its arguments and
            an object with its options. A text `@NAME` as an address or function stands for
            the program: `@0x1000` is this offset from its first byte. The question
            `decompile` is not a function: it decompiles again what its argument names, with
            the larger time limit for proofs if the option `deep` is set. The answer has the
            lines of the pseudocode. The option `type` declares the function before.
answers     The file for the answers, in the order of the questions.
"""

import json
import os
import traceback

import ida_auto
import ida_expr
import ida_hexrays
import ida_idaapi
import ida_lines
import ida_nalt
import ida_pro
import idc


def decompile(address, options):
    if "type" in options and not idc.SetType(int(address, 16), options["type"]):
        raise AssertionError("%s cannot have the type %s" % (address, options["type"]))
    if options.get("deep"):
        result = ida_expr.idc_value_t()
        expression = "chernobog_deep_deobfuscate_text(%s)" % address
        error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
        if error or not result.c_str():
            raise AssertionError("%s: %s" % (expression, error or "no text"))
        return {"lines": result.c_str().splitlines()}
    failure = ida_hexrays.hexrays_failure_t()
    flags = ida_hexrays.DECOMP_NO_WAIT | ida_hexrays.DECOMP_NO_CACHE
    text = ida_hexrays.decompile(int(address, 16), failure, flags)
    if text is None:
        raise AssertionError("%s cannot be decompiled: %s" % (address, failure.desc()))
    return {"lines": [ida_lines.tag_remove(line.line) for line in text.get_pseudocode()]}


def ask(name, arguments, options):
    if name == "decompile":
        return decompile(place(arguments[0]), options)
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


def place(value):
    if isinstance(value, list):
        return [place(item) for item in value]
    if isinstance(value, str) and value.startswith("@"):
        return "0x%x" % (ida_nalt.get_imagebase() + int(value[1:], 16))
    return value


def main():
    with open(os.environ["CHERNOBOG_TRACE_PROBE"], encoding="utf-8") as file:
        order = json.load(file)
    ida_auto.auto_wait()
    for number, path in enumerate(order["recordings"], 1):
        recording = ask("import", [path], {"temporary": True})["recording"]
        if recording != number:
            raise AssertionError("%s has the number %s" % (path, recording))
        ask("status", [number], {"wait": 60000})
    answers = [
        ask(name, arguments, {key: place(value) for key, value in options.items()})
        for name, arguments, options in order["questions"]
    ]
    with open(order["answers"], "w", encoding="utf-8") as file:
        json.dump(answers, file)
    print("[chernobog][trace] PASS %d answers" % len(answers))


code = 1
try:
    main()
    code = 0
except BaseException:  # noqa: BLE001 - the log must show every failure
    traceback.print_exc()
    print("[chernobog][trace] FAIL")
ida_pro.qexit(code)
