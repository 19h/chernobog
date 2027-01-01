"""Check that the text of a function has the names and types of the database.

The input is a program of tests/fixtures/symbolic/samples.c, with any optimization. The probe
changes the database: it gives functions a prototype, and names to an address and to variables
of the decompiler. Each change has to show up in the next text.
"""

import json
import os
import re

import ida_auto
import ida_expr
import ida_hexrays
import ida_idaapi
import ida_loader
import ida_name
import ida_pro
import ida_typeinf
import idc

failures = []


def check(condition, what):
    if not condition:
        failures.append(what)
        print("[chernobog][symbolic] FAIL: " + what)


def ask(expression):
    result = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    if error:
        raise RuntimeError("%s: %s" % (expression, error))
    return json.loads(result.c_str())


def find(name):
    address = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    if address == ida_idaapi.BADADDR:
        raise RuntimeError("the program has no " + name)
    return address


def write(name):
    answer = ask("chernobog_symbolic(%#x)" % find(name))
    check("error" not in answer, "%s has a text, and not %s" % (name, answer.get("error")))
    print("[chernobog][symbolic] " + answer["text"])
    return answer


def set_type(name, declaration):
    check(bool(idc.SetType(find(name), declaration)), "IDA accepts " + declaration)


def test_answer():
    answer = write("check")
    lines = answer["text"].splitlines()
    check(answer["schema"] == 1 and answer["name"] == "check", "the head of an answer")
    check(len(lines) == len(answer["addresses"]), "an address or null for each line")
    check(any(answer["addresses"]), "lines know where they come from")
    check(answer["unknown"] == [] and answer["counts"]["unknown_ways"] == 0, "nothing is unknown")
    check(answer["detail"] == "complete" and "// Only" not in answer["text"], "enough time")
    quick = ask('chernobog_symbolic(%#x, "{\\"limit\\": 0}")' % find("check"))
    check(quick["detail"] == "quick", "a view without time, and not %s" % quick.get("error"))
    check(quick["text"].startswith("// Only a quick look"), "the text says that it is not complete")
    check(len(quick["text"].splitlines()) == len(quick["addresses"]), "it has all addresses")
    assumed = write("copy")["assumptions"]
    check(
        bool(assumed) and all(each["kind"] == "outside" for each in assumed),
        "pointers do not lead into the frame",
    )
    error = ask('chernobog_symbolic(%#x, "{\\"size\\": 1}")' % find("check"))["error"]
    check(error["code"] == "invalid", "an option that does not exist")
    error = ask("chernobog_symbolic(%#x)" % find("setting"))["error"]
    check(error["code"] == "unavailable", "data instead of a function")


def test_types():
    set_type("digest", "unsigned int digest(const unsigned char *data, unsigned int size);")
    text = write("digest")["text"]
    check("u32 digest(u8 *data, u32 size)" in text, "the prototype of a function")
    check("data[" in text, "elements")

    declaration = "struct sample_pair { unsigned int count; unsigned int rest[3]; };"
    check(ida_typeinf.idc_parse_types(declaration, 0) == 0, "IDA accepts the structure")
    set_type("store", "void store(struct sample_pair *pair, unsigned int value);")
    check("pair->count = value;" in write("store")["text"], "a field behind a pointer")
    check("store(&" in write("add_squares")["text"], "the call of a function with a type")
    check(
        "..." not in write("add_squares")["text"].split("store(")[1].split(";")[0], "its arguments"
    )


def test_names():
    address = find("setting")
    check("setting + " in write("add_setting")["text"], "the name of an address")
    ida_name.set_name(address, "renamed_setting", ida_name.SN_FORCE)
    check("renamed_setting + " in write("add_setting")["text"], "another name of an address")

    function = find("digest")
    answer = write("digest")
    # The variables are gone together with the function that they belong to.
    decompiled = ida_hexrays.decompile(function)
    variables = [(each.name, each.defea) for each in decompiled.lvars if not each.is_arg_var]
    del decompiled
    for number, (name, address) in enumerate(variables):
        renamed = ida_hexrays.rename_lvar(function, name, "named_%d" % number)
        print("[chernobog][symbolic] %s, written at %#x: %s" % (name, address, renamed))
    before = answer["text"]
    text = write("digest")["text"]
    check(re.search(r"return named_\d+;", text) is not None, "the name of a variable")
    found = set(re.findall(r"\bnamed_\d+\b", text))
    print("[chernobog][symbolic] %d of %d names are in the text" % (len(found), len(variables)))
    check(len(text.splitlines()) == len(before.splitlines()), "only the names are different")


def main():
    ida_auto.auto_wait()
    if not ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]):
        raise RuntimeError("the plugin cannot be loaded")
    ida_auto.auto_wait()
    ida_hexrays.init_hexrays_plugin()
    for test in (test_answer, test_types, test_names):
        test()
    if not failures:
        print("[chernobog][symbolic] PASS names and types")
    ida_pro.qexit(1 if failures else 0)


main()
