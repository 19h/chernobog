"""Run with run_ida_smoke.py and the x86-64 ELF mba_packed_words_fixture."""

import json
import os
import re
from pathlib import Path

import ida_auto
import ida_bytes
import ida_expr
import ida_funcs
import ida_hexrays as hx
import ida_idaapi
import ida_loader
import ida_pro

import idc


def evaluate(expression):
    result = ida_expr.idc_value_t()
    error = ida_expr.eval_idc_expr(result, ida_idaapi.BADADDR, expression)
    if error:
        raise RuntimeError(error)
    return result.c_str() if result.vtype == ida_expr.VT_STR else result.num


def call_shape(caller, target):
    mba = hx.gen_microcode(
        hx.decomp_ranges_t(caller), None, None, hx.DECOMP_NO_CACHE, hx.MMAT_CALLS
    )
    assert mba
    for index in range(mba.qty):
        ins = mba.get_mblock(index).head
        while ins:
            if ins.opcode == hx.m_mov and ins.l.t == hx.mop_d:
                call = ins.l.d
                if call.opcode == hx.m_call and call.l.t == hx.mop_v and call.l.g == target:
                    info = call.d.f
                    size = info.return_type.get_size()
                    assert size == ins.d.size == ins.l.size == call.d.size
                    assert info.return_regs.has_all(ins.d.r, size)
                    assert info.dead_regs.has_all(ins.d.r, size)
                    return size, len(info.args)
            ins = ins.next
    raise AssertionError("missing direct call")


def outline(ea):
    function = ida_funcs.get_func(ea)
    function.flags |= ida_funcs.FUNC_OUTLINE
    assert ida_funcs.update_func(function)
    ida_auto.auto_wait()
    hx.clear_cached_cfuncs()


def inline_spills(caller):
    mba = hx.gen_microcode(
        hx.decomp_ranges_t(caller), None, None, hx.DECOMP_NO_CACHE, hx.MMAT_LOCOPT
    )
    assert mba and mba.has_outlines()
    spills = set()
    loads = set()
    for index in range(mba.qty):
        block = mba.get_mblock(index)
        if not block.flags & hx.MBL_INLINED:
            continue
        ins = block.head
        while ins:
            if ins.opcode == hx.m_mov and ins.l.t == hx.mop_a and ins.d.t == hx.mop_S:
                assert ins.l.a.t == hx.mop_S and ins.l.a.s.off < mba.tmpstk_size
                spills.add(ins.d.s.off)
            if ins.opcode == hx.m_ldx and ins.r.t == hx.mop_S:
                loads.add(ins.r.s.off)
            ins = ins.next
    return spills, loads


def main():
    ida_auto.auto_wait()
    assert hx.init_hexrays_plugin()
    assert ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"])
    assert evaluate("chernobog_activate()")
    names = (
        "packed_words",
        "check_words",
        "changed_high",
        "check_changed",
        "packed_difference",
        "check_word_loop",
        "live_pointer",
        "use_pointer",
    )
    addresses = [idc.get_name_ea_simple(name) for name in names]
    assert ida_idaapi.BADADDR not in addresses
    target, caller, changed, negative, difference, loop, live, user = addresses
    original = {ea: ida_bytes.get_bytes(ea, ida_funcs.get_func(ea).end_ea - ea) for ea in addresses}
    assert call_shape(caller, target) == (16, 1)
    assert call_shape(negative, changed)[0] == 8
    report = {"caller": evaluate(f"chernobog_deobfuscate_text({caller})")}
    assert "packed_words(" in report["caller"] and "__PAIR128__" in report["caller"]
    assert evaluate('chernobog_set_option("mba_smt", 0)')
    report["disabled"] = evaluate(f"chernobog_deobfuscate_text({target})")
    assert "_mm_add_epi64" in report["disabled"]
    report["disabled_difference"] = evaluate(f"chernobog_deobfuscate_text({difference})")
    assert "_mm_sub_epi64" in report["disabled_difference"]
    assert evaluate('chernobog_set_option("mba_smt", 1)')
    for profile in ("", "deep_"):
        text = evaluate(f"chernobog_{profile}deobfuscate_text({target})")
        report[profile + "scalar"] = text
        assert re.search(r"return\s+(?:2270441766|0x87543126)[uUlL]*;", text), text
        stats = json.loads(evaluate(f"chernobog_mba_smt_stats({target})"))
        assert stats["applied"] and stats["verified"] >= 2
        text = evaluate(f"chernobog_{profile}deobfuscate_text({difference})")
        report[profile + "difference"] = text
        assert re.search(r"return\s+(?:173|0xAD)[uUlL]*;", text), text

    # A full decompilation may leave a scalar guess for later caller visits.
    callee = hx.decompile(target, flags=hx.DECOMP_NO_CACHE)
    assert callee and callee.get_pseudocode()
    assert call_shape(caller, target)[0] == 16
    report["revisited"] = evaluate(f"chernobog_deobfuscate_text({caller})")
    assert "packed_words(" in report["revisited"] and "__PAIR128__" in report["revisited"]

    assert idc.SetType(target, "unsigned __int64 packed_words(unsigned __int64 x);")
    assert call_shape(caller, target) == (8, 1), "user prototype was overridden"
    assert idc.parse_decls("struct words { unsigned __int64 first, second; };", idc.PT_SIL) == 0
    assert idc.SetType(target, "struct words packed_words(unsigned __int64 x);")
    for profile in ("", "deep_"):
        text = evaluate(f"chernobog_{profile}deobfuscate_text({target})")
        report[profile + "pair"] = text
        assert re.search(r"\.first\s*=\s*(?:2270441766|0x87543126)[uUlL]*;", text), text
        assert re.search(r"\.second\s*=\s*(?:2270441767|0x87543127)[uUlL]*;", text), text
    # Inlining relocates the three address-taken words into temporary stack
    # storage. The same callee must work at two different caller frame sizes.
    outline(target)
    for site in (caller, loop):
        assert inline_spills(site) == (set(), set())
        for profile in ("", "deep_"):
            text = evaluate(f"chernobog_{profile}deobfuscate_text({site})")
            report[profile + "outlined_" + idc.get_func_name(site)] = text
            assert re.search(r"\{\s*return 1[uUlL]*;\s*\}", text), text
        assert ida_funcs.get_func(target).flags & ida_funcs.FUNC_OUTLINE
    outline(live)
    spills, loads = inline_spills(user)
    assert spills & loads, "a later block still reads the spilled pointer"
    assert all(ida_bytes.get_bytes(ea, len(data)) == data for ea, data in original.items())
    (Path(os.environ["IDAUSR"]).parent / "packed_words.json").write_text(
        json.dumps(report, indent=2)
    )
    print("[chernobog][packed-words] PASS", flush=True)
    ida_pro.qexit(0)


main()
