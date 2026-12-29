"""Check generated projections with the x86-64 ELF mba_generated_fixture."""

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


def inspect(ea):
    mba = hx.gen_microcode(
        hx.decomp_ranges_t(ea), None, None, hx.DECOMP_NO_CACHE, hx.MMAT_GENERATED
    )
    assert mba
    loads, stores, indices = [], [], []
    for i in range(mba.qty):
        p = mba.get_mblock(i).head
        while p:
            if p.opcode == hx.m_stx:
                stores.append((p.ea, p.iprops, p.r.dstr(), p.d.dstr(), p.l.t, p.l.dstr()))
            if p.opcode == hx.m_ldx:
                loads.append((p.ea, p.dstr()))
            if p.opcode == hx.m_umod:
                indices.append((p.ea, p.r.nnn.value, p.d.size))
            p = p.next
    return loads, stores, indices


def main():
    ida_auto.auto_wait()
    assert hx.init_hexrays_plugin()
    assert ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"])
    assert evaluate("chernobog_activate()")
    output = Path(os.environ["IDAUSR"]).parent / "generated.json"
    report = {}
    for name in (
        "unpack_bytes",
        "changed_lane",
        "changed_mask",
        "dynamic_mask",
        "changed_input",
        "cycle_index",
        "changed_byte",
    ):
        ea = idc.get_name_ea_simple(name)
        assert ea != ida_idaapi.BADADDR, name
        size = ida_funcs.get_func(ea).end_ea - ea
        original = ida_bytes.get_bytes(ea, size)
        assert evaluate('chernobog_set_option("mba_smt", 0)')
        before = inspect(ea)
        assert not before[2]
        assert evaluate('chernobog_set_option("mba_smt", 1)')
        after = inspect(ea)
        report[name] = {"before": before, "after": after}
        output.write_text(json.dumps(report, indent=2))
        assert before[0] == after[0], name
        if name == "unpack_bytes":
            assert len(before[0]) == 2 and len(before[1]) == len(after[1]) == 1
            a, b = before[1][0], after[1][0]
            assert a[:4] == b[:4] and a[4] == hx.mop_r and b[4] == hx.mop_d, (name, a, b)
        elif name == "cycle_index":
            assert len(after[2]) == 1 and after[2][0][1:] == (5, 8), (name, after)
        else:
            assert before == after, (name, before, after)
        if name in ("unpack_bytes", "cycle_index"):
            for profile in ("", "deep_"):
                text = evaluate(f"chernobog_{profile}deobfuscate_text({ea})")
                report[name][profile + "text"] = text
                if name == "unpack_bytes":
                    assert "_mm_packus_epi16" not in text and "^" in text and "~" in text, text
                else:
                    assert re.search(r"%\s*5\b|%\s*5[uUlL]+", text), text
                stats = json.loads(evaluate(f"chernobog_mba_smt_stats({ea})"))
                proofs = 3 if name == "unpack_bytes" else 2
                assert stats["applied"] and stats["verified"] >= proofs, stats
        assert ida_bytes.get_bytes(ea, size) == original
    output.write_text(json.dumps(report, indent=2))
    print("[chernobog][generated] PASS", flush=True)
    ida_pro.qexit(0)


main()
