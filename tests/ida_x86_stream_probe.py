"""Synthetic owned AMD64 layouts. Save a closed source for the copy-only CLI."""

import json
import os
from pathlib import Path

import ida_auto
import ida_bytes
import ida_funcs
import ida_hexrays as hx
import ida_idaapi
import ida_loader
import ida_pro
import ida_ua
import ida_xref
import idautils

import idc

out = Path(os.environ["IDAUSR"]).parent


def symbol(name):
    ea = idc.get_name_ea_simple("stream_" + name)
    assert ea != ida_idaapi.BADADDR, name
    return ea


def prepare(name):
    # Fix the fixture's initial itemization independent of discovery order.
    root, end = symbol(name), symbol(name + "_stop")
    assert 0 < end - root <= 5000
    old = ida_auto.enable_auto(False)
    try:
        for ea in list(idautils.Functions(root, end)):
            assert ida_funcs.del_func(ea)
        assert ida_bytes.del_items(root, ida_bytes.DELIT_SIMPLE, end - root)
        ea = root
        while ea < end:
            n = ida_ua.create_insn(ea)
            assert n, name
            ea += n
        assert ea == end and ida_funcs.add_func(root, end)
    finally:
        ida_auto.enable_auto(old)
    assert ida_auto.auto_wait()
    return root


def inventory(root):
    chunks = list(idautils.Chunks(root))
    return chunks, [
        (
            ea,
            ida_bytes.get_full_flags(ea),
            ida_bytes.get_item_head(ea),
            ida_bytes.get_cmt(ea, False),
            sorted((x.frm, x.type, x.user) for x in idautils.XrefsTo(ea)),
            sorted((x.to, x.type, x.user) for x in idautils.XrefsFrom(ea)),
        )
        for start, end in chunks
        for ea in range(start, end)
    ]


def preview(root):
    return json.loads(idc.eval_idc(f"chernobog_native_stream_preview({root});"))


def generated(root, enabled):
    assert idc.eval_idc(f'chernobog_set_option("mba_smt", {int(enabled)});')
    mba = hx.gen_microcode(
        hx.decomp_ranges_t(root), None, None, hx.DECOMP_NO_CACHE, hx.MMAT_GENERATED
    )
    assert mba
    rows = []
    for i in range(mba.qty):
        ins = mba.get_mblock(i).head
        while ins:
            rows.append((ins.ea, ins.opcode, ins.d.dstr(), ins.r.dstr(), ins.l.dstr(), ins.l.t))
            ins = ins.next
    return rows


def main():
    assert ida_auto.auto_wait() and hx.init_hexrays_plugin()
    assert ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"])
    views = {}
    for name in (
        "pair",
        "open",
        "reverse",
        "alias",
        "clobber",
        "overlap",
        "indirect",
        "loop",
        "large",
        "path",
        "high",
        "flags",
        "call",
        "volatile",
    ):
        root = prepare(name)
        if name == "volatile":
            assert idc.SetType(root, "void stream_volatile(int, int, volatile unsigned *);")
            assert ida_auto.auto_wait()
        before = inventory(root)
        view = views[name] = preview(root)
        assert view == preview(root) and not view["published"] and before == inventory(root), name
        if name == "large":
            assert view["truncated"] and not view["available"] and view["reason"] == "node_limit"
        else:
            assert view["available"] and not view["truncated"], name
        if name != "pair":
            assert not view["repairs"], name
    (out / "streams.json").write_text(json.dumps(views, indent=2))
    for name in ("open", "reverse", "alias", "clobber"):
        assert len(views[name]["conflicts"]) == 4
        assert {c["status"] for c in views[name]["conflicts"]} == {"OPEN"}
        assert views[name]["records"][0]["status"] == "OPEN", name
    assert views["indirect"]["reason"] == "open_frontiers"
    assert views["call"]["records"][0]["status"] == "OPEN"
    assert views["volatile"]["records"][0]["reason"] == "volatile_input"
    assert views["loop"]["records"][-1]["status"] == "conditional"
    assert views["overlap"]["records"][0]["outcome"] == "fallthrough"
    assert views["path"]["records"][-1]["outcome"] == "taken"
    for name in ("high", "flags"):
        assert views[name]["records"][-1]["status"] == "OPEN"
    root = symbol("pair")
    pair = views["pair"]
    assert [row["status"] for row in pair["records"]] == ["proven", "OPEN"]
    (region,) = pair["repairs"]
    old = int(region["start"], 0)
    assert ida_bytes.get_item_head(int(region["target"], 0)) == old
    assert ida_bytes.set_cmt(old, "retain me", False)
    assert not preview(root)["repairs"]
    assert ida_bytes.set_cmt(old, "", False)
    assert ida_bytes.set_forced_operand(old, 1, "retain_me")
    assert not preview(root)["repairs"]
    assert ida_bytes.set_forced_operand(old, 1, "")
    alternate = symbol("open")
    assert ida_xref.add_cref(alternate, old, ida_xref.fl_JN | ida_xref.XREF_USER)
    assert not preview(root)["repairs"]
    ida_xref.del_cref(alternate, old, False)
    # Change only a supporting immediate, outside the suggested repair span.
    store = int(pair["nodes"][1]["site"], 0)
    immediate = ida_bytes.get_item_end(store) - 4
    assert ida_bytes.get_dword(immediate) == 23
    ida_bytes.patch_byte(immediate, 0)
    assert not preview(root)["repairs"]
    ida_bytes.revert_byte(immediate)
    assert ida_auto.auto_wait() and preview(root)["repairs"] == [region]
    if os.getenv("CHERNOBOG_DISABLE") == "1":
        assert ida_loader.save_database(str(out / "source.i64"), ida_loader.DBFL_COMP)
    else:
        assert idc.eval_idc("chernobog_activate();")
        for name in ("path", "high", "flags"):
            ea = symbol(name)
            before, after = generated(ea, False), generated(ea, True)
            assert len(before) == len(after)
            changes = [(a, b) for a, b in zip(before, after) if a != b]
            if name == "path":
                ((a, b),) = changes
                assert a[:4] == b[:4] and b[1] == hx.m_jcnd and b[5] == hx.mop_n
            else:
                assert not changes, name
    print("[chernobog][stream] PASS", flush=True)
    ida_pro.qexit(0)


main()
