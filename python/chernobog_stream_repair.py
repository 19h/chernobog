#!/usr/bin/env python3
"""Preview a closed AMD64 .i64; --output exports certified repairs to a new .i64.

Run under ordinary Python with --ida and --plugin. No repair plan is accepted
from disk. Both the writer and the independent reopen operate on private copies.
A refused export returns a JSON ledger and exits 2 without publishing a file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple


class Refused(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def closed(path):
    # Do not silently use the last packed snapshot of an open or unpacked IDB.
    siblings = (".id0", ".id1", ".id2", ".nam", ".til", ".$$$")
    return not any(os.path.lexists(path.with_suffix(suffix)) for suffix in siblings)


def check_output(path):
    require(path.suffix.lower() == ".i64", "output must be an .i64")
    require(path.parent.is_dir(), "missing output directory")
    require(not os.path.lexists(path) and closed(path), "destination or sidecar exists")


def launch(options, directory, source, stage):
    directory.mkdir()
    user = directory / "idauser"
    plugins = user / "plugins"
    plugins.mkdir(parents=True)
    # Copy the local license acceptance and interpreter settings, not startup
    # scripts or unrelated plugins which could change the analysis on open.
    for name in ("ida.reg", "ida-config.json", "cfg/idapython.cfg"):
        config = options.ida_user_template / name
        if config.is_file():
            (user / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(config, user / name)
    plugin = plugins / options.plugin.name
    worker = directory / "worker.py"
    database = directory / "input.i64"
    for src, dst in ((options.plugin, plugin), (Path(__file__), worker), (source, database)):
        shutil.copyfile(src, dst)
        require(digest(src) == digest(dst), "input copy mismatch")
    env = {k: v for k, v in os.environ.items() if not k.startswith("CHERNOBOG_")}
    env.update(
        IDAUSR=str(user),
        IDADIR=str(options.ida.parent),
        CHERNOBOG_PLUGIN_PATH=str(plugin),
        CHERNOBOG_STREAM_WORKER=stage,
        CHERNOBOG_STREAM_ROOT=hex(options.root),
        CHERNOBOG_DISABLE="1",
        CHERNOBOG_AUTO="0",
        CHERNOBOG_IDA_ANALYSIS="0",
        CHERNOBOG_NATIVE_OPAQUE="0",
        CHERNOBOG_RAX_DISABLE="1",
        CHERNOBOG_RAX_ENABLED="0",
        CHERNOBOG_RAX_APPLY_ANALYSIS="0",
    )
    command = [str(options.ida), "-A"]
    if options.license:
        command.append("-Olicense:keyfile=" + str(options.license.resolve()))
    # Relative arguments avoid IDA's secondary -S command-line quoting rules.
    command.extend(["-Lrun.log", "-Sworker.py", database.name])
    proc = subprocess.run(
        command, check=False, cwd=directory, env=env, capture_output=True, timeout=300
    )
    log = (directory / "run.log").read_bytes()
    require(
        not re.search(
            rb"internal error|bad event detected during undo",
            log + proc.stdout + proc.stderr,
            re.IGNORECASE,
        ),
        "IDA reported an internal error",
    )
    result = json.loads((directory / "report.json").read_text(encoding="utf-8"))
    require(not proc.returncode and b"[chernobog][stream] PASS" in log, "worker did not complete")
    require(
        digest(plugin) == digest(options.plugin) and digest(worker) == digest(Path(__file__)),
        "worker artifact changed",
    )
    return result


def export(options):
    src = options.input.resolve(strict=True)
    dst = options.output
    require(src.suffix.lower() == ".i64" and src.is_file() and closed(src), "need a closed .i64")
    require(0 <= options.root < 2**64 - 1, "invalid root")
    if dst:
        check_output(dst)
    baseline = digest(src)
    # Stage beside the destination so publication is an atomic, no-replace link.
    with tempfile.TemporaryDirectory(prefix="stream-", dir=dst.parent if dst else None) as temp:
        work = Path(temp).resolve()
        report = launch(options, work / "first", src, "write" if dst else "preview")
        require(digest(src) == baseline and closed(src), "source changed during preview")
        if report["status"] != "staged":
            return report
        require(dst is not None, "unexpected export")
        staged = work / "first" / "saved.i64"
        require(
            staged.is_file() and not staged.is_symlink() and staged.stat().st_nlink == 1,
            "invalid checkpoint",
        )
        saved = digest(staged)
        check = launch(options, work / "second", staged, "verify")
        require(
            check.get("status") == "verified" and check["snapshot"] == report["snapshot"],
            "reopened analysis differs",
        )
        require(
            digest(staged) == saved and digest(src) == baseline and closed(src),
            "database changed during verification",
        )
        check_output(dst)
        staged.chmod(0o600)
        os.link(staged, dst)
        report["status"] = "exported"
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--root", required=True, type=lambda s: int(s, 0), help="function entry EA")
    parser.add_argument("--output", type=Path, help="new .i64, default: preview only")
    parser.add_argument("--ida", type=Path, default=os.getenv("CHERNOBOG_IDAT"))
    parser.add_argument("--plugin", type=Path, default=os.getenv("CHERNOBOG_PLUGIN"))
    parser.add_argument("--license", type=Path, default=os.getenv("IDA_LICENSE_FILE"))
    parser.add_argument("--ida-user-template", type=Path, default=Path.home() / ".idapro")
    options = parser.parse_args()
    if not options.ida or not options.plugin:
        parser.error("--ida and --plugin are required")
    options.ida = options.ida.absolute()
    try:
        result = export(options)
    except Refused as exc:
        result = {"status": "refused", "reason": str(exc)}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        # Never pass through arbitrary IDA startup text, private paths or license data.
        result = {"status": "error", "reason": type(exc).__name__}
    print(json.dumps(result))
    return 0 if result["status"] in ("preview", "exported") else 2


# IDAPython helpers: imported only by the isolated worker below.
def preview(root):
    view = json.loads(idc.eval_idc(f"chernobog_native_stream_preview({root});"))
    require(view["schema"] == 1 and view["published"] is False, "unexpected preview contract")
    require(int(view["root"], 0) == root, "wrong preview owner")
    return view


def protected(ea):
    flags = ida_bytes.get_full_flags(ea)
    return (
        ida_bytes.has_name(flags)
        or ida_bytes.has_cmt(flags)
        or ida_bytes.has_extra_cmts(flags)
        or ida_bytes.is_manual_insn(ea)
        or ida_nalt.is_usersp(ea)
        or ida_nalt.is_userti(ea)
        or ida_nalt.has_ti(ea)
        or ida_nalt.has_ti0(ea)
        or ida_nalt.has_ti1(ea)
        or ida_nalt.is_notcode(ea)
        or ida_nalt.is_hidden_item(ea)
        or ida_nalt.is_aflag_colored_item(ida_nalt.get_aflags(ea))
        or ida_fixup.exists_fixup(ea)
        # Tail flags encode item bookkeeping, not operand representations.
        or (
            ida_bytes.is_head(flags)
            and any(
                ida_bytes.is_forced_operand(ea, n) or ida_bytes.is_defarg(flags, n)
                for n in range(ida_ida.UA_MAXOP)
            )
        )
    )


class Region(NamedTuple):
    branch: int
    start: int
    target: int
    end: int
    old: dict[int, int]
    selected: dict[int, int]


def preflight(root, view):
    require(view["available"] is True and view["truncated"] is False, "incomplete preview")
    require(view["repairs"], "no certified repairs")
    nodes = {int(n["site"], 0): n for n in view["nodes"]}
    require(len(nodes) == len(view["nodes"]) <= 4096, "invalid inventory")
    certified = {
        (row["site"], row["fallthrough"], row["taken"])
        for row in view["records"]
        if row["status"] == "proven" and row["outcome"] == "taken" and row["reason"] == "certified"
    }
    regions = []
    for row in sorted(view["repairs"], key=lambda r: int(r["branch"], 0)):
        branch, start, target, end = [int(row[k], 0) for k in ("branch", "start", "target", "end")]
        require((row["branch"], row["start"], row["target"]) in certified, "missing branch proof")
        require(branch < start < target < end and end - start <= 64, "invalid span")
        require(nodes[branch]["reach"] == "forced", "unproved source")
        require(not regions or regions[-1].end <= branch, "dependent repairs")
        require(ida_bytes.get_bytes(start, end - start).hex() == row["bytes"], "stale span")
        branch_insn = ida_ua.insn_t()
        require(
            ida_bytes.is_code(ida_bytes.get_flags(branch))
            and ida_bytes.get_item_end(branch) == start
            and ida_ua.decode_insn(branch_insn, branch) == start - branch
            and branch_insn.Op1.type == ida_ua.o_near
            and branch_insn.Op1.addr == target
            and ida_bytes.get_bytes(branch, start - branch).hex() == nodes[branch]["bytes"],
            "branch changed",
        )
        require(
            ida_bytes.get_item_head(target) == start
            and ida_bytes.is_code(ida_bytes.get_flags(end))
            and set(idautils.CodeRefsFrom(branch, True)) == {start, target},
            "not a bounded overlap",
        )
        require(ida_funcs.is_same_fchunk(branch, end), "chunk boundary")
        for ea in range(start, end):
            owner = ida_funcs.get_func(ea)
            require(
                owner and owner.start_ea == root and ida_bytes.is_loaded(ea),
                "owner or bytes changed",
            )
            require(not protected(ea), f"protected item at {ea:#x}")
            for x in idautils.XrefsTo(ea):
                require(
                    x.iscode
                    and not x.user
                    and x.type in (ida_xref.fl_F, ida_xref.fl_JN)
                    and (start <= x.frm < end or (x.frm == branch and ea in (start, target))),
                    f"protected entry at {ea:#x}",
                )
            require(
                all(
                    not x.user
                    and x.iscode
                    and x.type == ida_xref.fl_F
                    and x.to == ida_bytes.get_item_end(ea)
                    for x in idautils.XrefsFrom(ea)
                ),
                "protected outgoing reference",
            )
        old = {}
        cursor = start
        while cursor < end:
            require(ida_bytes.is_code(ida_bytes.get_flags(cursor)), "protected data or tail")
            old[cursor] = ida_bytes.get_item_size(cursor)
            require(0 < old[cursor] <= 15, "invalid existing instruction")
            cursor += old[cursor]
        require(cursor == end, "split existing item")
        selected = {}
        cursor = target
        while cursor < end:
            node = nodes[cursor]
            size = int(node["size"])
            require(
                0 < size <= 15
                and cursor + size <= end
                and ida_ua.decode_insn(ida_ua.insn_t(), cursor) == size
                and ida_bytes.get_bytes(cursor, size).hex() == node["bytes"],
                "decoder disagreement",
            )
            require(node["reach"] == "forced", "unproved continuation")
            selected[cursor] = size
            cursor += size
        # An alternative may start before this span and consume bytes inside it.
        for ea in range(start - 14, end):
            if ea in nodes and ea not in selected and ea + int(nodes[ea]["size"]) > start:
                require(nodes[ea]["reach"] == "excluded", "live competing entry")
        regions.append(Region(branch, start, target, end, old, selected))
    return regions


def snapshot(root, regions=()):
    """Fingerprint loaded bytes, chunks and unaffected analysis. No private text leaves IDA."""
    h = hashlib.sha256()

    def add(*parts):
        h.update(repr(parts).encode("utf-8"))

    skip = {
        byte
        for region in regions
        for head, size in region.old.items()
        if region.selected.get(head) != size
        for byte in range(head, head + size)
    }
    for start in idautils.Segments():
        seg = ida_segment.getseg(start)
        add(start, seg.end_ea, seg.bitness, seg.perm, seg.type)
        for ea in range(start, seg.end_ea, 65536):
            chunk = ida_bytes.get_bytes_and_mask(ea, min(65536, seg.end_ea - ea))
            require(chunk is not None, "segment read failed")
            h.update(chunk[0])
            h.update(chunk[1])
        for ea in idautils.Heads(start, seg.end_ea):
            if ea in skip:
                continue
            flags = ida_bytes.get_full_flags(ea)
            add(ea, ida_bytes.get_item_size(ea), flags, ida_nalt.get_aflags(ea))
            add(sorted((x.to, x.type, x.user) for x in idautils.XrefsFrom(ea)))
            if ida_bytes.is_manual_insn(ea):
                add(ida_bytes.get_manual_insn(ea))
            if ida_bytes.has_name(flags):
                add(idc.get_name(ea))
            if ida_bytes.has_cmt(flags):
                add(ida_bytes.get_cmt(ea, False), ida_bytes.get_cmt(ea, True))
            if ida_bytes.has_extra_cmts(flags):
                for base in (ida_lines.E_PREV, ida_lines.E_NEXT):
                    for i in range(base, ida_lines.get_first_free_extra_cmtidx(ea, base)):
                        add(ida_lines.get_extra_cmt(ea, i))
            if ida_nalt.is_userti(ea):
                add(idc.get_type(ea))
    for i in range(ida_funcs.get_func_qty()):
        f = ida_funcs.getn_func(i)
        add(
            f.start_ea,
            list(idautils.Chunks(f.start_ea)),
            ida_funcs.get_func_cmt(f, False),
            ida_funcs.get_func_cmt(f, True),
        )
    for begin, end in idautils.Chunks(root):
        for ea in idautils.Heads(begin, end):
            if ea in skip:
                continue
            add(ea, idc.get_spd(ea))
            add(tuple(ida_bytes.get_forced_operand(ea, n) for n in range(ida_ida.UA_MAXOP)))
    return h.hexdigest()


def materialize(regions):
    old_auto = ida_auto.enable_auto(False)
    try:
        flags = ida_bytes.DELIT_NOTRUNC | ida_bytes.DELIT_NOUNAME | ida_bytes.DELIT_NOCMT
        for _, start, target, _, old, selected in regions:
            for ea, size in old.items():
                if selected.get(ea) != size:
                    require(
                        ida_bytes.del_items(ea, flags, size), "failed to clear conflicting item"
                    )
            require(
                ida_bytes.create_data(start, ida_bytes.FF_BYTE, target - start, ida_idaapi.BADADDR),
                "failed to classify excluded bytes",
            )
            for ea in range(start, target):
                ida_nalt.set_notcode(ea)
            for ea, size in selected.items():
                if old.get(ea) != size:
                    require(ida_ua.create_insn(ea) == size, "failed to create proven head")
    finally:
        ida_auto.enable_auto(old_auto)
    for region in regions:
        ida_auto.plan_range(region.branch, region.end)
    require(ida_auto.auto_wait(), "analysis cancelled")
    for region in regions:
        require(
            ida_bytes.is_data(ida_bytes.get_flags(region.start))
            and ida_bytes.get_item_end(region.start) == region.target
            and all(ida_nalt.is_notcode(x) for x in range(region.start, region.target)),
            "gap changed",
        )
        require(region.target in idautils.CodeRefsFrom(region.branch, True), "lost taken edge")
        require(idc.get_spd(region.branch) == idc.get_spd(region.target), "stack delta at branch")
        for ea, size in region.selected.items():
            require(
                ida_bytes.is_code(ida_bytes.get_flags(ea)) and ida_bytes.get_item_size(ea) == size,
                "wrong recovered head",
            )
            successor = ea + size
            require(
                [(x.to, x.type, x.user) for x in idautils.XrefsFrom(ea)]
                == [(successor, ida_xref.fl_F, False)],
                "unexpected recovered references",
            )
            require(
                idc.get_spd(ea) + idc.get_sp_delta(successor) == idc.get_spd(successor),
                "stack delta at join",
            )


def worker(directory, stage, root, report):
    require(
        Path(idc.get_idb_path()).resolve() == directory / "input.i64"
        and Path(__file__).resolve() == directory / "worker.py"
        and directory.name == ("second" if stage == "verify" else "first"),
        "not the isolated database",
    )
    require(ida_auto.auto_is_ok(), "pending autoanalysis")
    if stage == "verify":
        report.update(status="verified", snapshot=snapshot(root))
        return
    require(ida_loader.load_plugin(os.environ["CHERNOBOG_PLUGIN_PATH"]), "plugin unavailable")
    view = report["preview"] = preview(root)
    if stage == "preview":
        report.update(status="preview")
        return
    require(stage == "write", "invalid worker stage")
    regions = preflight(root, view)
    baseline = snapshot(root, regions)
    # Only the synchronous, fresh result can authorize edits. No plan is imported.
    fresh = preview(root)
    require(
        fresh == view and preflight(root, fresh) == regions and ida_auto.auto_is_ok(), "stale proof"
    )
    materialize(regions)
    require(snapshot(root, regions) == baseline, "unexpected analysis changes")
    report.update(snapshot=snapshot(root), count=len(regions))
    require(
        ida_loader.save_database(str(directory / "saved.i64"), ida_loader.DBFL_COMP),
        "checkpoint failed",
    )
    report.update(status="staged")


if __name__ == "__main__":
    if "CHERNOBOG_STREAM_WORKER" not in os.environ:
        raise SystemExit(main())

    import ida_auto
    import ida_bytes
    import ida_fixup
    import ida_funcs
    import ida_ida
    import ida_idaapi
    import ida_lines
    import ida_loader
    import ida_nalt
    import ida_pro
    import ida_segment
    import ida_ua
    import ida_xref
    import idautils

    import idc

    run = Path(os.environ["IDAUSR"]).parent
    result = {}
    try:
        worker(
            run,
            os.environ["CHERNOBOG_STREAM_WORKER"],
            int(os.environ["CHERNOBOG_STREAM_ROOT"], 0),
            result,
        )
    except Refused as exc:
        result.update(status="refused", reason=str(exc))
    except (AttributeError, LookupError, OSError, RuntimeError, TypeError, ValueError) as exc:
        # Only report a line number and category, never IDA's raw exceptions.
        last = exc.__traceback__
        while last.tb_next:
            last = last.tb_next
        result.update(status="error", reason=type(exc).__name__, line=last.tb_lineno)
    (run / "report.json").write_text(json.dumps(result), encoding="utf-8")
    print("[chernobog][stream] PASS", flush=True)
    ida_pro.qexit(0)
