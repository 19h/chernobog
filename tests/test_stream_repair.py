"""Copy-only stream export contract; no IDA installation or database required."""

import argparse
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "python" / "chernobog_stream_repair.py"
spec = importlib.util.spec_from_file_location("stream_repair", source)
repair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repair)


class StreamExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name) / "with spaces"
        folder.mkdir()
        self.args = argparse.Namespace(
            input=folder / "source.i64",
            root=0x1000,
            output=folder / "output.i64",
            ida=folder / "idat",
            plugin=folder / "plugin.bin",
            license=None,
            ida_user_template=folder,
        )
        self.args.input.write_bytes(b"original")
        self.args.plugin.write_bytes(b"plugin")
        self.stages = []
        self.preview = {"repairs": [{"branch": "0x1000"}]}
        self.second = "same"
        self.during_verify = lambda: None
        self.log = b"[chernobog][stream] PASS\n"
        runner = patch.object(repair.subprocess, "run", side_effect=self.simulate_ida)
        runner.start()
        self.addCleanup(runner.stop)

    def simulate_ida(self, command, *, cwd, env, **kwargs):
        stage = env["CHERNOBOG_STREAM_WORKER"]
        self.stages.append(stage)
        self.assertEqual(env["CHERNOBOG_IDA_ANALYSIS"], "0")
        self.assertEqual(env["CHERNOBOG_NATIVE_OPAQUE"], "0")
        self.assertEqual(env["CHERNOBOG_RAX_DISABLE"], "1")
        self.assertEqual(env["CHERNOBOG_DISABLE"], "1")
        self.assertNotIn("CHERNOBOG_TEST_INHERITED", env)
        self.assertNotIn(str(self.args.input), command)
        work = cwd / command[-1]
        self.assertFalse(work.samefile(self.args.input))
        if stage == "verify":
            self.assertEqual(work.read_bytes(), b"checkpoint")
            self.during_verify()
            result = {"status": "verified", "snapshot": self.second}
        else:
            self.assertEqual(work.read_bytes(), b"original")
            result = {"status": "preview", "preview": self.preview}
            if stage == "write":
                result["status"] = "refused"
                if self.preview["repairs"]:
                    (cwd / "saved.i64").write_bytes(b"checkpoint")
                    result.update(status="staged", snapshot="same", count=1)
        work.write_bytes(b"shutdown write")
        (cwd / "run.log").write_bytes(self.log)
        (cwd / "report.json").write_text(json.dumps(result))
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    def tearDown(self):
        self.assertFalse(list(self.args.input.parent.glob("stream-*")))

    def test_preview_default(self):
        output = self.args.output
        self.args.output = None
        self.assertEqual(repair.export(self.args)["status"], "preview")
        self.assertEqual(self.stages, ["preview"])
        self.assertFalse(output.exists())
        self.assertEqual(self.args.input.read_bytes(), b"original")

    def test_export_after_reopen(self):
        with patch.dict(os.environ, CHERNOBOG_TEST_INHERITED="1"):
            self.assertEqual(repair.export(self.args)["status"], "exported")
        self.assertEqual(self.stages, ["write", "verify"])
        self.assertEqual(self.args.output.read_bytes(), b"checkpoint")
        self.assertEqual(self.args.input.read_bytes(), b"original")

    def test_empty_ledger_kept_without_export(self):
        self.preview = {"repairs": [], "records": [{"status": "OPEN"}]}
        report = repair.export(self.args)
        self.assertEqual(report, {"status": "refused", "preview": self.preview})
        self.assertEqual(self.stages, ["write"])
        self.assertFalse(self.args.output.exists())

    def test_occupied_or_unpacked_paths(self):
        self.args.input.with_suffix(".id0").touch()
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.args.input.with_suffix(".id0").unlink()
        self.args.output.write_bytes(b"existing")
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"existing")
        self.args.output = self.args.input
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.assertEqual(self.stages, [])

    def test_reopen_mismatch(self):
        self.second = "changed"
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.assertFalse(self.args.output.exists())

    def test_never_overwrite_late_destination(self):
        self.during_verify = lambda: self.args.output.write_bytes(b"raced")
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.assertEqual(self.args.output.read_bytes(), b"raced")

    def test_source_change_prevents_publication(self):
        self.during_verify = lambda: self.args.input.write_bytes(b"changed")
        with self.assertRaises(repair.Refused):
            repair.export(self.args)
        self.assertEqual(self.args.input.read_bytes(), b"changed")
        self.assertFalse(self.args.output.exists())

    def test_failed_worker_cannot_publish(self):
        for self.log in (b"", b"internal error\n[chernobog][stream] PASS\n"):
            with self.assertRaises(repair.Refused):
                repair.export(self.args)
            self.assertFalse(self.args.output.exists())

    def test_conditional_record_cannot_authorize_layout(self):
        view = {
            "available": True,
            "truncated": False,
            "nodes": [],
            "repairs": [
                {"branch": "0x1000", "start": "0x1002", "target": "0x1004", "end": "0x1006"}
            ],
            "records": [
                {
                    "site": "0x1000",
                    "fallthrough": "0x1002",
                    "taken": "0x1004",
                    "outcome": "taken",
                    "status": "conditional",
                    "reason": "unproved_entry",
                }
            ],
        }
        with self.assertRaisesRegex(repair.Refused, "missing branch proof"):
            repair.preflight(0x1000, view)

    def test_incomplete_or_duplicate_inventory_refused_before_any_ida_call(self):
        view = {"available": True, "truncated": True, "nodes": [], **self.preview}
        with self.assertRaises(repair.Refused):
            repair.preflight(0x1000, view)
        view.update(truncated=False, nodes=[{"site": "0x1000"}] * 2)
        with self.assertRaises(repair.Refused):
            repair.preflight(0x1000, view)


if __name__ == "__main__":
    unittest.main()
