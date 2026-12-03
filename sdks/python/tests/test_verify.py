"""Tests for the verify helpers (stub boxlet binary)."""

import json
import os
import unittest

from boxlet_client import (
    BoxletError,
    build_template_index,
    compose_templates,
    gc_snapshots,
    verify_receipt,
    verify_template,
)

STUB = os.path.join(os.path.dirname(__file__), "stub_boxlet.py")


class TestVerifyHelpers(unittest.TestCase):
    def setUp(self):
        self.log = os.path.join(os.path.dirname(__file__), ".stub_argv.jsonl")
        if os.path.exists(self.log):
            os.unlink(self.log)
        os.environ["BOXLET_STUB_LOG"] = self.log
        wrapper = os.path.join(os.path.dirname(__file__), ".stub_boxlet.sh")
        with open(wrapper, "w") as f:
            f.write(f'#!/bin/sh\nexec "{os.sys.executable}" "{STUB}" "$@"\n')
        os.chmod(wrapper, 0o755)
        os.environ["BOXLET_BIN"] = wrapper
        os.environ["BOXLET_STUB_LOG"] = self.log

    def tearDown(self):
        os.environ.pop("BOXLET_BIN", None)
        os.environ.pop("BOXLET_STUB_LOG", None)
        for p in (self.log, os.path.join(os.path.dirname(__file__), ".stub_boxlet.sh")):
            if os.path.exists(p):
                os.unlink(p)

    def _invocations(self):
        with open(self.log) as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_verify_template_args_and_report(self):
        report = verify_template("tpl.json", bundle="bundle", key_fingerprint="ed25519:abc")
        self.assertTrue(report["valid"])
        self.assertEqual(report["template"], "stub")
        inv = self._invocations()[0]
        self.assertEqual(
            inv,
            [
                "template-verify", "tpl.json", "--json",
                "--bundle", "bundle",
                "--key-fingerprint", "ed25519:abc",
            ],
        )

    def test_verify_receipt_args_and_report(self):
        report = verify_receipt(
            "rcpt.json", ledger="audit.jsonl", checkpoint="cp.json",
            key_fingerprint="ed25519:abc",
        )
        self.assertFalse(report["valid"])
        self.assertEqual(report["receipt_id"], "rcpt_test")
        inv = self._invocations()[0]
        self.assertEqual(
            inv,
            [
                "verify", "rcpt.json", "--json",
                "--ledger", "audit.jsonl",
                "--checkpoint", "cp.json",
                "--key-fingerprint", "ed25519:abc",
            ],
        )

    def test_missing_binary_raises(self):
        os.environ["BOXLET_BIN"] = "/nonexistent/boxlet"
        with self.assertRaises(BoxletError):
            verify_template("tpl.json")

    def test_compose_templates_args(self):
        out = compose_templates("base.json", "delta.json", "composed.json")
        self.assertEqual(out, "composed.json")
        inv = self._invocations()[0]
        self.assertEqual(
            inv,
            [
                "template-compose",
                "--base", "base.json",
                "--delta", "delta.json",
                "-o", "composed.json",
            ],
        )

    def test_build_template_index_args_and_report(self):
        index = build_template_index("registry")
        self.assertEqual(index["schema"], "boxlet-template-index/v1")
        self.assertEqual(index["templates"][0]["file"], "a.json")
        inv = self._invocations()[0]
        self.assertEqual(inv, ["template-index", "registry", "--json"])

    def test_gc_snapshots_args_and_report(self):
        report = gc_snapshots(
            "snaps",
            older_than=3600,
            max_count=10,
            max_bytes=1048576,
            keep=["base"],
            dry_run=True,
        )
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["removed"], ["old-snap"])
        inv = self._invocations()[0]
        self.assertEqual(
            inv,
            [
                "snapshot-gc", "--dir", "snaps", "--json",
                "--older-than", "3600",
                "--max-count", "10",
                "--max-bytes", "1048576",
                "--keep", "base",
                "--dry-run",
            ],
        )

    def test_compose_nonzero_exit_raises(self):
        # Point BOXLET_BIN at a stub that fails compose.
        wrapper = os.path.join(os.path.dirname(__file__), ".stub_fail.sh")
        with open(wrapper, "w") as f:
            f.write('#!/bin/sh\necho "compose boom" >&2\nexit 3\n')
        os.chmod(wrapper, 0o755)
        os.environ["BOXLET_BIN"] = wrapper
        try:
            with self.assertRaises(BoxletError) as ctx:
                compose_templates("b.json", "d.json", "o.json")
            self.assertEqual(ctx.exception.code, "execution_failed")
        finally:
            os.unlink(wrapper)


if __name__ == "__main__":
    unittest.main()
