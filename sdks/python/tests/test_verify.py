"""Tests for the verify helpers (stub boxlet binary)."""

import json
import os
import unittest

from boxlet_client import BoxletError, verify_receipt, verify_template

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


if __name__ == "__main__":
    unittest.main()
