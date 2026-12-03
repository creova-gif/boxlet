"""Tests for StdioClient against the stub JSON-RPC server."""

import json
import os
import sys
import unittest

from boxlet_client import BoxletError, RunStatus, StdioClient

STUB = os.path.join(os.path.dirname(__file__), "stub_stdio_server.py")
COMMAND = [sys.executable, STUB]


class TestStdioClient(unittest.TestCase):
    def test_submit_get_cancel_roundtrip(self):
        with StdioClient(COMMAND) as client:
            run = client.submit_run("/b", run_id="run_7-1", timeout_secs=5)
            self.assertEqual(run.run_id, "run_7-1")
            self.assertEqual(run.status, RunStatus.QUEUED)

            got = client.get_run("run_7-1")
            self.assertEqual(got.status, RunStatus.SUCCEEDED)

            cancelled = client.cancel_run("run_7-1")
            self.assertEqual(cancelled.status, RunStatus.CANCELLED)

    def test_method_not_found_maps_to_boxlet_error(self):
        # Exercise the raw _rpc path for an unknown method.
        with StdioClient(COMMAND) as client:
            with self.assertRaises(BoxletError) as ctx:
                client._rpc("run.bogus")
            self.assertEqual(ctx.exception.code, "method_not_found")

    def test_missing_executable(self):
        with self.assertRaises(BoxletError) as ctx:
            StdioClient(["definitely-not-a-real-binary-xyz"])
        self.assertEqual(ctx.exception.code, "transport_error")


if __name__ == "__main__":
    unittest.main()
