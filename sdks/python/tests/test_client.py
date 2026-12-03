"""Tests for boxlet_client against a stub HTTP-over-UDS server."""

import json
import os
import socket
import tempfile
import threading
import time
import unittest

from boxlet_client import (
    BoxletClient,
    BoxletError,
    RunStatus,
    default_socket_path,
)


def make_record(run_id="run_1-1", status="succeeded"):
    return {
        "run_id": run_id,
        "container_id": "c_test",
        "status": status,
        "created_at": "2026-01-01T00:00:00Z",
        "started_at": "2026-01-01T00:00:01Z",
        "finished_at": "2026-01-01T00:00:02Z",
        "result": {"stdout_b64": "aGk=", "exit_code": 0} if status == "succeeded" else None,
        "error": None,
    }


class StubServer:
    """Minimal HTTP/1.1 server on a Unix socket, routing like serve.rs."""

    def __init__(self, handler):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "serve.sock")
        self.handler = handler
        self.requests = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.path)
        self._sock.listen(8)
        self._stop = False
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            length = 0
            for line in lines[1:]:
                if line.lower().startswith("content-length:"):
                    length = int(line.split(":", 1)[1].strip())
            body = rest
            while len(body) < length:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            body = body[:length]
            self.requests.append((method, path, body))
            status, ctype, payload = self.handler(method, path, body)
            if isinstance(payload, str):
                payload = payload.encode()
            resp = (
                f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n"
                f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
            ).encode() + payload
            conn.sendall(resp)
        finally:
            conn.close()

    def stop(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def healthy(method, path, body):
    if path == "/healthz":
        return 200, "application/json", json.dumps(
            {"status": "ok", "backend": "unavailable", "workers": 4}
        )
    return 404, "application/json", json.dumps(
        {"error": {"code": "invalid_request", "message": "no route", "retryable": False}}
    )


class TestClient(unittest.TestCase):
    def test_healthz(self):
        server = StubServer(healthy)
        try:
            client = BoxletClient(server.path)
            result = client.healthz()
            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["workers"], 4)
        finally:
            server.stop()

    def test_submit_and_wait(self):
        submitted = {}

        def handler(method, path, body):
            if method == "POST" and path == "/runs":
                submitted.update(json.loads(body))
                return 202, "application/json", json.dumps(make_record("run_9-1", "queued"))
            if method == "GET" and path == "/runs/run_9-1":
                return 200, "application/json", json.dumps(make_record("run_9-1"))
            if method == "GET" and path == "/runs/run_9-1/output?stream=stdout":
                return 200, "application/octet-stream", b"hi\n"
            return 404, "application/json", "{}"

        server = StubServer(handler)
        try:
            client = BoxletClient(server.path)
            record = client.submit_run(
                "/b", run_id="run_9-1",
                policy={"memory_bytes": 1024}, timeout_secs=30,
            )
            self.assertEqual(record.run_id, "run_9-1")
            self.assertEqual(record.status, RunStatus.QUEUED)
            self.assertEqual(submitted["id"], "run_9-1")
            self.assertEqual(submitted["timeout_secs"], 30)

            done = client.wait("run_9-1", timeout=5)
            self.assertEqual(done.status, RunStatus.SUCCEEDED)
            self.assertEqual(client.output("run_9-1"), b"hi\n")
        finally:
            server.stop()

    def test_error_envelope_raises_boxlet_error(self):
        def handler(method, path, body):
            return 404, "application/json", json.dumps(
                {"error": {"code": "run_not_found", "message": "unknown", "retryable": False}}
            )

        server = StubServer(handler)
        try:
            client = BoxletClient(server.path)
            with self.assertRaises(BoxletError) as ctx:
                client.get_run("run_nope")
            self.assertEqual(ctx.exception.code, "run_not_found")
        finally:
            server.stop()

    def test_transport_error(self):
        client = BoxletClient("/nonexistent/serve.sock", timeout=1)
        with self.assertRaises(BoxletError) as ctx:
            client.healthz()
        self.assertEqual(ctx.exception.code, "transport_error")
        self.assertTrue(ctx.exception.retryable)

    def test_default_socket_path(self):
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        expected = (
            os.path.join(xdg, "boxlet", "serve.sock")
            if xdg
            else f"/tmp/boxlet-{os.getuid()}/serve.sock"
        )
        self.assertEqual(default_socket_path(), expected)


if __name__ == "__main__":
    unittest.main()
