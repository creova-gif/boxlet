"""HTTP/1.1-over-Unix-socket client for `boxlet serve` (ADR-015).

The serve transport is intentionally minimal: one request per connection,
`Connection: close`, `Content-Length` bodies, JSON envelopes. This client
mirrors that — a fresh UDS connection per call, no keep-alive, no TLS
(the socket file mode 0600 is the boundary).
"""

from __future__ import annotations

import json
import os
import socket
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class BoxletError(Exception):
    """Raised for transport failures and server error envelopes."""

    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.retryable = retryable


class RunStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def terminal(self) -> bool:
        return self in (
            RunStatus.SUCCEEDED,
            RunStatus.FAILED,
            RunStatus.CANCELLED,
        )


@dataclass
class ApiError:
    code: str
    message: str
    retryable: bool = False


@dataclass
class RunRecord:
    """Mirror of the serve `RunRecord` schema (ADR-015)."""

    run_id: str
    container_id: str
    status: RunStatus
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    cancel_requested: bool = False
    result: Optional[dict[str, Any]] = None
    receipt: Optional[dict[str, Any]] = None
    error: Optional[ApiError] = None

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "RunRecord":
        error = data.get("error")
        return cls(
            run_id=data["run_id"],
            container_id=data["container_id"],
            status=RunStatus(data["status"]),
            created_at=data["created_at"],
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            cancel_requested=bool(data.get("cancel_requested", False)),
            result=data.get("result"),
            receipt=data.get("receipt"),
            error=(
                ApiError(
                    code=error["code"],
                    message=error["message"],
                    retryable=bool(error.get("retryable", False)),
                )
                if error
                else None
            ),
        )


def default_socket_path() -> str:
    """Mirror the server's default: $XDG_RUNTIME_DIR/boxlet/serve.sock,
    falling back to /tmp/boxlet-<uid>/serve.sock."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return os.path.join(xdg, "boxlet", "serve.sock")
    return f"/tmp/boxlet-{os.getuid()}/serve.sock"


class BoxletClient:
    """Client for a running `boxlet serve` instance."""

    def __init__(self, socket_path: Optional[str] = None, timeout: float = 30.0):
        self.socket_path = socket_path or default_socket_path()
        self.timeout = timeout

    # -- transport ---------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[bytes] = None,
        content_type: str = "application/json",
    ) -> tuple[int, bytes, str]:
        body = body or b""
        request = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + body
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(request)
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise BoxletError(
                            "response_too_large", "serve response exceeded limit"
                        )
                    chunks.append(chunk)
        except OSError as e:
            raise BoxletError(
                "transport_error",
                f"cannot reach boxlet serve at {self.socket_path}: {e}",
                retryable=True,
            ) from e
        raw = b"".join(chunks)
        head, _, payload = raw.partition(b"\r\n\r\n")
        status_line = head.split(b"\r\n", 1)[0].decode("utf-8", "replace")
        try:
            status = int(status_line.split(" ", 2)[1])
        except (IndexError, ValueError) as e:
            raise BoxletError(
                "protocol_error", f"malformed status line: {status_line!r}"
            ) from e
        return status, payload, status_line

    @staticmethod
    def _check(status: int, payload: bytes) -> Any:
        try:
            data = json.loads(payload) if payload else None
        except json.JSONDecodeError:
            data = None
        if status >= 400:
            err = (data or {}).get("error", {}) if isinstance(data, dict) else {}
            raise BoxletError(
                code=err.get("code", "internal"),
                message=err.get("message", f"HTTP {status}"),
                retryable=bool(err.get("retryable", status >= 500)),
            )
        return data

    # -- endpoints ---------------------------------------------------------

    def healthz(self) -> dict[str, Any]:
        """GET /healthz -> {"status", "backend", "workers"}."""
        status, payload, _ = self._request("GET", "/healthz")
        return self._check(status, payload)

    def submit_run(
        self,
        bundle: str,
        *,
        run_id: Optional[str] = None,
        policy: Optional[dict[str, Any]] = None,
        timeout_secs: Optional[int] = None,
    ) -> RunRecord:
        """POST /runs -> 202 + RunRecord (queued)."""
        body: dict[str, Any] = {"bundle": bundle}
        if run_id is not None:
            body["id"] = run_id
        if policy is not None:
            body["policy"] = policy
        if timeout_secs is not None:
            body["timeout_secs"] = timeout_secs
        status, payload, _ = self._request(
            "POST", "/runs", json.dumps(body).encode()
        )
        return RunRecord.from_json(self._check(status, payload))

    def get_run(self, run_id: str) -> RunRecord:
        """GET /runs/{id} -> RunRecord."""
        status, payload, _ = self._request("GET", f"/runs/{run_id}")
        return RunRecord.from_json(self._check(status, payload))

    def cancel_run(self, run_id: str) -> RunRecord:
        """DELETE /runs/{id} -> RunRecord."""
        status, payload, _ = self._request("DELETE", f"/runs/{run_id}")
        return RunRecord.from_json(self._check(status, payload))

    def output(self, run_id: str, stream: str = "stdout") -> bytes:
        """GET /runs/{id}/output?stream=stdout|stderr -> raw bytes."""
        if stream not in ("stdout", "stderr"):
            raise ValueError("stream must be 'stdout' or 'stderr'")
        status, payload, _ = self._request(
            "GET", f"/runs/{run_id}/output?stream={stream}"
        )
        # Output endpoint returns octet-stream, not the JSON envelope.
        if status >= 400:
            self._check(status, payload)
        return payload

    def artifacts(self, run_id: str) -> dict[str, Any]:
        """GET /runs/{id}/artifacts -> diff/snapshot/receipt refs."""
        status, payload, _ = self._request("GET", f"/runs/{run_id}/artifacts")
        return self._check(status, payload)

    # -- helpers -----------------------------------------------------------

    def wait(
        self,
        run_id: str,
        *,
        timeout: float = 300.0,
        poll_interval: float = 0.1,
    ) -> RunRecord:
        """Poll GET /runs/{id} until terminal status or timeout."""
        deadline = time.monotonic() + timeout
        while True:
            record = self.get_run(run_id)
            if record.status.terminal:
                return record
            if time.monotonic() >= deadline:
                raise BoxletError(
                    "wait_timeout",
                    f"run '{run_id}' still {record.status.value} after {timeout}s",
                    retryable=True,
                )
            time.sleep(poll_interval)
