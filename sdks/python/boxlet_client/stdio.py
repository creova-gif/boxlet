"""`--stdio` JSON-RPC 2.0 transport for `boxlet serve` (ADR-015/ADR-021).

Line-delimited JSON-RPC over the child's stdin/stdout — the parity/embed
mode for agent harnesses that spawn `boxlet serve --stdio` as a
subprocess. Notifications receive no response; requests are matched by
id. Domain errors arrive as JSON-RPC error objects whose message is
`"<code>: <message>"` — `StdioClient` splits that back into `BoxletError`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from typing import Any, Optional

from .client import BoxletError, RunRecord

# JSON-RPC error codes used by serve.rs.
_PARSE_ERROR = -32700
_INVALID_REQUEST = -32600
_METHOD_NOT_FOUND = -32601
_INVALID_PARAMS = -32602
_SERVER_ERROR = -32000
_NOT_FOUND = -32004

_DEFAULT_COMMAND = ["boxlet", "serve", "--stdio"]


class StdioClient:
    """Synchronous JSON-RPC client over a spawned `boxlet serve --stdio`."""

    def __init__(self, command: Optional[list[str]] = None):
        argv = command or _DEFAULT_COMMAND
        exe = shutil.which(argv[0])
        if exe is None:
            raise BoxletError(
                "transport_error",
                f"cannot find executable '{argv[0]}' for stdio serve",
                retryable=False,
            )
        self._proc = subprocess.Popen(
            [exe, *argv[1:]],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self._next_id = 0
        self._write_lock = threading.Lock()
        self._pending: dict[int, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    # -- transport ---------------------------------------------------------

    def _read_loop(self) -> None:
        assert self._proc.stdout is not None
        for line in self._proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            rid = msg.get("id")
            if not isinstance(rid, int):
                continue  # notification or response to unknown id
            with self._pending_lock:
                slot = self._pending.pop(rid, None)
            if slot is not None:
                slot["response"] = msg
                slot["event"].set()

    def _rpc(self, method: str, params: Optional[dict[str, Any]] = None) -> Any:
        with self._write_lock:
            self._next_id += 1
            rid = self._next_id
            slot: dict[str, Any] = {"event": threading.Event()}
            with self._pending_lock:
                self._pending[rid] = slot
            request = {"jsonrpc": "2.0", "id": rid, "method": method}
            if params is not None:
                request["params"] = params
            try:
                assert self._proc.stdin is not None
                self._proc.stdin.write(json.dumps(request) + "\n")
                self._proc.stdin.flush()
            except (BrokenPipeError, OSError) as e:
                with self._pending_lock:
                    self._pending.pop(rid, None)
                raise BoxletError(
                    "transport_error", f"stdio serve pipe broken: {e}", retryable=False
                ) from e
        if not slot["event"].wait(timeout=60):
            with self._pending_lock:
                self._pending.pop(rid, None)
            raise BoxletError(
                "transport_error",
                f"timed out waiting for response to '{method}'",
                retryable=True,
            )
        msg = slot["response"]
        if "error" in msg:
            err = msg["error"]
            message = err.get("message", "")
            code, _, detail = message.partition(": ")
            known = {
                _PARSE_ERROR: "invalid_request",
                _INVALID_REQUEST: "invalid_request",
                _METHOD_NOT_FOUND: "method_not_found",
                _INVALID_PARAMS: "invalid_request",
                _SERVER_ERROR: code or "internal",
                _NOT_FOUND: "run_not_found",
            }
            mapped = known.get(err.get("code"), "internal")
            # Domain errors carry "<snake_code>: <message>"; prefer the
            # embedded code when it looks like one.
            if code and code.replace("_", "").isalnum() and code == code.lower():
                mapped = code
            raise BoxletError(mapped, detail or message, retryable=False)
        return msg.get("result")

    # -- methods -----------------------------------------------------------

    def submit_run(
        self,
        bundle: str,
        *,
        run_id: Optional[str] = None,
        policy: Optional[dict[str, Any]] = None,
        timeout_secs: Optional[int] = None,
    ) -> RunRecord:
        params: dict[str, Any] = {"bundle": bundle}
        if run_id is not None:
            params["id"] = run_id
        if policy is not None:
            params["policy"] = policy
        if timeout_secs is not None:
            params["timeout_secs"] = timeout_secs
        result = self._rpc("run.submit", params)
        return RunRecord.from_json(result)

    def get_run(self, run_id: str) -> RunRecord:
        result = self._rpc("run.get", {"run_id": run_id})
        return RunRecord.from_json(result)

    def cancel_run(self, run_id: str) -> RunRecord:
        result = self._rpc("run.cancel", {"run_id": run_id})
        return RunRecord.from_json(result)

    def close(self) -> None:
        for stream in (self._proc.stdin, self._proc.stdout):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        try:
            self._proc.terminate()
            self._proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            try:
                self._proc.kill()
            except OSError:
                pass

    def __enter__(self) -> "StdioClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
